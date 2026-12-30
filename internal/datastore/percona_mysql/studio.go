package perconamysql

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const (
	maxStudioQueryBytes  = 1 << 20
	maxStudioImportBytes = 16 << 20
	maxStudioRows        = 500
)

type TableInfo struct {
	Name      string
	Engine    string
	Rows      int64
	SizeBytes int64
}

type QueryResult struct {
	Columns      []string
	Rows         [][]string
	IsNull       [][]bool
	RowsAffected int64
	Truncated    bool
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func validateTenantDatabase(uid uint32, dbName string) error {
	if uid < 100000 || !strings.HasPrefix(dbName, fmt.Sprintf("t%d_", uid)) {
		return fmt.Errorf("%w: database %q does not belong to tenant %d", ErrInvalid, dbName, uid)
	}
	return ValidateDatabase(dbName, "", "")
}

// withScopedSession creates a short-lived MySQL account granted privileges ONLY on dbName
// (never FILE, PROCESS, SUPER, or any other schema), executes fn inside a fresh socket
// connection authenticated as that user, and always drops the temporary account on exit.
func (s *Store) withScopedSession(ctx context.Context, uid uint32, dbName string, multiStatements bool, fn func(*sql.DB) error) error {
	if err := validateTenantDatabase(uid, dbName); err != nil {
		return err
	}
	tmpUser := "_up_sql_" + randomHex(6) // 20 chars <= 32 limit
	tmpPass := randomHex(24)

	if _, err := s.db.ExecContext(ctx, `CREATE USER ?@'localhost' IDENTIFIED WITH caching_sha2_password BY ?`, tmpUser, tmpPass); err != nil {
		return fmt.Errorf("scoped session user: %w", err)
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = s.db.ExecContext(dctx, `DROP USER IF EXISTS ?@'localhost'`, tmpUser)
	}()

	grantStmt := fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO ?@'localhost'", quoteIdent(dbName))
	if _, err := s.db.ExecContext(ctx, grantStmt, tmpUser); err != nil {
		return fmt.Errorf("scoped session grant: %w", err)
	}

	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = s.socket
	cfg.User = tmpUser
	cfg.Passwd = tmpPass
	cfg.DBName = dbName
	cfg.ParseTime = true
	cfg.MultiStatements = multiStatements
	cfg.Timeout = 10 * time.Second
	cfg.ReadTimeout = 30 * time.Second
	cfg.WriteTimeout = 30 * time.Second

	conn, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetMaxOpenConns(1)
	return fn(conn)
}

// ListTables lists tables and approximate row/byte counts in one tenant schema.
func (s *Store) ListTables(ctx context.Context, uid uint32, dbName string) ([]TableInfo, error) {
	if err := validateTenantDatabase(uid, dbName); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT table_name, coalesce(engine, ''), coalesce(table_rows, 0), coalesce(data_length + index_length, 0)
		  FROM information_schema.tables
		 WHERE table_schema = ?
		 ORDER BY table_name`, dbName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TableInfo
	for rows.Next() {
		var t TableInfo
		if err := rows.Scan(&t.Name, &t.Engine, &t.Rows, &t.SizeBytes); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RunQuery executes a single SQL statement inside a privilege-scoped session on dbName.
func (s *Store) RunQuery(ctx context.Context, uid uint32, dbName, sqlText string, limit int) (QueryResult, error) {
	var res QueryResult
	sqlText = strings.TrimSpace(sqlText)
	if sqlText == "" {
		return res, fmt.Errorf("%w: SQL query is empty", ErrInvalid)
	}
	if len(sqlText) > maxStudioQueryBytes {
		return res, fmt.Errorf("%w: SQL query exceeds %d bytes", ErrInvalid, maxStudioQueryBytes)
	}
	if limit <= 0 || limit > maxStudioRows {
		limit = maxStudioRows
	}
	err := s.withScopedSession(ctx, uid, dbName, false, func(conn *sql.DB) error {
		qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()

		rows, err := conn.QueryContext(qctx, sqlText)
		if err != nil {
			// Fallback to Exec if the query returns no result set / failed under Query.
			if er, eerr := conn.ExecContext(qctx, sqlText); eerr == nil {
				n, _ := er.RowsAffected()
				res.RowsAffected = n
				return nil
			}
			return err
		}
		defer rows.Close()

		cols, err := rows.Columns()
		if err != nil {
			return err
		}
		if len(cols) == 0 {
			return nil
		}
		res.Columns = cols
		ptrs := make([]any, len(cols))
		vals := make([]sql.NullString, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if len(res.Rows) >= limit {
				res.Truncated = true
				break
			}
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			rowVals := make([]string, len(cols))
			rowNull := make([]bool, len(cols))
			for i, v := range vals {
				rowNull[i] = !v.Valid
				if v.Valid {
					rowVals[i] = v.String
				}
			}
			res.Rows = append(res.Rows, rowVals)
			res.IsNull = append(res.IsNull, rowNull)
		}
		return rows.Err()
	})
	return res, err
}

// ImportSQL executes a .sql dump inside a privilege-scoped session on dbName.
func (s *Store) ImportSQL(ctx context.Context, uid uint32, dbName string, sqlBytes []byte) error {
	if len(sqlBytes) == 0 {
		return fmt.Errorf("%w: uploaded .sql file is empty", ErrInvalid)
	}
	if len(sqlBytes) > maxStudioImportBytes {
		return fmt.Errorf("%w: SQL import exceeds %d bytes", ErrInvalid, maxStudioImportBytes)
	}
	return s.withScopedSession(ctx, uid, dbName, true, func(conn *sql.DB) error {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		_, err := conn.ExecContext(qctx, string(sqlBytes))
		return err
	})
}

// ExportSQL streams a logical SQL dump of dbName using mysqldump (single-transaction).
func (s *Store) ExportSQL(ctx context.Context, uid uint32, dbName string, w io.Writer) error {
	if err := validateTenantDatabase(uid, dbName); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	args := []string{"--single-transaction", "--no-tablespaces", "--routines", "--triggers"}
	if s.socket != "" {
		args = append(args, "--socket="+s.socket)
	}
	if s.user != "" {
		args = append(args, "--user="+s.user)
	}
	args = append(args, "--", dbName)
	cmd := exec.CommandContext(dctx, "mysqldump", args...)
	var stderr bytes.Buffer
	cmd.Stdout = w
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return fmt.Errorf("mysqldump is not installed on this database node")
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("export %s: %s", dbName, msg)
	}
	return nil
}
