// Package perconamysql manages customer databases on the node's local
// Percona Server for MySQL 9.7.4-4 LTS. ONLY cmd/panel-agent may import it.
//
// The agent connects over the unix socket as a dedicated account that uses the
// auth_socket plugin (no password on disk):
//
//	CREATE USER 'ultrapanel_agent'@'localhost' IDENTIFIED WITH auth_socket AS 'root';
//	GRANT CREATE, DROP, ALTER, CREATE USER, RELOAD, PROCESS, BACKUP_ADMIN,
//	      CONNECTION_ADMIN, SELECT ON *.* TO 'ultrapanel_agent'@'localhost' WITH GRANT OPTION;
//
// (CONNECTION_ADMIN lets an account move end a tenant's open connections.)
//
// Every identifier is validated against the same patterns as the PG schema
// before it reaches SQL. Literals (user, host, password) use the driver's
// client-side interpolation, which escapes according to the server's
// NO_BACKSLASH_ESCAPES state.
package perconamysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

var (
	reDatabase = regexp.MustCompile(`^t[0-9]+_[a-z0-9_]{1,48}$`)
	reUser     = regexp.MustCompile(`^t[0-9]+_[a-z0-9_]{1,22}$`)
	reHost     = regexp.MustCompile(`^(localhost|%|[0-9a-fA-F:.%]{1,60})$`)

	collations = map[string][]string{
		"utf8mb4": {"utf8mb4_0900_ai_ci", "utf8mb4_0900_as_cs", "utf8mb4_unicode_ci", "utf8mb4_general_ci", "utf8mb4_bin"},
		"latin1":  {"latin1_swedish_ci", "latin1_bin"},
	}

	// Privileges a tenant may hold on its own schemas. No FILE, SUPER, PROCESS, etc.
	allowedPrivileges = []string{
		"ALL", "SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "INDEX", "ALTER",
		"CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE", "CREATE VIEW", "SHOW VIEW",
		"CREATE ROUTINE", "ALTER ROUTINE", "EVENT", "TRIGGER", "REFERENCES",
	}
)

var ErrInvalid = errors.New("perconamysql: invalid identifier")

type Store struct {
	db     *sql.DB
	socket string
	user   string
}

// Open connects over the unix socket.
func Open(socket, user string) (*Store, error) {
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.User = user
	cfg.ParseTime = true
	cfg.InterpolateParams = true // DDL can't take server-side placeholders; see package doc
	cfg.Timeout = 5 * time.Second
	cfg.Params = map[string]string{"sql_mode": "'STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'"}

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(time.Minute)
	return &Store{db: db, socket: socket, user: user}, nil
}

func (s *Store) Close() error                   { return s.db.Close() }
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// ServerVersion returns e.g. "9.7.4-4".
func (s *Store) ServerVersion(ctx context.Context) (string, error) {
	var v string
	return v, s.db.QueryRowContext(ctx, `SELECT VERSION()`).Scan(&v)
}

func quoteIdent(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }

// ValidateDatabase checks a schema name, charset and collation.
func ValidateDatabase(name, charset, collation string) error {
	if !reDatabase.MatchString(name) {
		return fmt.Errorf("%w: database %q", ErrInvalid, name)
	}
	cs, ok := collations[charset]
	if !ok || !slices.Contains(cs, collation) {
		return fmt.Errorf("%w: charset/collation %s/%s", ErrInvalid, charset, collation)
	}
	return nil
}

// EnsureDatabase creates the schema if missing and enforces charset/collation. Idempotent.
func (s *Store) EnsureDatabase(ctx context.Context, name, charset, collation string) error {
	if err := ValidateDatabase(name, charset, collation); err != nil {
		return err
	}
	q := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s CHARACTER SET %s COLLATE %s",
		quoteIdent(name), charset, collation)
	if _, err := s.db.ExecContext(ctx, q); err != nil {
		return err
	}
	q = fmt.Sprintf("ALTER DATABASE %s CHARACTER SET %s COLLATE %s", quoteIdent(name), charset, collation)
	_, err := s.db.ExecContext(ctx, q)
	return err
}

func (s *Store) DropDatabase(ctx context.Context, name string) error {
	if !reDatabase.MatchString(name) {
		return fmt.Errorf("%w: database %q", ErrInvalid, name)
	}
	_, err := s.db.ExecContext(ctx, "DROP DATABASE IF EXISTS "+quoteIdent(name))
	return err
}

// DatabaseSize returns data+index bytes for a schema.
func (s *Store) DatabaseSize(ctx context.Context, name string) (int64, error) {
	var n sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT SUM(data_length + index_length) FROM information_schema.tables WHERE table_schema = ?`, name).Scan(&n)
	return n.Int64, err
}

// DatabaseSizes returns data+index bytes of every tenant schema (t<uid>_...) that has tables.
func (s *Store) DatabaseSizes(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT table_schema, SUM(data_length + index_length) FROM information_schema.tables
		 WHERE table_schema REGEXP '^t[0-9]+_' GROUP BY table_schema`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sizes := map[string]int64{}
	for rows.Next() {
		var name string
		var n sql.NullInt64
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		sizes[name] = n.Int64
	}
	return sizes, rows.Err()
}

// UserSpec mirrors agent.proto DatabaseUserSpec.
type UserSpec struct {
	Username           string
	Host               string
	Password           *string // nil = leave unchanged
	MaxUserConnections uint32
	Grants             map[string][]string // database -> privileges
}

// ValidateUser checks names, host, privileges, and that grants stay on the user's own t<uid>_ schemas.
func ValidateUser(u UserSpec) error {
	if !reUser.MatchString(u.Username) {
		return fmt.Errorf("%w: user %q", ErrInvalid, u.Username)
	}
	if !reHost.MatchString(u.Host) {
		return fmt.Errorf("%w: host %q", ErrInvalid, u.Host)
	}
	prefix := u.Username[:strings.IndexByte(u.Username, '_')+1] // "t<uid>_"
	for db, privs := range u.Grants {
		if !reDatabase.MatchString(db) || !strings.HasPrefix(db, prefix) {
			return fmt.Errorf("%w: grant on foreign database %q", ErrInvalid, db)
		}
		for _, p := range privs {
			if !slices.Contains(allowedPrivileges, p) {
				return fmt.Errorf("%w: privilege %q", ErrInvalid, p)
			}
		}
	}
	return nil
}

// EnsureUser converges a user's existence, password, limits and full grant set.
// A tenant user can only ever be granted on schemas with its own t<uid>_ prefix.
func (s *Store) EnsureUser(ctx context.Context, u UserSpec) error {
	if err := ValidateUser(u); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx) // one session for the whole sequence
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `CREATE USER IF NOT EXISTS ?@? IDENTIFIED WITH caching_sha2_password BY ?`,
		u.Username, u.Host, randomPlaceholderPassword()); err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	if u.Password != nil {
		if _, err := conn.ExecContext(ctx, `ALTER USER ?@? IDENTIFIED WITH caching_sha2_password BY ?`, u.Username, u.Host, *u.Password); err != nil {
			return fmt.Errorf("set password: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`ALTER USER ?@? WITH MAX_USER_CONNECTIONS %d`, u.MaxUserConnections),
		u.Username, u.Host); err != nil {
		return fmt.Errorf("limits: %w", err)
	}
	// Desired grants are the complete set: revoke everything, then grant.
	// There's a short window with no privileges. That's acceptable because grants change rarely.
	if _, err := conn.ExecContext(ctx, `REVOKE IF EXISTS ALL PRIVILEGES, GRANT OPTION FROM ?@?`, u.Username, u.Host); err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	for db, privs := range u.Grants {
		q := fmt.Sprintf(`GRANT %s ON %s.* TO ?@?`, strings.Join(privs, ", "), quoteIdent(db))
		if _, err := conn.ExecContext(ctx, q, u.Username, u.Host); err != nil {
			return fmt.Errorf("grant on %s: %w", db, err)
		}
	}
	return nil
}

func (s *Store) DropUser(ctx context.Context, username, host string) error {
	if !reUser.MatchString(username) || !reHost.MatchString(host) {
		return fmt.Errorf("%w: user %q@%q", ErrInvalid, username, host)
	}
	_, err := s.db.ExecContext(ctx, `DROP USER IF EXISTS ?@?`, username, host)
	return err
}

// UserHash is a tenant's MySQL user as an account move carries it (ADR-028): the panel
// never kept the password, so it travels as the server's hash, in hex.
type UserHash struct {
	User, Host, Plugin, Hash string
}

var (
	reHashHex   = regexp.MustCompile(`^([0-9A-F]{2}){1,256}$`)
	hashPlugins = []string{"caching_sha2_password"}
)

func tenantUserLike(uid uint32) string { return fmt.Sprintf(`t%d\_%%`, uid) }

// TenantUsers lists the users of tenant uid with their password hashes.
func (s *Store) TenantUsers(ctx context.Context, uid uint32) ([]UserHash, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT user, host, plugin, HEX(authentication_string) FROM mysql.user
		 WHERE user LIKE ? ORDER BY user, host`, tenantUserLike(uid))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var us []UserHash
	for rows.Next() {
		var u UserHash
		if err := rows.Scan(&u.User, &u.Host, &u.Plugin, &u.Hash); err != nil {
			return nil, err
		}
		us = append(us, u)
	}
	return us, rows.Err()
}

// ValidateUserHash checks a carried user before it reaches SQL.
func ValidateUserHash(u UserHash) error {
	if !reUser.MatchString(u.User) || !reHost.MatchString(u.Host) || !slices.Contains(hashPlugins, u.Plugin) || !reHashHex.MatchString(u.Hash) {
		return fmt.Errorf("%w: carried user %q@%q", ErrInvalid, u.User, u.Host)
	}
	return nil
}

// ImportUsers creates (or updates) users with the password hashes they had on another
// node. Grants and limits arrive afterwards with the users' specs.
func (s *Store) ImportUsers(ctx context.Context, us []UserHash) error {
	for _, u := range us {
		if err := ValidateUserHash(u); err != nil {
			return err
		}
	}
	for _, u := range us {
		// The hex literal is validated above; user and host are interpolated by the driver.
		id := fmt.Sprintf(`IDENTIFIED WITH %s AS 0x%s`, u.Plugin, u.Hash)
		if _, err := s.db.ExecContext(ctx, `CREATE USER IF NOT EXISTS ?@? `+id, u.User, u.Host); err != nil {
			return fmt.Errorf("create %s: %w", u.User, err)
		}
		if _, err := s.db.ExecContext(ctx, `ALTER USER ?@? `+id+` ACCOUNT UNLOCK`, u.User, u.Host); err != nil {
			return fmt.Errorf("set %s: %w", u.User, err)
		}
	}
	return nil
}

// LockUsers locks (and disconnects) or unlocks every user of tenant uid.
func (s *Store) LockUsers(ctx context.Context, uid uint32, lock bool) error {
	us, err := s.TenantUsers(ctx, uid)
	if err != nil {
		return err
	}
	verb := map[bool]string{true: "LOCK", false: "UNLOCK"}[lock]
	for _, u := range us {
		if _, err := s.db.ExecContext(ctx, `ALTER USER ?@? ACCOUNT `+verb, u.User, u.Host); err != nil {
			return fmt.Errorf("%s %s: %w", strings.ToLower(verb), u.User, err)
		}
	}
	if !lock {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM information_schema.processlist WHERE user LIKE ?`, tenantUserLike(uid))
	if err != nil {
		return err
	}
	ids, err := collectIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var me *mysql.MySQLError
		// 1094: the connection ended meanwhile.
		if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`KILL %d`, id)); err != nil && !(errors.As(err, &me) && me.Number == 1094) {
			return fmt.Errorf("disconnect: %w", err)
		}
	}
	return nil
}

func collectIDs(rows *sql.Rows) ([]int64, error) {
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// A newly created user gets an unguessable password until the real one arrives.
func randomPlaceholderPassword() string {
	return "Op!" + randHex(24) // mixed classes so validate_password accepts it
}

// ProcessEntry represents one active MySQL connection belonging strictly to the tenant.
type ProcessEntry struct {
	ID      int64  `json:"id"`
	User    string `json:"user"`
	Host    string `json:"host"`
	DB      string `json:"db"`
	Command string `json:"command"`
	TimeSec int64  `json:"time_sec"`
	State   string `json:"state"`
	Info    string `json:"info"`
}

// ProcessList returns active queries belonging exclusively to tenant uid (t<uid>\_%).
func (s *Store) ProcessList(ctx context.Context, uid uint32) ([]ProcessEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ID, USER, HOST, COALESCE(DB, ''), COMMAND, TIME, COALESCE(STATE, ''), COALESCE(LEFT(INFO, 250), '')
		  FROM information_schema.PROCESSLIST
		 WHERE USER LIKE ?
		 ORDER BY TIME DESC`, tenantUserLike(uid))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProcessEntry
	for rows.Next() {
		var p ProcessEntry
		if err := rows.Scan(&p.ID, &p.User, &p.Host, &p.DB, &p.Command, &p.TimeSec, &p.State, &p.Info); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// KillProcess terminates connection id only after verifying the session user belongs to tenant uid.
func (s *Store) KillProcess(ctx context.Context, uid uint32, id int64) error {
	if id <= 0 {
		return fmt.Errorf("%w: process id %d", ErrInvalid, id)
	}
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT USER FROM information_schema.PROCESSLIST WHERE ID = ? AND USER LIKE ?`,
		id, tenantUserLike(uid)).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: process %d not owned by tenant", ErrInvalid, id)
	}
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, fmt.Sprintf(`KILL %d`, id))
	return err
}

// NormalizeRemoteHost converts IP/CIDR/localhost/% input into a MySQL-safe host/netmask pattern.
// For example, "198.51.100.0/24" becomes "198.51.100.0/255.255.255.0".
func NormalizeRemoteHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" || h == "localhost" || h == "%" {
		if h == "" {
			return "localhost", nil
		}
		return h, nil
	}
	if strings.Contains(h, "/") {
		pfx, err := netip.ParsePrefix(h)
		if err != nil || !pfx.Addr().Is4() {
			return "", fmt.Errorf("%w: remote host CIDR %q (IPv4 CIDR or IP required)", ErrInvalid, raw)
		}
		masked := pfx.Masked()
		bits := masked.Bits()
		mask := ^uint32(0) << (32 - bits)
		if bits == 0 {
			mask = 0
		}
		return fmt.Sprintf("%s/%d.%d.%d.%d", masked.Addr().String(), byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask)), nil
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.String(), nil
	}
	if reHost.MatchString(h) {
		return h, nil
	}
	return "", fmt.Errorf("%w: remote host %q", ErrInvalid, raw)
}
