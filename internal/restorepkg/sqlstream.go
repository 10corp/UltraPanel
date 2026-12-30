package restorepkg

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
)

var (
	reDefinerClause = regexp.MustCompile("(?i)DEFINER\\s*=\\s*(?:`[^`]+`|'[^']*'|\"[^\"]*\"|\\S+)@`?(?:[^`\\s*]+|%)`?")
	reCreateUseDB   = regexp.MustCompile("(?i)^(?:/\\*![0-9]+\\s+)?(?:CREATE\\s+DATABASE|DROP\\s+DATABASE|USE)\\b")
	reNoAutoUser    = regexp.MustCompile(`(?i),?\bNO_AUTO_CREATE_USER\b,?`)
)

type portableSQLReader struct {
	br  *bufio.Reader
	buf bytes.Buffer
	eof bool
}

// NewPortableSQLReader wraps r and transforms a MySQL dump stream line-by-line so dumps
// from any UltraPanel / Percona / MySQL version load safely into a target tenant database
// under a different UID without CREATE DATABASE, USE, or cross-user DEFINER errors.
func NewPortableSQLReader(r io.Reader) io.Reader {
	return &portableSQLReader{br: bufio.NewReaderSize(r, 128<<10)}
}

func sanitizeSQLLine(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if reCreateUseDB.MatchString(trimmed) {
		return "", false
	}
	if strings.Contains(strings.ToUpper(line), "DEFINER") {
		line = reDefinerClause.ReplaceAllString(line, "DEFINER=CURRENT_USER")
	}
	if strings.Contains(strings.ToUpper(line), "NO_AUTO_CREATE_USER") {
		line = reNoAutoUser.ReplaceAllStringFunc(line, func(match string) string {
			if strings.HasPrefix(match, ",") && strings.HasSuffix(match, ",") {
				return ","
			}
			return ""
		})
	}
	return line, true
}

func (p *portableSQLReader) Read(out []byte) (int, error) {
	for p.buf.Len() == 0 {
		if p.eof {
			return 0, io.EOF
		}
		line, err := p.br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if errors.Is(err, io.EOF) {
			p.eof = true
		}
		if line != "" {
			if cleaned, keep := sanitizeSQLLine(line); keep {
				p.buf.WriteString(cleaned)
			}
		}
	}
	return p.buf.Read(out)
}

// DatabaseLoader streams sanitized SQL dump data into the destination database.
type DatabaseLoader interface {
	StreamLoad(ctx context.Context, dbName string, r io.Reader) error
}

var reSafeTargetDB = regexp.MustCompile(`^t[0-9]+_[a-z0-9_]{1,48}$`)

// MySQLLoader pipes SQL directly into the local Percona Server via mysql CLI without creating temp files.
type MySQLLoader struct {
	Socket         string
	User           string
	EnsureDatabase bool // prepend CREATE DATABASE IF NOT EXISTS + USE so restores never race panel-agent
}

func (l MySQLLoader) args(dbName string) ([]string, error) {
	if !reSafeTargetDB.MatchString(dbName) {
		return nil, fmt.Errorf("restorepkg: invalid target database name %q", dbName)
	}
	args := []string{
		"--no-defaults",
		"--binary-mode",
		"--local-infile=0",
		"--default-character-set=utf8mb4",
	}
	if l.Socket != "" {
		args = append(args, "--socket="+l.Socket)
	}
	if l.User != "" {
		args = append(args, "--user="+l.User)
	}
	if !l.EnsureDatabase {
		args = append(args, "--", dbName)
	}
	return args, nil
}

func (l MySQLLoader) StreamLoad(ctx context.Context, dbName string, r io.Reader) error {
	args, err := l.args(dbName)
	if err != nil {
		return err
	}
	stdin := r
	if l.EnsureDatabase {
		prologue := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;\nUSE `%s`;\n", dbName, dbName)
		stdin = io.MultiReader(strings.NewReader(prologue), r)
	}
	cmd := exec.CommandContext(ctx, "mysql", args...)
	cmd.Stdin = stdin
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("mysql client binary not found")
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}
