package pkgacct

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
)

var reSafeDBIdent = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// MySQLDumper streams consistent InnoDB logical dumps from Percona Server for MySQL 9.7
// without CREATE DATABASE or USE statements so destination restores are UID/name agnostic.
type MySQLDumper struct {
	Socket string
	User   string
}

func (d MySQLDumper) args(dbName string) ([]string, error) {
	if !reSafeDBIdent.MatchString(dbName) {
		return nil, fmt.Errorf("pkgacct: invalid database identifier %q", dbName)
	}
	args := []string{"--single-transaction", "--no-tablespaces", "--no-create-db", "--routines", "--triggers", "--events"}
	if d.Socket != "" {
		args = append(args, "--socket="+d.Socket)
	}
	if d.User != "" {
		args = append(args, "--user="+d.User)
	}
	args = append(args, "--", dbName)
	return args, nil
}

func (d MySQLDumper) StreamDump(ctx context.Context, dbName string, w io.Writer) error {
	args, err := d.args(dbName)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "mysqldump", args...)
	var stderr bytes.Buffer
	cmd.Stdout = w
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("mysqldump binary not found")
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return err
	}
	return nil
}
