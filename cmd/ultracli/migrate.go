package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/10corp/ultrapanel/internal/paneldb"
)

const defaultMigratorEnvPath = "/etc/ultrapanel/migrator.env"

func (c *apiClient) runMigrate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	envFile := fs.String("env", "", "path to root-only migrator env file (default /etc/ultrapanel/migrator.env)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL migrator DSN (overrides env file)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dsn, src, err := resolveMigratorDSN(*dsnFlag, *envFile)
	if err != nil {
		return err
	}
	db, err := paneldb.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("migrate connect (%s): %w", src, err)
	}
	defer db.Close()

	applied, err := db.Migrate(ctx)
	if err != nil {
		return fmt.Errorf("migrate apply: %w", err)
	}
	return c.printOut(map[string]any{
		"migrated": true,
		"source":   src,
		"applied":  applied,
		"count":    len(applied),
	})
}

func resolveMigratorDSN(dsnFlag, envFile string) (dsn, source string, err error) {
	if v := strings.TrimSpace(dsnFlag); v != "" {
		return v, "flag:--dsn", nil
	}
	if strings.TrimSpace(envFile) != "" {
		v, err := loadMigratorDSNFromEnvFile(envFile)
		if err != nil {
			return "", envFile, err
		}
		return v, envFile, nil
	}
	if v := strings.TrimSpace(os.Getenv("ULTRAPANEL_MIGRATOR_DSN")); v != "" {
		return v, "env:ULTRAPANEL_MIGRATOR_DSN", nil
	}
	if _, err := os.Stat(defaultMigratorEnvPath); err == nil {
		v, err := loadMigratorDSNFromEnvFile(defaultMigratorEnvPath)
		if err != nil {
			return "", defaultMigratorEnvPath, err
		}
		return v, defaultMigratorEnvPath, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", defaultMigratorEnvPath, err
	}
	return "", "", errors.New("migrate: set -dsn, ULTRAPANEL_MIGRATOR_DSN, or create /etc/ultrapanel/migrator.env (0600)")
}

func loadMigratorDSNFromEnvFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%s has overly permissive mode %04o (must not be group/world readable)", path, perm)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		vals[k] = v
	}
	if err := sc.Err(); err != nil {
		return "", fmt.Errorf("scan %s: %w", path, err)
	}
	if dsn := strings.TrimSpace(vals["ULTRAPANEL_MIGRATOR_DSN"]); dsn != "" {
		return dsn, nil
	}
	if dsn := strings.TrimSpace(vals["ULTRAPANEL_PG_DSN"]); dsn != "" {
		return dsn, nil
	}
	return "", fmt.Errorf("%s does not define ULTRAPANEL_MIGRATOR_DSN", path)
}
