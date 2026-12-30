package wp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWPCLICommandsAndStagingClone(t *testing.T) {
	var calls []string
	mgr := Manager{
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return exec.CommandContext(ctx, "true")
		},
	}

	home := t.TempDir()
	srcDoc := filepath.Join(home, "100001", "public_html")
	if err := os.MkdirAll(srcDoc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDoc, "wp-config.php"), []byte("<?php // wp"), 0o644); err != nil {
		t.Fatal(err)
	}

	src := ExecSpec{UID: 100001, PHPVersion: "8.4", HomeRoot: home, Docroot: "public_html"}
	dst := ExecSpec{UID: 100001, PHPVersion: "8.4", HomeRoot: home, Docroot: "sites/staging"}

	if err := mgr.Install(context.Background(), src, InstallInput{
		SiteURL: "https://example.com", Title: "My Site",
		AdminUser: "wpadmin", AdminPass: "StrongPass123!", AdminEmail: "a@example.com",
		DBName: "t100001_wp", DBUser: "t100001_wp", DBPass: "dbpass",
	}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(calls) != 3 || !strings.Contains(calls[0], "podman exec -i up-php-fpm-84-100001 wp") {
		t.Fatalf("unexpected container wp calls: %v", calls)
	}
	if strings.Contains(calls[1], "--dbpass=") || !strings.Contains(calls[1], "--prompt=dbpass") {
		t.Fatalf("DB password must not appear in argv: %s", calls[1])
	}
	if strings.Contains(calls[2], "StrongPass123!") || !strings.Contains(calls[2], "--prompt=admin_password") {
		t.Fatalf("admin password must not appear in argv: %s", calls[2])
	}

	if _, err := mgr.Update(context.Background(), src, "all"); err != nil {
		t.Fatalf("Update all: %v", err)
	}
	if err := mgr.CloneToStaging(context.Background(), src, dst, "https://example.com", "https://staging.example.com"); err != nil {
		t.Fatalf("CloneToStaging: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "100001", "sites", "staging", "wp-config.php")); err != nil {
		t.Fatalf("staging file missing: %v", err)
	}

	// Reject dangerous or invalid subcommands / arguments.
	if _, err := mgr.SafeCommand(context.Background(), src, []string{"eval-file", "/tmp/x"}); err == nil {
		t.Fatal("expected blocked wp-cli subcommand")
	}
	if _, err := mgr.SafeCommand(context.Background(), src, []string{"plugin", "list;id"}); err == nil {
		t.Fatal("expected shell char rejection")
	}
	// Reject newline in DB/admin passwords (stdin prompt injection defense).
	if err := mgr.Install(context.Background(), src, InstallInput{
		SiteURL: "https://example.com", Title: "My Site",
		AdminUser: "wpadmin", AdminPass: "StrongPass\nInjected", AdminEmail: "a@example.com",
		DBName: "t100001_wp", DBUser: "t100001_wp", DBPass: "dbpass",
	}); err == nil {
		t.Fatal("expected newline in admin password to be rejected")
	}
	// Reject dangerous WP-CLI flags.
	if _, err := mgr.SafeCommand(context.Background(), src, []string{"core", "version", "--require=/tmp/evil.php"}); err == nil {
		t.Fatal("expected --require flag to be rejected")
	}
	if _, err := mgr.SafeCommand(context.Background(), src, []string{"db", "query", "SELECT"}); err == nil {
		t.Fatal("expected db query to be rejected")
	}
}

func TestAutoLoginToken(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tok, err := CreateAutoLogin("https://example.com", "wpadmin", []byte("0123456789abcdef"), time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tok.URL, "wp-login.php?up_wp_sso="+tok.TokenID+".") || !strings.Contains(tok.MUPlugin, "hash_equals") {
		t.Fatalf("unexpected SSO output: %+v", tok)
	}
}

func TestScanInstallationsDebugMaintenancePresetsAndPreview(t *testing.T) {
	home := t.TempDir()
	verDir := filepath.Join(home, "100001", "public_html", "wp-includes")
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(home, "100001", "public_html", "wp-config.php"), []byte("<?php"), 0o644)
	_ = os.WriteFile(filepath.Join(verDir, "version.php"), []byte("<?php $wp_version = '6.7.2';"), 0o644)

	scans, err := ScanInstallations(home, 100001)
	if err != nil {
		t.Fatalf("ScanInstallations: %v", err)
	}
	if len(scans) != 1 || scans[0].Docroot != "public_html" || scans[0].Version != "6.7.2" {
		t.Fatalf("unexpected scan results: %+v", scans)
	}

	var calls []string
	mgr := Manager{
		Command: func(ctx context.Context, name string, args ...string) *exec.Cmd {
			calls = append(calls, strings.Join(args, " "))
			return exec.CommandContext(ctx, "true")
		},
	}
	spec := ExecSpec{UID: 100001, PHPVersion: "8.4", HomeRoot: home, Docroot: "public_html"}
	if _, err := mgr.SetDebug(context.Background(), spec, true); err != nil {
		t.Fatalf("SetDebug: %v", err)
	}
	if _, err := mgr.SetMaintenance(context.Background(), spec, true); err != nil {
		t.Fatalf("SetMaintenance: %v", err)
	}
	if _, err := mgr.ApplyPreset(context.Background(), spec, []string{"redis-cache", "litespeed-cache"}, []string{"astra"}); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if _, err := mgr.ApplyPreset(context.Background(), spec, []string{"bad;slug"}, nil); err == nil {
		t.Fatal("expected invalid plugin slug rejected")
	}
	if prev, err := BuildPreviewSubdomain("shop.example.com", "preview.myhost.net"); err != nil || prev != "shop-example-com.preview.myhost.net" {
		t.Fatalf("unexpected preview domain: %q err=%v", prev, err)
	}
}
