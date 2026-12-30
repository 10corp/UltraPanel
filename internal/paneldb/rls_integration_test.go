//go:build integration

package paneldb

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func dsnForRole(t *testing.T, baseDSN, role, password string) string {
	t.Helper()
	if strings.HasPrefix(baseDSN, "postgres://") || strings.HasPrefix(baseDSN, "postgresql://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			t.Fatalf("parse ULTRAPANEL_TEST_PG_DSN: %v", err)
		}
		u.User = url.UserPassword(role, password)
		return u.String()
	}
	// Keyword/value DSN fallback: override user and password cleanly.
	cfg, err := pgx.ParseConfig(baseDSN)
	if err != nil {
		t.Fatalf("parse key/value DSN: %v", err)
	}
	host := cfg.Host
	if cfg.Port > 0 && !strings.HasPrefix(host, "/") {
		host = fmt.Sprintf("%s:%d", host, cfg.Port)
	}
	ssl := os.Getenv("ULTRAPANEL_TEST_PG_SSLMODE")
	if ssl == "" {
		ssl = "disable"
	}
	if cfg.TLSConfig != nil && ssl == "disable" {
		ssl = "require"
	}
	return fmt.Sprintf("host=%s user=%s password=%s dbname=%s sslmode=%s",
		host, role, password, cfg.Database, ssl)
}

func openSingleConnPool(t *testing.T, dsn string) *DB {
	t.Helper()
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse pool config: %v", err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect role pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping role pool: %v", err)
	}
	return &DB{Pool: pool}
}

func TestIntegrationSplitRolesAndFailClosedRLS(t *testing.T) {
	adminDB := openTestDB(t)
	ctx := context.Background()
	baseDSN := os.Getenv("ULTRAPANEL_TEST_PG_DSN")

	if _, err := adminDB.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	const appPass = "UltraTestAppPass_1234"
	const roPass = "UltraTestROPass_1234"

	setupSQL := `
		DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
				EXECUTE format('CREATE ROLE panel_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', '` + appPass + `');
			ELSE
				EXECUTE format('ALTER ROLE panel_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', '` + appPass + `');
			END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
				EXECUTE format('CREATE ROLE panel_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', '` + roPass + `');
			ELSE
				EXECUTE format('ALTER ROLE panel_readonly WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', '` + roPass + `');
			END IF;
		END $$;
		REVOKE ALL ON SCHEMA public FROM PUBLIC;
		GRANT USAGE ON SCHEMA public TO panel_app, panel_readonly;
		GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO panel_app;
		GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO panel_app;
		REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM panel_app;
		GRANT SELECT ON ALL TABLES IN SCHEMA public TO panel_readonly;
	`
	if _, err := adminDB.Pool.Exec(ctx, setupSQL); err != nil {
		t.Fatalf("provision split roles: %v", err)
	}

	appDB := openSingleConnPool(t, dsnForRole(t, baseDSN, "panel_app", appPass))
	roDB := openSingleConnPool(t, dsnForRole(t, baseDSN, "panel_readonly", roPass))

	// Seed Reseller A + Tenant A1, Reseller B + Tenant B1, and Class 1-3 rows using admin ScopeAll().
	var nodeID, fsID, planID, rpID string
	var resAID, resBID, acctAID, acctBID, domAID, domBID, zoneAID, zoneBID string
	if err := adminDB.Pool.QueryRow(ctx, `INSERT INTO nodes (hostname, roles, grpc_endpoint) VALUES ('rls-web1.example.net', '{web,dns,mail,db}', 'web1:7443') RETURNING id::text`).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err := adminDB.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fsID); err != nil {
		t.Fatal(err)
	}
	if err := adminDB.Pool.QueryRow(ctx, `INSERT INTO plans (name, feature_set_id, disk_mb, max_domains, max_databases, max_mailboxes) VALUES ('RLSPlan', $1, 1000, 10, 10, 10) RETURNING id::text`, fsID).Scan(&planID); err != nil {
		t.Fatal(err)
	}
	if err := adminDB.Pool.QueryRow(ctx, `INSERT INTO reseller_packages (name, max_accounts, max_disk_mb, allowed_plan_ids) VALUES ('RLSRPkg', 50, 50000, ARRAY[$1]::uuid[]) RETURNING id::text`, planID).Scan(&rpID); err != nil {
		t.Fatal(err)
	}
	resAID, err := adminDB.CreateReseller(ctx, "reseller_a", "resa@example.net", "$2a$04$abcdefghijklmnopqrstuv", rpID)
	if err != nil {
		t.Fatal(err)
	}
	resBID, err = adminDB.CreateReseller(ctx, "reseller_b", "resb@example.net", "$2a$04$abcdefghijklmnopqrstuv", rpID)
	if err != nil {
		t.Fatal(err)
	}
	acctAID, _, err = adminDB.CreateAccount(ctx, AccountInput{
		Username: "tenanta", Email: "ta@example.net", PasswordHash: "$2a$04$abcdefghijklmnopqrstuv",
		PlanID: planID, NodeID: nodeID, ResellerID: resAID,
	})
	if err != nil {
		t.Fatal(err)
	}
	acctBID, _, err = adminDB.CreateAccount(ctx, AccountInput{
		Username: "tenantb", Email: "tb@example.net", PasswordHash: "$2a$04$abcdefghijklmnopqrstuv",
		PlanID: planID, NodeID: nodeID, ResellerID: resBID,
	})
	if err != nil {
		t.Fatal(err)
	}

	domAID, err = adminDB.CreateSite(ctx, AllAccounts, SiteInput{AccountID: acctAID, Name: "a.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	domBID, err = adminDB.CreateSite(ctx, AllAccounts, SiteInput{AccountID: acctBID, Name: "b.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	zoneAID, _, err = adminDB.CreateDNSZone(ctx, AllAccounts, domAID, []string{"ns1.example.net", "ns2.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	zoneBID, _, err = adminDB.CreateDNSZone(ctx, AllAccounts, domBID, []string{"ns1.example.net", "ns2.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	// Shared global WP preset (account_id IS NULL) + Tenant A WP preset.
	if _, err := adminDB.CreateWPPreset(ctx, WPPresetBundle{Name: "global-security", Plugins: []string{"wordfence"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.CreateWPPreset(ctx, WPPresetBundle{AccountID: acctAID, Name: "tenant-a-only", Plugins: []string{"akismet"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.Pool.Exec(ctx, `INSERT INTO audit_log (via, action) VALUES ('api', 'test.seed')`); err != nil {
		t.Fatal(err)
	}
	// Seed mixed-scope DNS provider profiles (admin, Reseller A, Tenant A).
	sealFake := func(plain, _ []byte) ([]byte, error) { return append([]byte("sealed:"), plain...), nil }
	if _, err := adminDB.CreateDNSProviderProfile(ctx, AllAccounts, DNSProviderProfileInput{
		OwnerScope:  "admin",
		Provider:    "cloudflare",
		DisplayName: "Global CF",
		IsDefault:   true,
		Credentials: map[string]string{"api_token": "cf-admin-token-1234567890abcdef"},
	}, sealFake); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.CreateDNSProviderProfile(ctx, OnlyReseller(resAID), DNSProviderProfileInput{
		OwnerScope:  "reseller",
		ResellerID:  resAID,
		Provider:    "hetzner",
		DisplayName: "Reseller A Hetzner",
		Credentials: map[string]string{"api_token": "hz-reseller-token-123456"},
	}, sealFake); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.CreateDNSProviderProfile(ctx, OnlyAccount(acctAID), DNSProviderProfileInput{
		OwnerScope:  "account",
		AccountID:   acctAID,
		Provider:    "digitalocean",
		DisplayName: "Tenant A DO",
		Credentials: map[string]string{"api_token": "do-tenant-a-token-123456"},
	}, sealFake); err != nil {
		t.Fatal(err)
	}

	// (1) Unset GUCs -> 0 rows & INSERT blocked for panel_app and panel_readonly.
	for _, rdb := range []struct {
		name string
		db   *DB
	}{{"panel_app", appDB}, {"panel_readonly", roDB}} {
		for _, q := range []string{
			`SELECT count(*) FROM accounts`,
			`SELECT count(*) FROM domains`,
			`SELECT count(*) FROM certificates`,
			`SELECT count(*) FROM dns_records`,
			`SELECT count(*) FROM wp_preset_bundles`,
			`SELECT count(*) FROM dns_provider_profiles`,
		} {
			var n int
			if err := rdb.db.Pool.QueryRow(ctx, q).Scan(&n); err != nil {
				t.Fatalf("%s unset GUC query %s: %v", rdb.name, q, err)
			}
			if n != 0 {
				t.Fatalf("%s unset GUC %s returned %d rows, want 0", rdb.name, q, n)
			}
		}
	}
	if _, err := appDB.Pool.Exec(ctx, `INSERT INTO dns_records (zone_id, name, type, ttl, content) VALUES ($1, 'unscoped', 'A', 300, '192.0.2.10')`, zoneAID); err == nil {
		t.Fatal("expected panel_app INSERT without scope GUC to fail RLS")
	}

	// (2) Tenant A isolated from Tenant B (Class 1, 2, 3).
	sitesA, err := appDB.ListSites(ctx, OnlyAccount(acctAID))
	if err != nil || len(sitesA) != 1 || sitesA[0].AccountID != acctAID {
		t.Fatalf("Tenant A ListSites = %+v, err=%v", sitesA, err)
	}
	if _, err := appDB.DeleteSite(ctx, OnlyAccount(acctAID), domBID); err == nil {
		t.Fatal("expected Tenant A DeleteSite on Tenant B domain to be rejected")
	}
	if _, _, err := appDB.DNSZoneByID(ctx, OnlyAccount(acctAID), zoneBID); err == nil {
		t.Fatal("expected Tenant A DNSZoneByID on Tenant B zone to fail")
	}
	// Attempting cross-tenant INSERT into Tenant B's Class 2 table while scoped to Tenant A must fail RLS.
	if err := appDB.InScopedTx(ctx, OnlyAccount(acctAID), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO dns_records (zone_id, name, type, ttl, content) VALUES ($1, 'evil', 'A', 300, '192.0.2.99')`, zoneBID)
		return err
	}); err == nil {
		t.Fatal("expected cross-tenant INSERT into dns_records to fail RLS WITH CHECK")
	}
	// Tenant A sees global preset + own preset, and cannot delete/insert global NULL preset.
	presetsA, err := appDB.ListWPPresets(ctx, OnlyAccount(acctAID))
	if err != nil || len(presetsA) != 2 {
		t.Fatalf("Tenant A ListWPPresets = %d (%v), want 2", len(presetsA), err)
	}
	if err := appDB.InScopedTx(ctx, OnlyAccount(acctAID), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO wp_preset_bundles (account_id, name, plugins, themes) VALUES (NULL, 'evil-global', '{}', '{}')`)
		return err
	}); err == nil {
		t.Fatal("expected Tenant A INSERT of NULL wp_preset_bundles row to fail RLS WITH CHECK")
	}
	// Tenant A sees ONLY its own dns_provider_profiles row (never admin or reseller/other tenant) and cannot insert admin/Tenant B profile.
	dnsProfsA, err := appDB.ListDNSProviderProfiles(ctx, OnlyAccount(acctAID))
	if err != nil || len(dnsProfsA) != 1 || dnsProfsA[0].AccountID != acctAID {
		t.Fatalf("Tenant A ListDNSProviderProfiles = %+v (%v), want 1 account profile", dnsProfsA, err)
	}
	if err := appDB.InScopedTx(ctx, OnlyAccount(acctAID), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO dns_provider_profiles (owner_scope, provider, display_name, secret_enc) VALUES ('admin', 'cloudflare', 'evil', '\x01')`)
		return err
	}); err == nil {
		t.Fatal("expected Tenant A INSERT of admin dns_provider_profiles row to fail RLS WITH CHECK")
	}

	// (3) Reseller A isolated from Reseller B.
	acctsRA, err := appDB.ListAccounts(ctx, OnlyReseller(resAID))
	if err != nil || len(acctsRA) != 1 || acctsRA[0].ID != acctAID {
		t.Fatalf("Reseller A ListAccounts = %+v, err=%v", acctsRA, err)
	}
	dnsProfsRA, err := appDB.ListDNSProviderProfiles(ctx, OnlyReseller(resAID))
	if err != nil || len(dnsProfsRA) != 2 {
		t.Fatalf("Reseller A ListDNSProviderProfiles = %d (%v), want 2 (reseller + Tenant A)", len(dnsProfsRA), err)
	}
	if _, _, err := appDB.DNSZoneByID(ctx, OnlyReseller(resAID), zoneBID); err == nil {
		t.Fatal("expected Reseller A access to Reseller B's tenant zone to fail")
	}

	// (4) MaxConns=1 pool after ScopeAll() tx resets transaction-local GUCs completely.
	var seenAll int
	if err := appDB.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&seenAll)
	}); err != nil || seenAll != 2 {
		t.Fatalf("ScopeAll count = %d, err=%v", seenAll, err)
	}
	var afterLeak int
	if err := appDB.Pool.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&afterLeak); err != nil {
		t.Fatal(err)
	}
	if afterLeak != 0 {
		t.Fatalf("MaxConns=1 pool leaked scope GUCs after ScopeAll tx: saw %d rows, want 0", afterLeak)
	}

	// (5) panel_app denied DDL and denied UPDATE/DELETE on audit_log.
	for _, stmt := range []string{
		`CREATE TABLE public.should_fail (id int)`,
		`ALTER TABLE public.plans ADD COLUMN pwn text`,
		`DROP TABLE public.firewall_rules`,
		`UPDATE public.audit_log SET action = 'tampered'`,
		`DELETE FROM public.audit_log`,
	} {
		if _, err := appDB.Pool.Exec(ctx, stmt); err == nil {
			t.Fatalf("expected panel_app statement to be denied: %s", stmt)
		}
	}

	// (6) panel_readonly sees data only when scoped and is denied ALL writes.
	var roCount int
	if err := roDB.InScopedReadTx(ctx, OnlyAccount(acctAID), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&roCount)
	}); err != nil || roCount != 1 {
		t.Fatalf("panel_readonly scoped read = %d, err=%v", roCount, err)
	}
	for _, stmt := range []string{
		`INSERT INTO audit_log (via, action) VALUES ('api', 'ro.insert')`,
		`UPDATE plans SET description = 'ro.tamper'`,
		`DELETE FROM rate_limits`,
	} {
		if _, err := roDB.Pool.Exec(ctx, stmt); err == nil {
			t.Fatalf("expected panel_readonly write to be denied: %s", stmt)
		}
	}
}
