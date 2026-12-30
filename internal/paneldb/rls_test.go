package paneldb

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestScopeHelpersAndGUCValues(t *testing.T) {
	acctA := "11111111-1111-4111-8111-111111111111"
	resB := "22222222-2222-4222-8222-222222222222"

	if !ScopeAll().IsAll() || !AllAccounts.IsAll() {
		t.Fatal("ScopeAll/AllAccounts must report IsAll() == true")
	}
	if all, acct, res := ScopeAll().gucValues(); all != "true" || acct != "" || res != "" {
		t.Fatalf("ScopeAll().gucValues() = (%q, %q, %q), want (true, '', '')", all, acct, res)
	}

	scAcct := OnlyAccount(acctA)
	if scAcct.IsAll() {
		t.Fatal("OnlyAccount must not be IsAll()")
	}
	if all, acct, res := scAcct.gucValues(); all != "false" || acct != acctA || res != "" {
		t.Fatalf("OnlyAccount.gucValues() = (%q, %q, %q)", all, acct, res)
	}

	scRes := OnlyReseller(resB)
	if all, acct, res := scRes.gucValues(); all != "false" || acct != "" || res != resB {
		t.Fatalf("OnlyReseller.gucValues() = (%q, %q, %q)", all, acct, res)
	}

	// Zero-value and malformed Scope values must fail closed.
	for _, bad := range []Scope{
		{},
		OnlyAccount("not-a-uuid"),
		OnlyAccount("'; DROP TABLE accounts; --"),
		OnlyReseller("bad-reseller-id"),
	} {
		if bad.IsAll() {
			t.Fatalf("bad scope %+v unexpectedly IsAll", bad)
		}
		if all, acct, res := bad.gucValues(); all != "false" || acct != "" || res != "" {
			t.Fatalf("bad scope %+v gucValues = (%q, %q, %q), want fail-closed (false, '', '')", bad, all, acct, res)
		}
	}

	if !ownerScope("").IsAll() {
		t.Fatal("ownerScope(\"\") must return ScopeAll")
	}
	if all, acct, res := ownerScope(acctA).gucValues(); all != "false" || acct != acctA || res != "" {
		t.Fatalf("ownerScope(acct) = (%q, %q, %q)", all, acct, res)
	}
}

func TestMigration0030RLSCoverage(t *testing.T) {
	class1 := []string{
		"accounts", "domains", "databases", "database_users", "mail_domains", "dns_zones",
		"cron_jobs", "usage_samples", "account_moves", "account_imports", "sftp_keys",
		"malware_scans", "malware_findings", "pending_csrs", "custom_certificates",
		"app_deployments", "git_repositories", "dns_ddns_tokens",
		"mail_outbound_incidents", "mail_outbound_scan_findings",
		"wp_vuln_scans", "wp_vuln_findings",
		"account_bandwidth_monthly",
	}
	class2 := []string{
		"certificates", "database_grants", "database_remote_hosts", "mailboxes", "mail_aliases",
		"mail_sieve_rules", "mail_migrations", "mail_autoresponders", "dns_records",
	}
	class3 := []string{
		"billing_services", "backup_destinations", "backup_policies", "backup_policy_destinations",
		"backup_runs", "mail_quarantines", "wp_preset_bundles", "dns_provider_profiles",
	}
	class4 := []string{
		"principals", "webauthn_credentials", "api_tokens", "totp_recovery_codes",
		"sessions", "webauthn_challenges", "temp_links",
	}
	class5 := []string{
		"nodes", "feature_sets", "plans", "reseller_packages", "billing_integrations",
		"billing_nonces", "outbox", "jobs", "audit_log", "account_move_cleanup",
		"node_join_tokens", "rate_limits", "firewall_rules", "event_hooks",
		"notification_channels", "panel_branding", "captcha_settings",
		"mail_security_settings", "dns_cluster_peers", "dns_zone_templates",
		"panel_profile_settings", "watchdog_settings", "watchdog_incidents",
		"platform_php_settings", "wp_vuln_advisories", "wp_vuln_sync_state",
	}

	known := map[string]int{}
	for _, tbl := range class1 {
		known[tbl] = 1
	}
	for _, tbl := range class2 {
		known[tbl] = 2
	}
	for _, tbl := range class3 {
		known[tbl] = 3
	}
	for _, tbl := range class4 {
		known[tbl] = 4
	}
	for _, tbl := range class5 {
		known[tbl] = 5
	}

	reCreateTable := regexp.MustCompile(`(?i)CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)`)
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	discovered := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reCreateTable.FindAllStringSubmatch(string(raw), -1) {
			tbl := strings.ToLower(m[1])
			discovered[tbl] = true
			if _, ok := known[tbl]; !ok {
				t.Fatalf("table %q (from %s) is not classified in Classes 1-5; update 0030/future RLS migration and this audit list", tbl, e.Name())
			}
		}
	}
	for tbl := range known {
		if !discovered[tbl] {
			t.Fatalf("classified table %q was not found in migrations/*.sql", tbl)
		}
	}

	rlsSQLBytes, err := fs.ReadFile(migrationsFS, "migrations/0030_security_rls.sql")
	if err != nil {
		t.Fatal(err)
	}
	rls0031Bytes, err := fs.ReadFile(migrationsFS, "migrations/0031_dns_providers.sql")
	if err != nil {
		t.Fatal(err)
	}
	rls0034Bytes, err := fs.ReadFile(migrationsFS, "migrations/0034_mail_outbound_malware.sql")
	if err != nil {
		t.Fatal(err)
	}
	rls0042Bytes, err := fs.ReadFile(migrationsFS, "migrations/0042_wp_cve_scanner.sql")
	if err != nil {
		t.Fatal(err)
	}
	rls0043Bytes, err := fs.ReadFile(migrationsFS, "migrations/0043_reseller_cpanel_parity.sql")
	if err != nil {
		t.Fatal(err)
	}
	rlsSQL := string(rlsSQLBytes)
	combinedRLSSQL := rlsSQL + "\n" + string(rls0031Bytes) + "\n" + string(rls0034Bytes) + "\n" + string(rls0042Bytes) + "\n" + string(rls0043Bytes)

	// Verify helpers exist and audit_log mutations are revoked from panel_app.
	for _, needle := range []string{
		"CREATE OR REPLACE FUNCTION public.app_is_scope_all()",
		"CREATE OR REPLACE FUNCTION public.app_scope_account_id()",
		"CREATE OR REPLACE FUNCTION public.app_scope_reseller_id()",
		"CREATE OR REPLACE FUNCTION public.app_account_in_scope(target_id uuid)",
		"REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM panel_app",
	} {
		if !strings.Contains(rlsSQL, needle) {
			t.Fatalf("0030_security_rls.sql missing required statement: %s", needle)
		}
	}

	// Verify Class 1-3 tables all receive ENABLE + FORCE ROW LEVEL SECURITY + USING/WITH CHECK.
	for _, tbl := range append(append([]string{}, class2...), class3...) {
		if !strings.Contains(combinedRLSSQL, "ALTER TABLE public."+tbl+" ENABLE ROW LEVEL SECURITY;") {
			t.Fatalf("RLS migrations missing ENABLE ROW LEVEL SECURITY for %s", tbl)
		}
		if !strings.Contains(combinedRLSSQL, "ALTER TABLE public."+tbl+" FORCE ROW LEVEL SECURITY;") {
			t.Fatalf("RLS migrations missing FORCE ROW LEVEL SECURITY for %s", tbl)
		}
	}
	if !strings.Contains(rlsSQL, "ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;") ||
		!strings.Contains(rlsSQL, "ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;") {
		t.Fatal("0030_security_rls.sql missing ENABLE/FORCE RLS on accounts")
	}
	for _, tbl := range class1 {
		if tbl == "accounts" {
			continue
		}
		if tbl == "mail_outbound_incidents" || tbl == "mail_outbound_scan_findings" ||
			tbl == "wp_vuln_scans" || tbl == "wp_vuln_findings" ||
			tbl == "account_bandwidth_monthly" {
			if !strings.Contains(combinedRLSSQL, "ALTER TABLE public."+tbl+" ENABLE ROW LEVEL SECURITY;") ||
				!strings.Contains(combinedRLSSQL, "ALTER TABLE public."+tbl+" FORCE ROW LEVEL SECURITY;") {
				t.Fatalf("RLS migrations missing ENABLE/FORCE RLS for %s", tbl)
			}
			continue
		}
		if !strings.Contains(rlsSQL, "'"+tbl+"'") {
			t.Fatalf("0030_security_rls.sql missing Class 1 table %q in class1_tables list", tbl)
		}
	}

	// Ensure accounts policy does not call app_account_in_scope (would recurse).
	accStart := strings.Index(rlsSQL, "CREATE POLICY accounts_scope_isolation")
	accEnd := strings.Index(rlsSQL[accStart:], ";")
	if accStart < 0 || accEnd < 0 {
		t.Fatal("cannot locate accounts_scope_isolation policy")
	}
	if strings.Contains(rlsSQL[accStart:accStart+accEnd], "app_account_in_scope") {
		t.Fatal("accounts_scope_isolation must not call app_account_in_scope (infinite recursion hazard)")
	}

	// Class 4 & 5 tables must not have RLS enabled in this pass.
	for _, tbl := range append(append([]string{}, class4...), class5...) {
		if strings.Contains(rlsSQL, "ALTER TABLE public."+tbl+" ENABLE ROW LEVEL SECURITY") ||
			strings.Contains(rlsSQL, "ALTER TABLE "+tbl+" ENABLE ROW LEVEL SECURITY") {
			t.Fatalf("Class 4/5 table %s must not have RLS enabled in 0030", tbl)
		}
	}
}

func TestNoUnscopedClass1To3QueriesInPanelDB(t *testing.T) {
	class13 := []string{
		"accounts", "domains", "databases", "database_users", "mail_domains", "dns_zones",
		"cron_jobs", "usage_samples", "account_moves", "account_imports", "sftp_keys",
		"malware_scans", "malware_findings", "pending_csrs", "custom_certificates",
		"app_deployments", "git_repositories", "dns_ddns_tokens",
		"certificates", "database_grants", "database_remote_hosts", "mailboxes", "mail_aliases",
		"mail_sieve_rules", "mail_migrations", "mail_autoresponders", "dns_records",
		"billing_services", "backup_destinations", "backup_policies", "backup_policy_destinations",
		"backup_runs", "mail_quarantines", "wp_preset_bundles", "dns_provider_profiles",
		"mail_outbound_incidents", "mail_outbound_scan_findings",
		"wp_vuln_scans", "wp_vuln_findings",
		"account_bandwidth_monthly",
	}
	reSQLRef := regexp.MustCompile(`(?i)\b(?:FROM|JOIN|INTO|UPDATE|DELETE\s+FROM)\s+(?:public\.)?(` + strings.Join(class13, "|") + `)\b`)

	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		rawSrc, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToUpper(string(rawSrc)), "SET APP.SCOPE_") {
			t.Fatalf("%s uses session-level SET app.scope_*; use transaction-local set_config(..., true) via InScopedTx/InScopedReadTx", name)
		}

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// Pool/InTx directly referencing SQL Class 1-3 tables must not occur outside InScopedTx/InScopedReadTx.
			var usesDirectPool bool
			var sqlLits []string
			var usesTableFor bool
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
						if sel.Sel.Name == "InTx" {
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == "db" {
								usesDirectPool = true
							}
						}
						if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Pool" {
							usesDirectPool = true
						}
					}
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "tableFor" {
						usesTableFor = true
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if unq, err := strconv.Unquote(x.Value); err == nil {
							sqlLits = append(sqlLits, unq)
						}
					}
				}
				return true
			})
			if !usesDirectPool {
				continue
			}
			// Collect identifiers used inside the function (to catch sql constants passed to db.Pool).
			if fn.Name.Name == "InScopedTx" || fn.Name.Name == "InScopedReadTx" || fn.Name.Name == "InTx" {
				continue
			}
			if usesTableFor {
				t.Fatalf("%s:%s calls tableFor with direct db.Pool/db.InTx instead of InScopedTx/InScopedReadTx", name, fn.Name.Name)
			}
			joinedSQL := strings.Join(sqlLits, " ")
			if m := reSQLRef.FindStringSubmatch(joinedSQL); len(m) > 1 {
				t.Fatalf("%s:%s uses direct db.Pool/db.InTx on Class 1-3 table %q; wrap in InScopedReadTx or InScopedTx", name, fn.Name.Name, m[1])
			}
		}
	}
}

func TestMigration0031DNSProvidersRLSCoverage(t *testing.T) {
	b, err := os.ReadFile("migrations/0031_dns_providers.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(b)
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS public.dns_provider_profiles",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"USING (",
		"WITH CHECK (",
		"dns_provider_profiles_acct_idx",
		"dns_provider_profiles_reseller_idx",
		"domains_dns_provider_idx",
		"dns_zones_provider_idx",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("0031_dns_providers.sql missing required RLS/index clause %q", want)
		}
	}
}

func TestMigration0034MailOutboundMalwareRLSCoverage(t *testing.T) {
	b, err := os.ReadFile("migrations/0034_mail_outbound_malware.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(b)
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS public.mail_outbound_incidents",
		"CREATE TABLE IF NOT EXISTS public.mail_outbound_scan_findings",
		"ALTER TABLE public.mail_outbound_incidents ENABLE ROW LEVEL SECURITY;",
		"ALTER TABLE public.mail_outbound_incidents FORCE ROW LEVEL SECURITY;",
		"ALTER TABLE public.mail_outbound_scan_findings ENABLE ROW LEVEL SECURITY;",
		"ALTER TABLE public.mail_outbound_scan_findings FORCE ROW LEVEL SECURITY;",
		"USING (public.app_account_in_scope(account_id))",
		"WITH CHECK (public.app_account_in_scope(account_id))",
		"mail_outbound_incidents_account_idx",
		"mail_outbound_incidents_quarantine_idx",
		"mail_outbound_scan_findings_account_idx",
		"mail_outbound_scan_findings_incident_idx",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("0034_mail_outbound_malware.sql missing required RLS/index clause %q", want)
		}
	}
}
