//go:build integration

package paneldb

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
	"github.com/10corp/ultrapanel/internal/secretbox"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestIntegrationPortableExportAndRestore(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.Migrate(ctx)
	must(err)
	box, err := secretbox.New(make([]byte, 32))
	must(err)

	var fs string
	must(db.Pool.QueryRow(ctx, `SELECT id::text FROM feature_sets WHERE name = 'default'`).Scan(&fs))
	planSrc, err := db.CreatePlan(ctx, PlanInput{
		Name: "SrcPlan", FeatureSetID: fs, MaxDomains: 10, MaxDatabases: 5, MaxMailboxes: 10, ValkeyMaxMB: 256,
		PHPVersions: []string{"8.0", "8.3"},
	})
	must(err)
	planDst, err := db.CreatePlan(ctx, PlanInput{
		Name: "DstPlan", FeatureSetID: fs, MaxDomains: 10, MaxDatabases: 5, MaxMailboxes: 10, ValkeyMaxMB: 256,
		PHPVersions: []string{"8.3", "8.4"},
	})
	must(err)
	admin, err := db.CreateAdmin(ctx, "root", "root@example.net", "x")
	must(err)
	node, _, err := db.AddNode(ctx, "node1.example.net", "node1.example.net:7443", []string{"web", "mail", "dns"}, admin, 0)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, node)
	must(err)

	srcAcct, _, err := db.CreateAccount(ctx, AccountInput{
		Username: "alice", Email: "alice@example.net", PasswordHash: "$argon2id$src", PlanID: planSrc, NodeID: node,
	})
	must(err)
	must(db.SetWebServer(ctx, AllAccounts, srcAcct, webstack.Apache))
	must(db.SetVinyl(ctx, AllAccounts, srcAcct, VinylPayload{Enabled: true, Preset: "wordpress", TTL: 600, BypassPaths: []string{"/cart/"}}))
	must(db.SetValkey(ctx, AllAccounts, srcAcct, ValkeyPayload{Enabled: true, MemoryMB: 192}))
	must(db.SetPHPIni(ctx, AllAccounts, srcAcct, webstack.PHPSettings{MemoryLimitMB: 128, Timezone: "UTC"}))
	must(db.SetSFTPEnabled(ctx, AllAccounts, srcAcct, true))
	_, err = db.AddSFTPKey(ctx, AllAccounts, srcAcct, "laptop", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestPublicKeyForPortableTest alice@laptop")
	must(err)

	siteID, err := db.CreateSite(ctx, AllAccounts, SiteInput{
		AccountID: srcAcct, Name: "shop.example", Aliases: []string{"www.shop.example"}, PHPVersion: "8.0", HSTS: true, WebServer: webstack.Apache,
	})
	must(err)
	_, err = db.SetSiteFirewall(ctx, AllAccounts, siteID, "on", []int32{942100})
	must(err)
	_, err = db.SetSiteRules(ctx, AllAccounts, siteID, "autoindex off;")
	must(err)

	dbID, _, err := db.CreateDatabase(ctx, AllAccounts, DatabaseInput{AccountID: srcAcct, Suffix: "wp"})
	must(err)
	_, _, err = db.CreateDatabaseUser(ctx, AllAccounts, DatabaseUserInput{AccountID: srcAcct, Suffix: "wpuser", Password: "secret123", DatabaseIDs: []string{dbID}}, box.Seal)
	must(err)

	_, err = db.CreateCronJob(ctx, AllAccounts, CronJobInput{AccountID: srcAcct, Description: "wp-cron", CronExpr: "*/5 * * * *", Command: "/usr/bin/php public_html/wp-cron.php", PHPVersion: "8.0"})
	must(err)

	mdID, _, err := db.CreateMailDomain(ctx, AllAccounts, siteID, box.Seal)
	must(err)
	mbID, _, err := db.CreateMailbox(ctx, AllAccounts, mdID, "info", "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", 512)
	must(err)
	_, err = db.CreateSieveRule(ctx, AllAccounts, mdID, mbID, SieveRuleRow{
		Name: "spam-folder", Priority: 10, Enabled: true, MatchField: "header_spam", MatchOp: "contains", MatchValue: "YES", Action: "fileinto", ActionValue: "Junk",
	})
	must(err)
	_, _, err = db.CreateMailAlias(ctx, AllAccounts, mdID, "*", []string{"info@shop.example"})
	must(err)

	zid, _, err := db.CreateDNSZone(ctx, AllAccounts, siteID, []string{"ns1.example.net", "ns2.example.net"})
	must(err)
	_, err = db.AddDNSRecord(ctx, AllAccounts, zid, dnszone.Record{Name: "@", Type: "A", TTL: 300, Content: "203.0.113.10"})
	must(err)

	m, err := db.ExportManifest(ctx, AllAccounts, "alice", true)
	must(err)
	if len(m.Sites) != 1 || len(m.Databases) != 1 || len(m.DatabaseUsers) != 1 || len(m.MailDomains) != 1 || len(m.DNSZones) != 1 || len(m.CronJobs) != 1 {
		t.Fatalf("unexpected exported counts: %+v", m)
	}
	if len(m.MailDomains[0].Mailboxes) != 1 || len(m.MailDomains[0].Mailboxes[0].SieveRules) != 1 || len(m.MailDomains[0].Aliases) != 1 {
		t.Fatalf("unexpected exported mail state: %+v", m.MailDomains)
	}

	// Simulate cross-version migration onto DstPlan (without PHP 8.0 or Apache) and under a new username.
	caps, dstPlanID, dstNodeID, err := db.DestinationCaps(ctx, planDst, "node1.example.net")
	must(err)
	caps.AllowApache = false
	adapted, warns, err := restorepkg.AdaptManifest(m, caps)
	must(err)
	if len(warns) < 2 || adapted.Sites[0].PHPVersion != "8.3" || adapted.Sites[0].WebServer != webstack.Nginx {
		t.Fatalf("unexpected adapted manifest: sites=%+v warns=%v", adapted.Sites, warns)
	}

	// Delete source sites/zones first if reusing the same domain name in one shared DB, OR mutate domain name for co-residency test.
	adapted.Sites[0].Name = "migrated-shop.example"
	adapted.Sites[0].Aliases = []string{"www.migrated-shop.example"}
	adapted.MailDomains[0].Domain = "migrated-shop.example"
	adapted.MailDomains[0].Aliases[0].Destinations = []string{"info@migrated-shop.example"}
	adapted.DNSZones[0].Domain = "migrated-shop.example"

	res, err := db.RestoreManifest(ctx, adapted, RestoreDBOptions{
		Username: "alice2",
		Email:    "alice2@example.net",
		PlanID:   dstPlanID,
		NodeID:   dstNodeID,
	}, box.Seal)
	must(err)
	if res.Username != "alice2" || res.NewUID <= m.Account.OriginUID || res.DBMap["wp"] == m.Databases[0].Name {
		t.Fatalf("unexpected restore result: %+v", res)
	}

	// Re-export the restored account and compare normalized structure.
	m2, err := db.ExportManifest(ctx, AllAccounts, res.AccountID, true)
	must(err)
	b1, _ := json.Marshal(m2.Sites[0].WAFExceptions)
	b2, _ := json.Marshal(adapted.Sites[0].WAFExceptions)
	if string(b1) != string(b2) || len(m2.MailDomains[0].Mailboxes[0].SieveRules) != 1 || m2.Account.Valkey.MemoryMB != 192 {
		t.Fatalf("round-trip mismatch: exported=%+v adapted=%+v", m2, adapted)
	}
	if m2.FormatVersion != pkgacct.CurrentFormatVersion || len(m2.Sites) != 1 || len(m2.Databases) != 1 || len(m2.DNSZones) != 1 || len(m2.CronJobs) != 1 {
		t.Fatalf("round-trip structural mismatch: %+v", m2)
	}
}
