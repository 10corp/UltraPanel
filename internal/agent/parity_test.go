package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func TestAgentParityRPCs(t *testing.T) {
	paths := webstack.DefaultPaths()
	logDir := t.TempDir()
	paths.LogDir = logDir
	paths.TenantRoot = t.TempDir()

	if err := os.WriteFile(filepath.Join(logDir, "example.com.access.log"),
		[]byte(`{"status":200,"size":512,"duration":0.01,"request":{"client_ip":"203.0.113.1","method":"GET","uri":"/hello"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := &Service{
		Tenants: &TenantReconciler{DryRun: true},
		Sites:   &SiteReconciler{Paths: paths, DryRun: true},
		Mail:    &MailReconciler{},
		DNS:     &DNSReconciler{},
	}

	appResp, err := svc.ManageApp(context.Background(), &agentv1.ManageAppRequest{
		UnixUid: 100001, Action: "create_runtime", Name: "node-demo", Runtime: "nodejs",
		Version: "22", Docroot: "public_html", Port: 3000, StartupCmd: "node index.js",
	})
	if err != nil || !strings.Contains(appResp.GetMessage(), "PublishPort=127.0.0.1:3000:3000") {
		t.Fatalf("ManageApp create_runtime failed: %+v err=%v", appResp, err)
	}

	if rResp, err := svc.ManageApp(context.Background(), &agentv1.ManageAppRequest{
		UnixUid: 100001, Action: "restart_runtime", Name: "node-demo", Runtime: "nodejs",
		Version: "22", Docroot: "public_html", Port: 3000,
	}); err != nil || !strings.Contains(rResp.GetMessage(), "PublishPort=127.0.0.1:3000:3000") {
		t.Fatalf("ManageApp restart_runtime failed: %+v err=%v", rResp, err)
	}

	if cmsResp, err := svc.ManageApp(context.Background(), &agentv1.ManageAppRequest{
		UnixUid: 100001, Action: "install_cms", AppSlug: "drupal", Docroot: "public_html",
	}); err != nil || !strings.Contains(cmsResp.GetMessage(), "Drupal") {
		t.Fatalf("ManageApp install_cms failed: %+v err=%v", cmsResp, err)
	}

	if scanResp, err := svc.ManageApp(context.Background(), &agentv1.ManageAppRequest{
		UnixUid: 100001, Action: "scan_apps",
	}); err != nil || scanResp == nil {
		t.Fatalf("ManageApp scan_apps failed: %+v err=%v", scanResp, err)
	}

	gitResp, err := svc.ManageGit(context.Background(), &agentv1.ManageGitRequest{
		UnixUid: 100001, Action: "deploy", Name: "demo", RepoUrl: "https://github.com/user/demo.git", Branch: "main", DeployDir: "public_html",
	})
	if err != nil || gitResp.GetCommit() == "" {
		t.Fatalf("ManageGit failed: %+v err=%v", gitResp, err)
	}

	logsResp, err := svc.TailSiteLogs(context.Background(), &agentv1.TailSiteLogsRequest{Domain: "example.com", Limit: 20})
	if err != nil || len(logsResp.GetEntries()) != 1 || logsResp.GetEntries()[0].GetUri() != "/hello" {
		t.Fatalf("TailSiteLogs failed: %+v err=%v", logsResp, err)
	}

	dnsResp, err := svc.SyncDNSCluster(context.Background(), &agentv1.SyncDNSClusterRequest{
		Peers:   []*agentv1.DNSClusterPeerSpec{{Id: "p1", Name: "ns2", Ipv4: "198.51.100.5", Port: 53, Enabled: true}},
		Origins: []string{"example.com"},
	})
	if err != nil || !strings.Contains(dnsResp.GetRenderedConf(), "198.51.100.5;") || dnsResp.GetNotifiedPeers() != 1 {
		t.Fatalf("SyncDNSCluster failed: %+v err=%v", dnsResp, err)
	}

	_ = dnszone.CatalogZone
}
