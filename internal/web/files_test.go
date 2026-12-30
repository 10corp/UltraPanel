package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/paneldb"
)

func TestFileHelpersAndTemplates(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	v := &viewer{
		Principal: paneldb.Principal{Username: "alice", Kind: "user"},
		CSRF:      "csrf-token-val",
		Base:      "/my",
		Account: &paneldb.CustomerAccount{
			ID: "acct-1", Username: "alice", Status: "active", Node: "web1", UID: 100001,
			Features: []string{"domains", "filemanager"},
		},
	}

	var buf bytes.Buffer
	err = pages["files"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "File manager",
		Active: "my/files",
		Viewer: v,
		Data: filesData{
			A:         *v.Account,
			BaseURL:   "/my/files",
			Dir:       "public_html",
			ParentDir: ".",
			HasParent: true,
			Crumbs:    []fileCrumb{{Name: "public_html", Path: "public_html"}},
			Writable:  true,
			Entries: []fileEntryView{
				{Name: "assets", Path: "public_html/assets", IsDir: true, Mode: 0o755, ModTime: time.Unix(1700000000, 0)},
				{Name: "site.zip", Path: "public_html/site.zip", IsArchive: true, Size: 2048, Mode: 0o644},
				{Name: "index.php", Path: "public_html/index.php", Size: 512, Mode: 0o644},
			},
		},
	})
	if err != nil {
		t.Fatalf("render files template: %v", err)
	}
	htmlOut := buf.String()
	for _, want := range []string{`href="/my/files" aria-current="page"`, `/my/files/upload`, `public_html/site.zip`, `0644`, `Extract`} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("files HTML missing %q", want)
		}
	}

	buf.Reset()
	err = pages["fileview"].ExecuteTemplate(&buf, "layout.html", page{
		Title:  "index.php",
		Active: "my/files",
		Viewer: v,
		Data: fileViewData{
			A: *v.Account, BaseURL: "/my/files", Dir: "public_html",
			FilePath: "public_html/index.php", FileName: "index.php",
			Content: "<?php echo 1;", Size: 13, Mode: 0o644, Writable: true,
		},
	})
	if err != nil {
		t.Fatalf("render fileview template: %v", err)
	}
	if !strings.Contains(buf.String(), `/my/files/save`) || !strings.Contains(buf.String(), `echo 1`) {
		t.Fatalf("fileview HTML missing expected form content")
	}

	crumbs, parent, has := buildFileCrumbs("a/b/c")
	if !has || parent != "a/b" || len(crumbs) != 3 || crumbs[2].Path != "a/b/c" {
		t.Fatalf("crumbs = %+v, parent=%q, has=%v", crumbs, parent, has)
	}
	if !isArchiveName("backup.TAR.GZ") || !isArchiveName("x.zip") || isArchiveName("index.php") {
		t.Fatal("archive extension detection mismatch")
	}
	if code, _ := fileErrMessage(status.Error(codes.PermissionDenied, "denied")); code != http.StatusForbidden {
		t.Fatalf("PermissionDenied mapped to %d", code)
	}

	rec := httptest.NewRecorder()
	dw := &downloadHeaderWriter{w: rec, name: "evil.html"}
	_, _ = dw.Write([]byte("<script>alert(1)</script>"))
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("download Content-Type = %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "evil.html") {
		t.Fatalf("download Content-Disposition = %q", cd)
	}
}

type stubMultiSiteMalwareClient struct {
	scannedUIDs []uint32
}

func (s *stubMultiSiteMalwareClient) ScanMalware(_ context.Context, _ string, req *agentv1.ScanMalwareRequest) (*agentv1.ScanMalwareResponse, error) {
	s.scannedUIDs = append(s.scannedUIDs, req.GetUnixUid())
	switch req.GetUnixUid() {
	case 100001:
		return &agentv1.ScanMalwareResponse{
			Engine: "hybrid", ScannedFiles: 40, Summary: "1 found",
			Findings: []*agentv1.MalwareFinding{{Path: "public_html/a.php", Signature: "PHP.ShellA"}},
		}, nil
	case 100002:
		return &agentv1.ScanMalwareResponse{
			Engine: "hybrid", ScannedFiles: 25, Summary: "1 found",
			Findings: []*agentv1.MalwareFinding{{Path: "public_html/b.php", Signature: "PHP.ShellB"}},
		}, nil
	default:
		return nil, status.Error(codes.NotFound, "tenant home absent")
	}
}

func (s *stubMultiSiteMalwareClient) QuarantineFile(context.Context, string, *agentv1.QuarantineFileRequest) (*agentv1.QuarantineFileResponse, error) {
	return &agentv1.QuarantineFileResponse{}, nil
}

func (s *stubMultiSiteMalwareClient) ScanTenantDocroot(context.Context, string, *agentv1.ScanTenantDocrootRequest) (*agentv1.ScanTenantDocrootResponse, error) {
	return &agentv1.ScanTenantDocrootResponse{}, nil
}

func (s *stubMultiSiteMalwareClient) QuarantineIncidentFile(context.Context, string, *agentv1.QuarantineIncidentFileRequest) (*agentv1.QuarantineIncidentFileResponse, error) {
	return &agentv1.QuarantineIncidentFileResponse{}, nil
}

func TestPerSiteUIDTemplatesAndMalwareScan(t *testing.T) {
	pages, err := loadTemplates()
	if err != nil {
		t.Fatalf("loadTemplates: %v", err)
	}
	v := &viewer{
		Principal: paneldb.Principal{ID: "p-1", Username: "alice", Kind: "user"},
		CSRF:      "csrf-token-val",
		Base:      "/my",
		Account: &paneldb.CustomerAccount{
			ID: "acct-1", Username: "alice", Status: "active", Node: "web1", UID: 100000,
			Features:    []string{"domains", "filemanager", "sftp", "cron"},
			PHPVersions: []string{"8.2", "8.4"},
		},
	}
	siteList := []paneldb.Site{
		{ID: "s-1", Name: "example.com", AccountID: "acct-1", UID: 100001, PHPVersion: "8.2"},
		{ID: "s-2", Name: "shop.example", AccountID: "acct-1", UID: 100002, PHPVersion: "8.4"},
	}

	renderCheck := func(tmpl string, data any, wants []string) {
		t.Helper()
		var buf bytes.Buffer
		if err := pages[tmpl].ExecuteTemplate(&buf, "layout.html", page{
			Title: "Test", Active: "my/" + tmpl, Viewer: v, Data: data,
		}); err != nil {
			t.Fatalf("render %s: %v", tmpl, err)
		}
		out := buf.String()
		for _, w := range wants {
			if !strings.Contains(out, w) {
				t.Errorf("%s HTML missing %q", tmpl, w)
			}
		}
	}

	renderCheck("files", filesData{
		A: *v.Account, TargetUID: 100002, SiteID: "s-2", SiteName: "shop.example", Sites: siteList,
		BaseURL: "/my/files", Dir: "public_html", ParentDir: ".", HasParent: true,
		Crumbs: []fileCrumb{{Name: "public_html", Path: "public_html"}}, Writable: true,
		Entries: []fileEntryView{{Name: "index.php", Path: "public_html/index.php", Size: 128, Mode: 0o644}},
	}, []string{
		`/home/t100002`, `shop.example (t100002)`, `action="/my/files/upload?site=s-2"`,
		`name="site" value="s-2"`, `/my/files/view?path=public_html%2Findex.php&amp;site=s-2`,
	})

	renderCheck("fileview", fileViewData{
		A: *v.Account, TargetUID: 100002, SiteID: "s-2", SiteName: "shop.example", Sites: siteList,
		BaseURL: "/my/files", Dir: "public_html", FilePath: "public_html/index.php", FileName: "index.php",
		Content: "<?php", Size: 5, Mode: 0o644, Writable: true,
	}, []string{
		`name="site" value="s-2"`, `/my/files?path=public_html&amp;site=s-2`, `/my/files/download?path=public_html%2Findex.php&amp;site=s-2`,
	})

	renderCheck("terminal", terminalData{
		A: *v.Account, TargetUID: 100002, SiteID: "s-2", SiteName: "shop.example", Sites: siteList,
		PHPVersion: "8.4", PHPChoices: v.Account.PHPVersions, WSURL: "/my/terminal/ws?php=8.4&site=s-2",
		SelfURL: "/my/terminal", BackURL: "/my",
	}, []string{
		`up-php-fpm-8.4-100002`, `shop.example (t100002)`, `name="site"`, `name="php"`,
	})

	renderCheck("webconfigs", webConfigData{
		Account: *v.Account, TargetUID: 100002, SiteID: "s-2", SiteName: "shop.example", Sites: siteList,
		BaseURL: "/my/web/configs", BackURL: "/my/web", LockedWebServer: "nginx", SelectedFile: "app.conf",
		Files: []*agentv1.WebConfigFileSpec{{Name: "app.conf", SizeBytes: 16, Sha256: "deadbeef"}},
	}, []string{
		`/var/backups/webconfig/t100002/`, `name="site" value="s-2"`, `/my/web/configs?file=app.conf&amp;site=s-2`,
	})

	renderCheck("sftp", sftpData{
		S: paneldb.SFTPInfo{
			Username: "alice", Hostname: "web1", UID: 100000, Enabled: true,
			Sites: []paneldb.SFTPSite{{ID: "s-1", Name: "example.com", UID: 100001}, {ID: "s-2", Name: "shop.example", UID: 100002}},
		},
		URL: "/my/sftp", BackURL: "/my",
	}, []string{`t100001`, `t100002`, `example.com`, `shop.example`})

	renderCheck("cron", cronData{
		A: *v.Account, Sites: siteList, URL: "/my/cron", BackURL: "/my", PHP: v.Account.PHPVersions,
		Jobs: []paneldb.CronJob{{ID: "c-1", DomainID: "s-2", Domain: "shop.example", UnixUID: 100002, CronExpr: "* * * * *", Schedule: "*-*-* *:*:00", Command: "php wp-cron.php"}},
		Form: map[string]string{"cron_expr": "*/15 * * * *"},
	}, []string{`name="domain_id"`, `shop.example`, `t100002`})

	renderCheck("sites", struct {
		Sites           []paneldb.Site
		Accounts        []paneldb.Account
		PHP             []string
		DNSProfiles     []paneldb.DNSProviderProfile
		LockedWebServer string
		Form            map[string]string
	}{Sites: siteList, PHP: v.Account.PHPVersions, Form: map[string]string{}}, []string{
		`t100001`, `t100002`, `/my/files?site=s-2`, `/my/terminal?site=s-2`,
	})

	mc := &stubMultiSiteMalwareClient{}
	scanned, findings, summary, err := scanAccountAllUIDs(context.Background(), mc, paneldb.MalwareAccountTarget{
		ID: "acct-1", NodeID: "node-1", UID: 100000,
		SiteTargets: []paneldb.MalwareSiteTarget{
			{SiteID: "s-1", Domain: "example.com", UID: 100001},
			{SiteID: "s-2", Domain: "shop.example", UID: 100002},
		},
	}, "hybrid")
	if err != nil {
		t.Fatalf("scanAccountAllUIDs: %v", err)
	}
	if scanned != 65 || len(findings) != 2 {
		t.Fatalf("scanned=%d findings=%d want 65/2", scanned, len(findings))
	}
	if findings[0].UnixUID != 100001 || findings[1].UnixUID != 100002 {
		t.Fatalf("findings tagged with wrong UnixUID: %+v", findings)
	}
	if !strings.Contains(summary, "example.com") || !strings.Contains(summary, "shop.example") {
		t.Fatalf("summary missing site labels: %q", summary)
	}
	slices.Sort(mc.scannedUIDs)
	if !slices.Equal(mc.scannedUIDs, []uint32{100000, 100001, 100002}) {
		t.Fatalf("scannedUIDs = %v, want [100000 100001 100002]", mc.scannedUIDs)
	}
}
