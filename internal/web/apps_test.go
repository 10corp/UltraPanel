package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/secretbox"
)

type stubAppOps struct {
	OpsClient
	calls   []*agentv1.ManageAppRequest
	scanOut []*agentv1.DetectedAppSpec
}

func (s *stubAppOps) ManageApp(_ context.Context, _ string, req *agentv1.ManageAppRequest) (*agentv1.ManageAppResponse, error) {
	s.calls = append(s.calls, req)
	switch req.GetAction() {
	case "scan_apps":
		return &agentv1.ManageAppResponse{
			Message:  "Scanned tenant docroots.",
			Detected: s.scanOut,
		}, nil
	case "install_cms":
		return &agentv1.ManageAppResponse{Message: "Installed " + req.GetAppSlug() + " into " + req.GetDocroot()}, nil
	case "create_runtime":
		return &agentv1.ManageAppResponse{Message: "Started " + req.GetName() + " on port"}, nil
	case "stop_runtime":
		return &agentv1.ManageAppResponse{Message: "Stopped " + req.GetName()}, nil
	case "start_runtime", "restart_runtime":
		return &agentv1.ManageAppResponse{Message: "Running " + req.GetName()}, nil
	case "delete_runtime":
		return &agentv1.ManageAppResponse{Message: "Removed " + req.GetName()}, nil
	default:
		return &agentv1.ManageAppResponse{}, nil
	}
}

type fakeAppStore struct {
	sites       map[string]paneldb.SiteSecurityDetail
	deployments map[string]paneldb.AppDeployment
	accounts    []paneldb.Account
	custAccts   map[string]paneldb.CustomerAccount
	createdDBs  []paneldb.DatabaseInput
	createdUsrs []paneldb.DatabaseUserInput
	nextSeq     int
}

func (f *fakeAppStore) CreateDatabase(_ context.Context, _ paneldb.Scope, in paneldb.DatabaseInput) (string, string, error) {
	f.createdDBs = append(f.createdDBs, in)
	return "db-1", "t100001_" + in.Suffix, nil
}

func (f *fakeAppStore) CreateDatabaseUser(_ context.Context, _ paneldb.Scope, in paneldb.DatabaseUserInput, seal paneldb.Sealer) (string, string, error) {
	f.createdUsrs = append(f.createdUsrs, in)
	if seal != nil {
		if _, err := seal([]byte(in.Password), []byte("test-aad")); err != nil {
			return "", "", err
		}
	}
	return "du-1", "t100001_" + in.Suffix, nil
}

func (f *fakeAppStore) SiteSecurityByID(_ context.Context, _ paneldb.Scope, siteID string) (paneldb.SiteSecurityDetail, error) {
	s, ok := f.sites[siteID]
	if !ok {
		return paneldb.SiteSecurityDetail{}, paneldb.ErrNotFound
	}
	return s, nil
}

func (f *fakeAppStore) ListAppDeployments(_ context.Context, _ paneldb.Scope) ([]paneldb.AppDeployment, error) {
	var out []paneldb.AppDeployment
	for _, d := range f.deployments {
		out = append(out, d)
	}
	return out, nil
}

func (f *fakeAppStore) ListSites(_ context.Context, sc paneldb.Scope) ([]paneldb.Site, error) {
	var out []paneldb.Site
	for _, s := range f.sites {
		if sc.IsAll() || sc == paneldb.OnlyAccount(s.AccountID) {
			out = append(out, paneldb.Site{ID: s.SiteID, Name: s.Domain, AccountID: s.AccountID, Docroot: s.Docroot, PHPVersion: s.PHPVersion, UID: s.UID})
		}
	}
	return out, nil
}

func (f *fakeAppStore) CreateAppDeployment(_ context.Context, _ paneldb.Scope, in paneldb.AppDeployment, _ string) (paneldb.AppDeployment, error) {
	if in.Kind != "cms" {
		if in.Port == 0 {
			in.Port = 3000
		}
		for _, d := range f.deployments {
			if d.Kind != "cms" && d.Port == in.Port {
				return paneldb.AppDeployment{}, paneldb.ErrConflict
			}
		}
	}
	f.nextSeq++
	id := "app-" + string(rune('0'+f.nextSeq))
	in.ID = id
	in.NodeID = "node-web-1"
	in.UID = 100001
	if in.Status == "" {
		in.Status = "active"
	}
	f.deployments[id] = in
	return in, nil
}

func (f *fakeAppStore) GetAppDeployment(_ context.Context, _ paneldb.Scope, id string) (paneldb.AppDeployment, error) {
	d, ok := f.deployments[id]
	if !ok {
		return paneldb.AppDeployment{}, paneldb.ErrNotFound
	}
	return d, nil
}

func (f *fakeAppStore) SetAppDeploymentStatus(_ context.Context, _ paneldb.Scope, id, status, _ string) error {
	d, ok := f.deployments[id]
	if !ok {
		return paneldb.ErrNotFound
	}
	d.Status = status
	f.deployments[id] = d
	return nil
}

func (f *fakeAppStore) UpsertScannedAppDeployment(_ context.Context, _ paneldb.Scope, in paneldb.AppDeployment, _ string) (paneldb.AppDeployment, bool, error) {
	for _, d := range f.deployments {
		if d.AccountID == in.AccountID && d.Docroot == in.Docroot && d.AppSlug == in.AppSlug {
			return d, false, nil
		}
	}
	f.nextSeq++
	in.ID = "scan-" + string(rune('0'+f.nextSeq))
	in.Status = "active"
	f.deployments[in.ID] = in
	return in, true, nil
}

func (f *fakeAppStore) DeleteAppDeployment(_ context.Context, _ paneldb.Scope, id, _ string) (paneldb.AppDeployment, error) {
	d, ok := f.deployments[id]
	if !ok {
		return paneldb.AppDeployment{}, paneldb.ErrNotFound
	}
	delete(f.deployments, id)
	return d, nil
}

func (f *fakeAppStore) AccountByID(_ context.Context, _ paneldb.Scope, id string) (paneldb.CustomerAccount, error) {
	if c, ok := f.custAccts[id]; ok {
		return c, nil
	}
	return paneldb.CustomerAccount{}, paneldb.ErrNotFound
}

func (f *fakeAppStore) ListAccounts(_ context.Context, _ paneldb.Scope) ([]paneldb.Account, error) {
	return f.accounts, nil
}

func TestWebAppsAPIsAndRoutes(t *testing.T) {
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatalf("secretbox.New: %v", err)
	}
	ops := &stubAppOps{
		scanOut: []*agentv1.DetectedAppSpec{
			{Kind: "cms", AppSlug: "wordpress", Name: "WordPress", Version: "latest", Docroot: "public_html/discovered"},
			{Kind: "nodejs", AppSlug: "nodejs", Name: "discovered-node", Version: "22", Docroot: "apps/discovered-node"},
		},
	}
	store := &fakeAppStore{
		sites: map[string]paneldb.SiteSecurityDetail{
			"site-ok": {
				SiteID: "site-ok", AccountID: "acct-1", NodeID: "node-web-1",
				Domain: "example.com", Docroot: "public_html", PHPVersion: "8.4", UID: 100001,
			},
			"site-oldphp": {
				SiteID: "site-oldphp", AccountID: "acct-1", NodeID: "node-web-1",
				Domain: "legacy.example.com", Docroot: "domains/legacy.example.com/public_html", PHPVersion: "7.4", UID: 100001,
			},
		},
		deployments: map[string]paneldb.AppDeployment{},
	}
	srv := &Server{
		opt:          Options{Ops: ops, Secrets: box},
		appTestStore: store,
	}

	cust := &viewer{
		Principal:  paneldb.Principal{ID: "p-1", Username: "acme", Kind: "customer"},
		Account:    &paneldb.CustomerAccount{ID: "acct-1", Username: "acme", NodeID: "node-web-1", UID: 100001, Features: []string{"databases"}},
		SignedInAt: time.Now(),
		CSRF:       "csrf-apps",
	}
	withCust := func(r *http.Request) *http.Request {
		if r.ContentLength > 0 {
			r.Header.Set("Content-Type", "application/json")
		}
		return r.WithContext(context.WithValue(r.Context(), ctxKey{}, cust))
	}

	// 1. Catalog exposes CMS list and Node.js-only runtimes.
	catRec := httptest.NewRecorder()
	srv.apiAppsCatalog(catRec, withCust(httptest.NewRequest(http.MethodGet, "/api/v1/apps/catalog", nil)))
	if catRec.Code != http.StatusOK {
		t.Fatalf("apiAppsCatalog = %d", catRec.Code)
	}
	var catOut struct {
		Catalog  []appinstall.AppSpec `json:"catalog"`
		Runtimes map[string][]string  `json:"runtimes"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &catOut); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	if len(catOut.Catalog) == 0 || len(catOut.Runtimes["nodejs"]) == 0 || len(catOut.Runtimes) != 1 {
		t.Fatalf("unexpected catalog/runtimes: %+v", catOut.Runtimes)
	}

	// 2. CMS create with subfolder + auto_db creates MySQL DB/user and passes credentials + site URL to agent.
	cmsBody := `{"kind":"cms","domain_id":"site-ok","app_slug":"wordpress","subdir":"blog","auto_db":true}`
	cmsRec := httptest.NewRecorder()
	srv.apiAppCreate(cmsRec, withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps", strings.NewReader(cmsBody))))
	if cmsRec.Code != http.StatusCreated {
		t.Fatalf("CMS apiAppCreate = %d body=%s", cmsRec.Code, cmsRec.Body.String())
	}
	if len(store.createdDBs) != 1 || len(store.createdUsrs) != 1 {
		t.Fatalf("expected 1 auto-created DB & user, got dbs=%d users=%d", len(store.createdDBs), len(store.createdUsrs))
	}
	var cmsOut struct {
		App      paneldb.AppDeployment `json:"app"`
		Database *cmsDBCreds           `json:"database"`
	}
	if err := json.Unmarshal(cmsRec.Body.Bytes(), &cmsOut); err != nil {
		t.Fatalf("unmarshal CMS response: %v", err)
	}
	if cmsOut.App.Docroot != "public_html/blog" || cmsOut.Database == nil || cmsOut.Database.Pass == "" {
		t.Fatalf("unexpected CMS response: %+v", cmsOut)
	}
	if len(ops.calls) != 1 || ops.calls[0].GetAction() != "install_cms" || ops.calls[0].GetDbName() == "" || ops.calls[0].GetSiteUrl() != "https://example.com/blog" {
		t.Fatalf("unexpected install_cms agent call: %+v", ops.calls)
	}

	// 3. CMS create must enforce MinPHP (Laravel requires PHP >= 8.2; legacy site has 7.4).
	oldRec := httptest.NewRecorder()
	srv.apiAppCreate(oldRec, withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps", strings.NewReader(`{"kind":"cms","domain_id":"site-oldphp","app_slug":"laravel"}`))))
	if oldRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PHP version check should return 422, got %d body=%s", oldRec.Code, oldRec.Body.String())
	}

	// 4. Node.js runtime create with port=0 auto-assigns 3000, forwards install_deps=true & large preset.
	nodeBody := `{"kind":"nodejs","name":"api-svc","runtime_version":"22","docroot":"apps/api","port":0,"preset":"large","install_deps":true}`
	nodeRec := httptest.NewRecorder()
	srv.apiAppCreate(nodeRec, withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps", strings.NewReader(nodeBody))))
	if nodeRec.Code != http.StatusCreated {
		t.Fatalf("Node apiAppCreate = %d body=%s", nodeRec.Code, nodeRec.Body.String())
	}
	lastCall := ops.calls[len(ops.calls)-1]
	if lastCall.GetAction() != "create_runtime" || lastCall.GetPort() != 3000 || !lastCall.GetInstallDeps() || lastCall.GetMemoryMb() != 2048 {
		t.Fatalf("unexpected create_runtime call: %+v", lastCall)
	}
	var nodeOut struct {
		App paneldb.AppDeployment `json:"app"`
	}
	_ = json.Unmarshal(nodeRec.Body.Bytes(), &nodeOut)

	// Duplicate port on same node must return 409 Conflict.
	dupRec := httptest.NewRecorder()
	srv.apiAppCreate(dupRec, withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps", strings.NewReader(`{"kind":"nodejs","name":"api-dup","runtime_version":"22","docroot":"apps/dup","port":3000}`))))
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate runtime port should return 409, got %d", dupRec.Code)
	}

	// 5. Runtime lifecycle actions (stop / restart) and CMS rejection.
	stopReq := withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps/"+nodeOut.App.ID+"/stop", nil))
	stopReq.SetPathValue("id", nodeOut.App.ID)
	stopRec := httptest.NewRecorder()
	srv.apiAppRuntimeAction("stop_runtime", "stopped")(stopRec, stopReq)
	if stopRec.Code != http.StatusOK || store.deployments[nodeOut.App.ID].Status != "stopped" {
		t.Fatalf("stop runtime failed: code=%d status=%q", stopRec.Code, store.deployments[nodeOut.App.ID].Status)
	}

	restartReq := withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps/"+nodeOut.App.ID+"/restart", nil))
	restartReq.SetPathValue("id", nodeOut.App.ID)
	restartRec := httptest.NewRecorder()
	srv.apiAppRuntimeAction("restart_runtime", "active")(restartRec, restartReq)
	if restartRec.Code != http.StatusOK || store.deployments[nodeOut.App.ID].Status != "active" {
		t.Fatalf("restart runtime failed: code=%d status=%q", restartRec.Code, store.deployments[nodeOut.App.ID].Status)
	}

	cmsStopReq := withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps/"+cmsOut.App.ID+"/stop", nil))
	cmsStopReq.SetPathValue("id", cmsOut.App.ID)
	cmsStopRec := httptest.NewRecorder()
	srv.apiAppRuntimeAction("stop_runtime", "stopped")(cmsStopRec, cmsStopReq)
	if cmsStopRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stop on CMS app should return 422, got %d", cmsStopRec.Code)
	}

	// 6. Disk scan discovers apps on node and imports them idempotently.
	scanRec := httptest.NewRecorder()
	srv.apiAppsScan(scanRec, withCust(httptest.NewRequest(http.MethodPost, "/api/v1/apps/scan", bytes.NewReader(nil))))
	if scanRec.Code != http.StatusOK {
		t.Fatalf("apiAppsScan = %d body=%s", scanRec.Code, scanRec.Body.String())
	}
	var scanOut struct {
		Discovered int `json:"discovered"`
		Imported   int `json:"imported"`
	}
	_ = json.Unmarshal(scanRec.Body.Bytes(), &scanOut)
	if scanOut.Discovered != 2 || scanOut.Imported != 2 {
		t.Fatalf("scanOut = %+v, want discovered=2 imported=2", scanOut)
	}

	// 7. Delete runtime dispatches delete_runtime.
	delReq := withCust(httptest.NewRequest(http.MethodDelete, "/api/v1/apps/"+nodeOut.App.ID, nil))
	delReq.SetPathValue("id", nodeOut.App.ID)
	delRec := httptest.NewRecorder()
	srv.apiAppDelete(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("apiAppDelete = %d", delRec.Code)
	}
	if got := ops.calls[len(ops.calls)-1].GetAction(); got != "delete_runtime" {
		t.Fatalf("expected delete_runtime on Node delete, got %q", got)
	}

	// 8. Node.js runtime preset is clamped to account plan limits & IOPS cap, and apiLimits exposes tasks_max/iops_limit.
	restricted := &viewer{
		Principal:  paneldb.Principal{ID: "p-2", Username: "smallacct", Kind: "customer"},
		Account:    &paneldb.CustomerAccount{ID: "acct-1", Username: "acme", NodeID: "node-web-1", UID: 100001, CPUMillicores: 300, MemoryMB: 512, TasksMax: 120, IOPSLimit: 900, Features: []string{"databases"}},
		SignedInAt: time.Now(),
		CSRF:       "csrf-clamped",
	}
	clampRec := httptest.NewRecorder()
	clampReq := httptest.NewRequest(http.MethodPost, "/api/v1/apps", strings.NewReader(`{"kind":"nodejs","name":"api-clamped","runtime_version":"22","docroot":"apps/clamped","port":3005,"preset":"large"}`))
	clampReq.Header.Set("Content-Type", "application/json")
	clampReq = clampReq.WithContext(context.WithValue(clampReq.Context(), ctxKey{}, restricted))
	srv.apiAppCreate(clampRec, clampReq)
	if clampRec.Code != http.StatusCreated {
		t.Fatalf("clamped create = %d body=%s", clampRec.Code, clampRec.Body.String())
	}
	clCall := ops.calls[len(ops.calls)-1]
	if clCall.GetCpuMillicores() != 300 || clCall.GetMemoryMb() != 512 || clCall.GetTasksMax() != 120 || clCall.GetIopsLimit() != 900 {
		t.Fatalf("expected preset clamped to plan (300m/512M/120pids/900iops), got %+v", clCall)
	}
	apiCust := toAPIAccount(restricted.Account)
	if apiCust.Limits.TasksMax != 120 || apiCust.Limits.IOPSLimit != 900 {
		t.Fatalf("toAPIAccount missing TasksMax/IOPSLimit: %+v", apiCust.Limits)
	}

	// Verify routes are registered on the mux.
	mux := srv.routesMux()
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/apps/scan"},
		{http.MethodPost, "/apps/abc/start"},
		{http.MethodPost, "/apps/abc/stop"},
		{http.MethodPost, "/apps/abc/restart"},
		{http.MethodPost, "/my/apps/scan"},
		{http.MethodPost, "/my/apps/abc/restart"},
		{http.MethodGet, "/api/v1/apps/catalog"},
		{http.MethodPost, "/api/v1/apps/scan"},
		{http.MethodPost, "/api/v1/apps/abc/start"},
		{http.MethodPost, "/api/v1/apps/abc/stop"},
		{http.MethodPost, "/api/v1/apps/abc/restart"},
	} {
		_, pat := mux.Handler(httptest.NewRequest(tc.method, tc.path, nil))
		if pat == "" {
			t.Fatalf("route %s %s not registered in routesMux", tc.method, tc.path)
		}
	}

	// 9. App discovery scans every isolated per-website UID alongside the account base UID.
	store.sites["site-addon-iso"] = paneldb.SiteSecurityDetail{
		SiteID: "site-addon-iso", AccountID: "acct-1", NodeID: "node-web-1",
		Domain: "shop.example.com", Docroot: "public_html", PHPVersion: "8.4", UID: 100002,
	}
	ops.calls = nil
	disc2, _, _, serr := srv.scanAppsCore(context.Background(), cust, "acct-1")
	if serr != nil {
		t.Fatalf("multi-site scanAppsCore: %v", serr)
	}
	if disc2 != 4 {
		t.Fatalf("expected 4 total detections across 2 unique UIDs (100001 + 100002), got %d", disc2)
	}
	var scannedUIDs []uint32
	for _, c := range ops.calls {
		if c.GetAction() == "scan_apps" {
			scannedUIDs = append(scannedUIDs, c.GetUnixUid())
		}
	}
	slices.Sort(scannedUIDs)
	if !slices.Equal(scannedUIDs, []uint32{100001, 100002}) {
		t.Fatalf("expected scan_apps on UIDs [100001 100002], got %v", scannedUIDs)
	}
}
