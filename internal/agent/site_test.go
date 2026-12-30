package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	tenantID = "0190aaaa-0000-7000-8000-000000000001"
	otherID  = "0190aaaa-0000-7000-8000-000000000002"
	siteA    = "0190aaaa-0000-7000-8000-00000000000a"
	siteB    = "0190aaaa-0000-7000-8000-00000000000b"
	siteC    = "0190aaaa-0000-7000-8000-00000000000c"
	token    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// host stands in for a server: it records commands, keeps Vinyl Cache's list of
// configurations, and refuses what refuse says.
type host struct {
	ran    []string
	vcls   []string // loaded, oldest first
	active string
	down   bool // Vinyl Cache
	label  string
	refuse func(cmd string) error
}

func (h *host) Run(_ context.Context, argv []string) (string, error) {
	cmd := strings.Join(argv, " ")
	h.ran = append(h.ran, cmd)
	if h.refuse != nil {
		if err := h.refuse(cmd); err != nil {
			return "", err
		}
	}
	switch {
	case argv[0] == "stat":
		return h.label, nil
	case argv[0] == "vinyladm" && h.down:
		return "", errors.New("no running Vinyl Cache")
	case strings.HasPrefix(cmd, "vinyladm vcl.list"):
		out := ""
		for _, v := range h.vcls {
			state := "available"
			if v == h.active {
				state = "active"
			}
			out += state + "   auto   warm   0   " + v + "\n"
		}
		return out, nil
	case strings.HasPrefix(cmd, "vinyladm vcl.load"):
		if slices.Contains(h.vcls, argv[2]) {
			return "", errors.New("already a VCL named " + argv[2])
		}
		h.vcls = append(h.vcls, argv[2])
	case strings.HasPrefix(cmd, "vinyladm vcl.use"):
		h.active = argv[2]
	case strings.HasPrefix(cmd, "vinyladm vcl.discard"):
		h.vcls = slices.DeleteFunc(h.vcls, func(v string) bool { return v == argv[2] })
	}
	return "", nil
}

func (h *host) index(cmd string) int { return slices.Index(h.ran, cmd) }

// refuseOnce makes the first command that contains text fail.
func (h *host) refuseOnce(text, msg string) {
	done := false
	h.refuse = func(cmd string) error {
		if !done && strings.Contains(cmd, text) {
			done = true
			return errors.New(msg)
		}
		return nil
	}
}

type harness struct {
	r    *SiteReconciler
	fs   *DryFS
	host *host
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	specs, _ := OpenSpecStore(filepath.Join(dir, "specs"))
	applied, _ := OpenAppliedStore(dir)
	fs := &DryFS{}
	p := webstack.DefaultPaths()
	for _, f := range append(p.WAFFiles(),
		"/var/lib/ultrapanel/php-fpm/8.4", "/var/lib/ultrapanel/php-fpm/8.3",
		"/var/lib/ultrapanel/web/nginx", "/var/lib/ultrapanel/web/apache") {
		fs.WriteFile(f, nil, 0o644)
	}
	certs := &CertManager{StateFile: filepath.Join(dir, "certs.json"), CertFiles: p.CertFiles, FS: fs, Log: quiet, Disabled: "ACME off in test"}
	certs.Load()
	h := &host{vcls: []string{"boot"}, active: "boot", label: "system_u:object_r:container_file_t:s0"}
	r := &SiteReconciler{Paths: p, Runner: h, FS: fs, Specs: specs, Applied: applied, Certs: certs, StateDir: dir, Log: quiet}
	if err := r.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &harness{r, fs, h}
}

func tenant(uid uint32, change ...func(*agentv1.TenantSpec)) *agentv1.TenantSpec {
	s := &agentv1.TenantSpec{UnixUid: uid, Username: "t" + big.NewInt(int64(uid)).String(), WebServer: "apache",
		Vinyl: &agentv1.VinylSpec{PurgeToken: token}}
	for _, f := range change {
		f(s)
	}
	return s
}

func onNginx(s *agentv1.TenantSpec) { s.WebServer = "nginx" }
func withVinyl(s *agentv1.TenantSpec) {
	s.Vinyl = &agentv1.VinylSpec{Enabled: true, Preset: "wordpress", PurgeToken: token}
}
func withValkey(s *agentv1.TenantSpec) {
	s.Valkey = &agentv1.ValkeySpec{Enabled: true, MaxMemoryMb: 64}
}

func domain(name, php string, aliases ...string) *agentv1.DomainSpec {
	return &agentv1.DomainSpec{TenantResourceId: tenantID, UnixUid: 100001, Name: name, Aliases: aliases,
		Docroot: "public_html", PhpVersion: php, Tls: agentv1.TLSMode_TLS_MODE_ACME_HTTP01}
}

func (h *harness) tenant(t *testing.T, id string, s *agentv1.TenantSpec) []*agentv1.Condition {
	t.Helper()
	h.host.ran = nil
	conds, err := h.r.ApplyTenant(context.Background(), id, s, false)
	if err != nil {
		t.Fatal(err)
	}
	h.r.Applied.Set(kindTenant, id, Applied{Generation: 1})
	return conds
}

func (h *harness) site(t *testing.T, id string, s *agentv1.DomainSpec) []*agentv1.Condition {
	t.Helper()
	h.host.ran = nil
	conds, err := h.r.Apply(context.Background(), id, s, false)
	if err != nil {
		t.Fatal(err)
	}
	if conds[0].Type != "Ready" || !conds[0].Status {
		t.Fatalf("conditions %v", conds)
	}
	return conds
}

func (h *harness) read(f string) string { b, _ := h.fs.ReadFile(f); return string(b) }

func (h *harness) ran(cmd string) bool { return h.host.index(cmd) >= 0 }

// files is a copy of everything on the fake disk.
func (h *harness) files() map[string]string {
	out := map[string]string{}
	for f, b := range h.fs.Files {
		out[f] = string(b)
	}
	return out
}

func problem(conds []*agentv1.Condition, typ string) string {
	for _, c := range conds {
		if c.Type == typ && !c.Status {
			return c.Reason
		}
	}
	return ""
}

const asT = "runuser -u t100001 -- "
const userctl = asT + "env XDG_RUNTIME_DIR=/run/user/100001 systemctl --user "

func TestSiteLifecycle(t *testing.T) {
	h := newHarness(t)
	ctx, p := context.Background(), h.r.Paths
	if _, err := h.r.Apply(ctx, siteA, domain("example.com", "8.4"), false); !errors.Is(err, errTenantPending) {
		t.Fatalf("before tenant: %v", err)
	}
	h.tenant(t, tenantID, tenant(100001))
	h.site(t, siteA, domain("example.com", "8.4", "www.example.com"))

	unit := p.QuadletFile(100001, "up-php-fpm-84")
	webUnit := p.QuadletFile(100001, webstack.WebUnit)
	for _, f := range []string{p.EdgeFile("example.com"), p.TenantOriginFile(100001, "example.com"), unit, webUnit,
		p.PHPConfFile(100001, "8.4"), p.TenantWebMainConf(100001),
		"/etc/ultrapanel/certs/example.com/fullchain.pem", "/etc/ultrapanel/certs/example.com/privkey.pem", p.TmpfilesFile(100001)} {
		if !h.fs.Exists(f) {
			t.Errorf("missing %s", f)
		}
	}
	// In this order: each step works with what the ones before it did.
	last := -1
	for _, want := range []string{
		"install -d -m 0710 -o 100001 -g 100001 /srv/tenants/100001",
		asT + "find /srv/tenants/100001 -mindepth 1 -path /srv/tenants/100001/.local/share/containers -prune -o -exec chcon -h -l s0:c0,c2 -- {} +",
		asT + "chcon -h -l s0:c0,c2 -- /srv/tenants/100001",
		asT + "mkdir -p -- /srv/tenants/100001/public_html",
		"install -d -m 2750 -o root -g 100001 /etc/ultrapanel/tenants/100001",
		"systemd-tmpfiles --create /etc/tmpfiles.d/ultrapanel-tenant-100001.conf",
		userctl + "daemon-reload", userctl + "start up-php-fpm-84.service", userctl + "start up-web.service",
		asT + "env XDG_RUNTIME_DIR=/run/user/100001 podman exec up-web-100001 /usr/sbin/httpd -t -f /etc/ultrapanel/web/main.conf",
		userctl + "restart up-web.service",
		"vinyld -C -f /etc/vinyl/default.vcl", "vinyladm vcl.use " + h.host.active,
		"caddy validate --config /etc/caddy/Caddyfile", "systemctl reload-or-restart caddy.service",
	} {
		i := h.host.index(want)
		if i <= last {
			t.Errorf("%q ran at %d, after %d", want, i, last)
		}
		last = i
	}
	certs := h.r.Certs.List()
	if len(certs) != 1 || certs[0].State != "pending" || !slices.Equal(certs[0].Sans, []string{"example.com", "www.example.com"}) || certs[0].LastError != "ACME off in test" {
		t.Fatalf("certs %v", certs)
	}

	// The same again: nothing is written, reloaded or restarted.
	h.host.label = "system_u:object_r:container_file_t:s0:c0,c2"
	before := h.files()
	h.site(t, siteA, domain("example.com", "8.4", "www.example.com"))
	if !maps.Equal(before, h.files()) {
		t.Error("files changed")
	}
	for _, c := range h.host.ran {
		if strings.Contains(c, "reload") || strings.Contains(c, " restart ") || strings.Contains(c, "chcon") || strings.Contains(c, "vcl.load") || strings.HasPrefix(c, "caddy") || strings.HasPrefix(c, "nginx") {
			t.Errorf("ran %q again", c)
		}
	}

	// A second, static site of the same tenant adds no container.
	h.site(t, siteB, domain("static.example.org", ""))
	if h.ran(userctl + "daemon-reload") {
		t.Error("static site reloaded the user's units")
	}
	h.tenant(t, otherID, tenant(100002))
	bad := domain("other.example.org", "")
	bad.UnixUid = 100002
	for name, s := range map[string]*agentv1.DomainSpec{
		"alias conflict":    domain("static.example.org", "", "www.example.com"),
		"uid collision":     bad,
		"docroot traversal": {TenantResourceId: tenantID, UnixUid: 100001, Name: "x.example", Docroot: "../../etc"},
	} {
		if _, err := h.r.Apply(ctx, siteB, s, false); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.r.Apply(ctx, siteB, domain("static.example.org", "8.1"), false); err == nil || errors.Is(err, ErrInvalidSpec) || !strings.Contains(err.Error(), "PHP 8.1 isn't installed") {
		t.Errorf("a PHP version this server lacks: %v", err)
	}

	// Another PHP version: the new container starts before the web server moves to it, and
	// the old one stops after.
	h.site(t, siteA, domain("example.com", "8.3", "www.example.com"))
	start, reload, stop := h.host.index(userctl+"start up-php-fpm-83.service"), h.host.index(userctl+"restart up-web.service"), h.host.index(userctl+"stop up-php-fpm-84.service")
	if start < 0 || reload < start || stop < reload || h.fs.Exists(unit) || h.fs.Exists(p.PHPConfFile(100001, "8.4")) {
		t.Errorf("changing PHP: start %d, reload %d, stop %d", start, reload, stop)
	}

	// Renamed: the old name's vhosts and certificate go.
	h.site(t, siteA, domain("example.net", "8.3"))
	if h.fs.Exists(p.EdgeFile("example.com")) || h.fs.Exists(p.TenantOriginFile(100001, "example.com")) || h.fs.Exists("/etc/ultrapanel/certs/example.com/fullchain.pem") ||
		!h.fs.Exists("/etc/ultrapanel/certs/example.net/fullchain.pem") || len(h.r.Certs.List()) != 2 {
		t.Error("rename left something, or took too much")
	}

	// Suspended by the site's own state: a page from the edge, and no containers.
	sus := domain("example.net", "8.3")
	sus.Suspended = true
	if c := h.site(t, siteA, sus); c[0].Reason != "Suspended" || h.fs.Exists(p.TenantOriginFile(100001, "example.net")) || !h.ran(userctl+"stop up-php-fpm-83.service") ||
		!strings.Contains(h.read(p.EdgeFile("example.net")), "status 503") {
		t.Errorf("suspended: %v", c)
	}

	h.host.ran = nil
	if _, err := h.r.Apply(ctx, siteA, sus, true); err != nil {
		t.Fatal(err)
	}
	if h.fs.Exists(p.EdgeFile("example.net")) || h.fs.Exists("/etc/ultrapanel/certs/example.net/fullchain.pem") || !h.fs.Exists(p.EdgeFile("static.example.org")) || len(h.r.Certs.List()) != 1 {
		t.Error("files left after delete, or another site's gone")
	}
}

// TestAccountSettings switches the web server (including per-site override), Vinyl Cache and Valkey of an
// account with two sites while another account's stay as they are.
func TestAccountSettings(t *testing.T) {
	h := newHarness(t)
	p := h.r.Paths
	h.tenant(t, tenantID, tenant(100001))
	h.tenant(t, otherID, tenant(100002, withVinyl))
	a := domain("example.com", "8.4")
	a.Vinyl = true
	h.site(t, siteA, a)
	h.site(t, siteB, domain("static.example.org", ""))
	c := domain("other.example.net", "8.4")
	c.TenantResourceId, c.UnixUid, c.Vinyl = otherID, 100002, true
	h.site(t, siteC, c)
	others := func() string {
		return h.read(p.EdgeFile("other.example.net")) + h.read(p.TenantOriginFile(100002, "other.example.net")) + h.read(p.QuadletFile(100002, "up-php-fpm-84"))
	}
	before := others()

	// Apache to Nginx inside tenant 100001's rootless up-web container.
	h.tenant(t, tenantID, tenant(100001, onNginx))
	for _, n := range []string{"example.com", "static.example.org"} {
		if !strings.Contains(h.read(p.TenantOriginFile(100001, n)), "listen 8080;") || !strings.Contains(h.read(p.EdgeFile(n)), "reverse_proxy 127.0.0.1:10001") {
			t.Errorf("%s didn't move to Nginx", n)
		}
	}
	if !strings.Contains(h.read(p.QuadletFile(100001, webstack.WebUnit)), "/var/lib/ultrapanel/web/nginx") {
		t.Error("up-web container didn't switch rootfs to Nginx")
	}
	if h.ran(userctl + "restart up-php-fpm-84.service") {
		t.Error("PHP restarted for nothing")
	}

	// Vinyl Cache: only the site that uses it goes through Vinyl, which isn't restarted.
	h.tenant(t, tenantID, tenant(100001, onNginx, withVinyl))
	if !strings.Contains(h.read(p.EdgeFile("example.com")), "reverse_proxy 127.0.0.1:6081") || strings.Contains(h.read(p.EdgeFile("static.example.org")), "127.0.0.1:6081") {
		t.Error("wrong sites cached")
	}
	routes := h.read(p.RoutesVCLFile())
	if !strings.Contains(routes, tenantID) || !strings.Contains(routes, otherID) || !strings.Contains(routes, "tenant_t100001") || !strings.Contains(routes, token) || !h.ran("chgrp vinyl /etc/vinyl/routes.vcl") {
		t.Errorf("routes.vcl:\n%s", routes)
	}
	if h.host.index("vinyladm vcl.use "+h.host.active) > h.host.index("systemctl reload-or-restart caddy.service") {
		t.Error("the edge sent requests before Vinyl Cache knew the account")
	}
	if !h.ran("vinyladm ban obj.http.X-Account == " + tenantID) {
		t.Error("old pages not cleared")
	}
	for _, c := range h.host.ran {
		if strings.Contains(c, "vinyl.service") || strings.Contains(c, "vinyld.service") {
			t.Errorf("ran %q", c)
		}
	}

	// PHP has the token from the start, so it isn't restarted for the cache.
	if !strings.Contains(h.read(p.PHPConfFile(100001, "8.4")), token) || h.ran(userctl+"restart up-php-fpm-84.service") {
		t.Error("PHP can't clear the cache, or was restarted")
	}

	// Valkey 9 on: started before PHP, which gets its socket. Off: PHP lets go of it first.
	if conds := h.tenant(t, tenantID, tenant(100001, onNginx, withVinyl, withValkey)); conds[0].Type != "Valkey" || !conds[0].Status {
		t.Errorf("conditions %v", conds)
	}
	valkey, php := h.host.index(userctl+"start up-valkey.service"), h.host.index(userctl+"restart up-php-fpm-84.service")
	if valkey < 0 || php < valkey || !strings.Contains(h.read(p.QuadletFile(100001, "up-php-fpm-84")), "/valkey:/run/valkey") || !strings.Contains(h.read(p.ValkeyConfFile(100001)), "maxmemory 64mb") {
		t.Errorf("Valkey on: valkey %d, php %d", valkey, php)
	}
	h.tenant(t, tenantID, tenant(100001, onNginx, withVinyl))
	php, stop, reload := h.host.index(userctl+"restart up-php-fpm-84.service"), h.host.index(userctl+"stop up-valkey.service"), slices.Index(h.host.ran[max(0, h.host.index(userctl+"stop up-valkey.service")):], userctl+"daemon-reload")
	if php < 0 || stop < php || reload < 0 || h.fs.Exists(p.QuadletFile(100001, "up-valkey")) || h.fs.Exists(p.ValkeyConfFile(100001)) {
		t.Errorf("Valkey off: php %d, stop %d, reload %d", php, stop, reload)
	}

	// Suspending the account stops everything, whatever its sites' own state says.
	h.tenant(t, tenantID, tenant(100001, onNginx, withVinyl, withValkey, func(s *agentv1.TenantSpec) { s.Suspended = true }))
	if !strings.Contains(h.read(p.EdgeFile("example.com")), "status 503") || !h.ran(userctl+"stop up-php-fpm-84.service") || h.fs.Exists(p.QuadletFile(100001, "up-valkey")) {
		t.Error("still running while suspended")
	}
	if others() != before {
		t.Error("the other account's files changed")
	}

	// Removed: its containers' files go, and Vinyl Cache forgets it with its last site.
	if _, err := h.r.ApplyTenant(context.Background(), tenantID, tenant(100001), true); err != nil || h.fs.Exists(p.PHPConfFile(100001, "8.4")) || h.fs.Exists(p.TmpfilesFile(100001)) {
		t.Errorf("removed: %v", err)
	}
}

func TestConditions(t *testing.T) {
	h := newHarness(t)
	p := h.r.Paths
	s := domain("example.com", "8.4", "www.example.com")
	s.Vinyl, s.Waf, s.WafExceptions = true, "on", []uint32{942100}
	h.tenant(t, tenantID, tenant(100001, withVinyl))
	if c := h.site(t, siteA, s); len(c) != 1 || !strings.Contains(h.read(p.EdgeFile("example.com")), "SecRuleRemoveById 942100") {
		t.Fatalf("%v", c)
	}
	for _, n := range []string{"example.com", "www.example.com"} {
		if !h.ran("vinyladm ban obj.http.X-Account == " + tenantID + " && obj.http.X-Host == " + n) {
			t.Errorf("%s not cleared", n)
		}
	}
	// Without Vinyl Cache the site is served directly, and says so. Back again, it is cached again.
	h.host.down = true
	if c := h.site(t, siteA, s); problem(c, "Cache") != "Unavailable" || !strings.Contains(h.read(p.EdgeFile("example.com")), "127.0.0.1:10001") || strings.Contains(h.read(p.EdgeFile("example.com")), "127.0.0.1:6081") {
		t.Errorf("Vinyl down: %v", c)
	}
	if c := h.tenant(t, tenantID, tenant(100001, withVinyl)); problem(c, "Cache") == "" {
		t.Errorf("Vinyl down, account: %v", c)
	}
	h.host.down = false
	if c := h.site(t, siteA, s); len(c) != 1 || !strings.Contains(h.read(p.EdgeFile("example.com")), "127.0.0.1:6081") {
		t.Errorf("Vinyl back: %v", c)
	}
	// Coraza WAF: every CRS file is needed.
	for _, f := range p.WAFFiles() {
		h.fs.RemoveAll(f)
		if c := h.site(t, siteA, s); problem(c, "Firewall") != "NotInstalled" || strings.Contains(h.read(p.EdgeFile("example.com")), "coraza_waf") {
			t.Errorf("without %s: %v", f, c)
		}
		h.fs.WriteFile(f, nil, 0o644)
	}
	// On Nginx, Coraza WAF still protects the site in Caddy edge, while address limits bypass cache.
	h.tenant(t, tenantID, tenant(100001, withVinyl, onNginx))
	s.NginxRules = "location /admin { allow 10.0.0.1; deny all; }"
	if c := h.site(t, siteA, s); problem(c, "Firewall") != "" || problem(c, "Cache") != "LimitsByAddress" ||
		!strings.Contains(h.read(p.EdgeFile("example.com")), "coraza_waf") || strings.Contains(h.read(p.EdgeFile("example.com")), "127.0.0.1:6081") {
		t.Errorf("Nginx with rules: %v", c)
	}
	// Valkey that doesn't start is reported; the sites work without it.
	h.host.refuse = func(cmd string) error {
		if strings.Contains(cmd, "start up-valkey") {
			return errors.New("exit status 1")
		}
		return nil
	}
	if c := h.tenant(t, tenantID, tenant(100001, withValkey)); problem(c, "Valkey") != "NotRunning" || !h.ran(userctl+"restart up-php-fpm-84.service") {
		t.Errorf("Valkey: %v", c)
	}
}

// TestPutBack fails each step of a change that touches everything. Whatever fails, the
// files are the ones from before, and what was loaded is loaded again.
func TestPutBack(t *testing.T) {
	for _, step := range []string{"nginx -t", "vinyld -C", "vcl.load", "vcl.use", "caddy validate", "reload-or-restart caddy", "restart up-web", "chgrp vinyl"} {
		h := newHarness(t)
		p := h.r.Paths
		h.tenant(t, tenantID, tenant(100001))
		s := domain("example.com", "8.4")
		s.Vinyl = true
		h.site(t, siteA, s)
		before, active := h.files(), h.host.active
		web := func(files map[string]string) map[string]string {
			maps.DeleteFunc(files, func(f, _ string) bool { return strings.Contains(f, "/containers/") || strings.Contains(f, "/tenants/") })
			return files
		}
		h.host.ran = nil
		h.host.refuseOnce(step, "refused near "+token)
		_, err := h.r.ApplyTenant(context.Background(), tenantID, tenant(100001, onNginx, withVinyl), false)
		if err == nil || errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("%s: %v", step, err)
		}
		if strings.Contains(step, "vcl") && strings.Contains(err.Error(), token) || step == "vinyld -C" && strings.Contains(err.Error(), token) {
			t.Errorf("%s: the error shows the purge token", step)
		}
		if !maps.Equal(web(before), web(h.files())) {
			t.Errorf("%s: files not put back", step)
		}
		if h.host.active != active {
			t.Errorf("%s: Vinyl uses %s, not %s", step, h.host.active, active)
		}
		var stored agentv1.TenantSpec
		h.r.Specs.Get(kindTenant, tenantID, &stored)
		if stored.WebServer != "apache" {
			t.Errorf("%s: the failed change was stored", step)
		}
		// The next try goes through.
		h.tenant(t, tenantID, tenant(100001, onNginx, withVinyl))
		if !strings.Contains(h.read(p.EdgeFile("example.com")), "reverse_proxy 127.0.0.1:6081") {
			t.Errorf("%s: the retry didn't take", step)
		}
	}
}

func TestRules(t *testing.T) {
	h := newHarness(t)
	ctx, p := context.Background(), h.r.Paths
	h.tenant(t, tenantID, tenant(100001, onNginx))
	s := domain("example.com", "8.4")
	s.NginxRules = "location /a { return 404; }"
	h.site(t, siteA, s)
	before := h.files()

	// Refused by the panel's own check: nothing is even tried.
	bad := domain("example.com", "8.4")
	bad.NginxRules = "etag on;\nalias /etc;"
	h.host.ran = nil
	if _, err := h.r.Apply(ctx, siteA, bad, false); !errors.Is(err, ErrInvalidSpec) || !strings.Contains(err.Error(), "example.com: line 2") || len(h.host.ran) != 0 {
		t.Errorf("bad rules: %v, ran %q", err, h.host.ran)
	}
	// Refused by Nginx: the customer's to fix. Named for another site: not theirs.
	s.NginxRules = "location /b { return 404; }"
	h.host.refuseOnce("nginx -t", "nginx: [emerg] strange thing in /etc/ultrapanel/tenants/100001/web/sites/example.com.conf:31")
	if _, err := h.r.Apply(ctx, siteA, s, false); !errors.Is(err, ErrInvalidSpec) || !strings.Contains(err.Error(), "strange thing") || strings.Contains(err.Error(), "/etc/ultrapanel") {
		t.Errorf("Nginx refused the rules: %v", err)
	}
	h.host.refuseOnce("nginx -t", "nginx: [emerg] strange thing in /etc/ultrapanel/tenants/100001/web/sites/other.example.conf:31")
	if _, err := h.r.Apply(ctx, siteA, s, false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Errorf("another site's fault: %v", err)
	}
	if !maps.Equal(before, h.files()) {
		t.Error("files changed")
	}
	// On Apache the rules aren't used; a switch to Nginx finds out that they are bad.
	h.tenant(t, tenantID, tenant(100001))
	h.site(t, siteA, bad)
	if _, err := h.r.ApplyTenant(ctx, tenantID, tenant(100001, onNginx), false); !errors.Is(err, ErrInvalidSpec) || !h.fs.Exists(p.TenantOriginFile(100001, "example.com")) {
		t.Errorf("switched with bad rules: %v", err)
	}
	// ... but they never keep an account from being suspended.
	h.tenant(t, tenantID, tenant(100001, onNginx, func(s *agentv1.TenantSpec) { s.Suspended = true }))

	// A site that can't be set up asks for no certificate.
	s = domain("new.example.com", "")
	h.tenant(t, tenantID, tenant(100001))
	h.host.refuseOnce("caddy validate", "no")
	if _, err := h.r.Apply(ctx, siteB, s, false); err == nil || len(h.r.Certs.List()) != 1 {
		t.Errorf("%v, certificates %v", err, h.r.Certs.List())
	}
}

// TestLevel: a file the tenant can't relabel doesn't keep its sites down, but the home only
// counts as done when its own label is set.
func TestLevel(t *testing.T) {
	h := newHarness(t)
	h.tenant(t, tenantID, tenant(100001))
	h.host.refuseOnce("-exec chcon", "chcon: Operation not permitted")
	h.site(t, siteA, domain("example.com", "8.4"))
	if !h.ran(asT + "chcon -h -l s0:c0,c2 -- /srv/tenants/100001") {
		t.Error("the home has no level")
	}
	h.host.refuseOnce("chcon -h -l s0:c0,c2 -- /srv", "no")
	if _, err := h.r.Apply(context.Background(), siteA, domain("example.com", "8.4"), false); err == nil {
		t.Error("no error, though the home isn't separated")
	}
}

func TestPHPStartFails(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.tenant(t, tenantID, tenant(100001))
	s := domain("example.com", "8.4")
	h.host.refuseOnce("start up-php-fpm", "exit status 1")
	if _, err := h.r.Apply(ctx, siteA, s, false); err == nil || h.fs.Exists(h.r.Paths.EdgeFile("example.com")) {
		t.Fatalf("a failed start wasn't reported, or the site was served: %v", err)
	}
	// Suspended before it ever started cleanly: PHP may still run, so it must be stopped.
	s.Suspended = true
	h.site(t, siteA, s)
	if !h.ran(userctl + "stop up-php-fpm-84.service") {
		t.Fatalf("suspended, but PHP not stopped: %q", h.host.ran)
	}
	s.Suspended = false
	h.site(t, siteA, s)

	// A changed container that doesn't start: the old one is started again.
	unit := h.r.Paths.QuadletFile(100001, "up-php-fpm-84")
	old := h.read(unit)
	h.host.ran = nil
	h.host.refuseOnce("restart up-php-fpm", "exit status 1")
	more := tenant(100001, func(s *agentv1.TenantSpec) { s.Php = &agentv1.PHPSpec{MaxChildren: 20} })
	if _, err := h.r.ApplyTenant(ctx, tenantID, more, false); err == nil || h.read(unit) != old {
		t.Fatalf("not put back: %v", err)
	}
	if n := strings.Count(strings.Join(h.host.ran, "\n"), "restart up-php-fpm-84"); n != 2 {
		t.Errorf("restarted %d times", n)
	}
	h.tenant(t, tenantID, more)
	if h.read(unit) == old || !h.ran(userctl+"restart up-php-fpm-84.service") {
		t.Error("the retry didn't take")
	}

	// A container that starts but never opens its socket hasn't started.
	h.r.StartWait = 10 * time.Millisecond
	if _, err := h.r.ApplyTenant(ctx, tenantID, tenant(100001), false); err == nil || !strings.Contains(err.Error(), "php84.sock") {
		t.Errorf("no socket: %v", err)
	}
}

// TestConvergeAll starts from what an agent from before ADR-033 left behind.
func TestConvergeAll(t *testing.T) {
	h := newHarness(t)
	ctx, p := context.Background(), h.r.Paths
	old := tenant(100001)
	old.WebServer = "" // it didn't exist
	broken := tenant(100002)
	for id, s := range map[string]*agentv1.TenantSpec{tenantID: old, otherID: broken} {
		h.r.Specs.Put(kindTenant, id, s)
		h.r.Applied.Set(kindTenant, id, Applied{Generation: 1})
	}
	h.r.Specs.Put(kindDomain, siteA, domain("example.com", "8.4"))
	c := domain("other.example.net", "8.1") // a PHP version this server doesn't have (any more)
	c.TenantResourceId, c.UnixUid = otherID, 100002
	h.r.Specs.Put(kindDomain, siteC, c)
	os.WriteFile(filepath.Join(h.r.StateDir, "php-units.json"), []byte(`{"100001":["8.4"]}`), 0o600)
	lsphp := p.QuadletFile(100001, "lsphp84")
	h.fs.WriteFile(lsphp, []byte("x"), 0o644)
	h.fs.WriteFile(p.EdgeFile("by-hand"), []byte("# mine\n"), 0o644)
	h.fs.WriteFile(p.CaddyDir+"/sites/.op-123", nil, 0o644)

	// A site without a record: the records are damaged, and nothing may be touched.
	unknown := p.EdgeFile("unknown.example.org")
	h.fs.WriteFile(unknown, []byte("# Managed by panel-agent. Local edits are overwritten.\n"), 0o644)
	h.host.ran = nil
	if err := h.r.ConvergeAll(ctx); err == nil || !strings.Contains(err.Error(), unknown) || len(h.host.ran) > 0 || !h.fs.Exists(unknown) || !h.fs.Exists(lsphp) {
		t.Fatalf("missing records: %v, ran %q", err, h.host.ran)
	}
	h.fs.RemoveAll(unknown)

	h.host.ran = nil
	if err := h.r.ConvergeAll(ctx); err == nil || !strings.Contains(err.Error(), otherID) || strings.Contains(err.Error(), tenantID) {
		t.Fatalf("only the broken tenant should be reported: %v", err)
	}
	if !h.fs.Exists(p.EdgeFile("example.com")) || h.fs.Exists(p.EdgeFile("other.example.net")) {
		t.Error("wrong sites served")
	}
	reload, stop := h.host.index("systemctl reload-or-restart caddy.service"), h.host.index(userctl+"stop lsphp84.service")
	if reload < 0 || stop < reload || h.fs.Exists(lsphp) {
		t.Errorf("the LiteSpeed container: reload %d, stop %d", reload, stop)
	}
	if !h.fs.Exists(p.EdgeFile("by-hand")) || h.fs.Exists(p.CaddyDir+"/sites/.op-123") {
		t.Error("tidied too little or too much")
	}

	// Again: nothing to do.
	h.r.Specs.Delete(kindDomain, siteC)
	h.host.label = "system_u:object_r:container_file_t:s0:c0,c2"
	h.host.ran = nil
	if err := h.r.ConvergeAll(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.host.ran {
		if strings.Contains(c, "reload") || strings.Contains(c, "restart") {
			t.Errorf("ran %q again", c)
		}
	}

	// A new version's shared files are tested and loaded like any other.
	h.fs.WriteFile(p.CaddyDir+"/global.caddy", []byte("older"), 0o644)
	h.host.ran = nil
	if err := h.r.ConvergeAll(ctx); err != nil || !h.ran("caddy validate --config /etc/caddy/Caddyfile") || !h.ran("systemctl reload-or-restart caddy.service") {
		t.Errorf("shared files: %v %q", err, h.host.ran)
	}

	// Caddy refuses one tenant's site: the others are served all the same.
	c.PhpVersion = ""
	h.r.Specs.Put(kindDomain, siteC, c)
	h.fs.RemoveAll(p.EdgeFile("example.com"))
	h.host.refuse = func(cmd string) error {
		if strings.HasPrefix(cmd, "caddy validate") && h.fs.Exists(p.EdgeFile("other.example.net")) {
			return errors.New("no")
		}
		return nil
	}
	if err := h.r.ConvergeAll(ctx); err == nil || !h.fs.Exists(p.EdgeFile("example.com")) || h.fs.Exists(p.EdgeFile("other.example.net")) {
		t.Errorf("one refused site: %v", err)
	}
}

func TestDryRun(t *testing.T) {
	h := newHarness(t)
	run := &DryRunner{}
	h.r.Runner, h.r.DryRun = run, true
	h.fs.RemoveAll("/var/lib/ultrapanel/php-fpm")
	h.tenant(t, tenantID, tenant(100001, withValkey, withVinyl))
	if c := h.site(t, siteA, domain("example.com", "8.4")); c[0].Reason != "DryRun" || len(run.Ran) < 10 {
		t.Errorf("%v %v", c, run.Ran)
	}
	if dry, err := h.r.Purge(context.Background(), &agentv1.PurgeCacheRequest{TenantResourceId: tenantID, Target: &agentv1.PurgeCacheRequest_Everything{Everything: true}}); !dry || err != nil {
		t.Errorf("purge: %v %v", dry, err)
	}
}

// ── certificate manager

type fakeIssuer struct {
	err   error
	names []string // override the names put in the certificate
	calls int
}

func (f *fakeIssuer) Name() string { return "letsencrypt" }

func (f *fakeIssuer) Obtain(_ context.Context, sans []string) ([]byte, []byte, error) {
	f.calls++
	if f.err != nil {
		return nil, nil, f.err
	}
	names := sans
	if f.names != nil {
		names = f.names
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now(), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

func TestCertManager(t *testing.T) {
	fs := &DryFS{}
	iss := &fakeIssuer{err: errors.New("connection refused")}
	now := time.Now()
	reloads := 0
	m := &CertManager{StateFile: filepath.Join(t.TempDir(), "certs.json"), CertFiles: webstack.DefaultPaths().CertFiles,
		FS: fs, Issuer: iss, Log: quiet, Now: func() time.Time { return now }, OnIssued: func() { reloads++ }}
	m.Load()
	ctx := context.Background()

	if err := m.Want(siteA, "example.com", []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	placeholder, _ := fs.ReadFile("/etc/ultrapanel/certs/example.com/fullchain.pem")

	m.RunOnce(ctx) // fails → backoff 5 min
	st := m.List()[0]
	if st.State != "failed" || st.LastError != "connection refused" || st.NextAttempt.AsTime().Sub(now) != 5*time.Minute {
		t.Fatalf("after failure: %v", st)
	}
	m.RunOnce(ctx) // not due yet
	if iss.calls != 1 {
		t.Fatalf("retried before the backoff: %d calls", iss.calls)
	}
	now = now.Add(5 * time.Minute)
	m.RunOnce(ctx)
	if st := m.List()[0]; st.NextAttempt.AsTime().Sub(now) != 10*time.Minute {
		t.Fatalf("second backoff: %v", st.NextAttempt.AsTime().Sub(now))
	}

	// A certificate that doesn't cover every name is refused.
	now = now.Add(10 * time.Minute)
	iss.err, iss.names = nil, []string{"example.com"}
	m.RunOnce(ctx)
	if st := m.List()[0]; st.State != "failed" || !strings.Contains(st.LastError, "does not cover www.example.com") {
		t.Fatalf("partial cert: %v", st)
	}

	now = now.Add(time.Hour)
	iss.names = nil
	m.RunOnce(ctx)
	st = m.List()[0]
	if st.State != "issued" || st.LastError != "" || reloads != 1 || st.NotAfter == nil {
		t.Fatalf("after success: %v reloads=%d", st, reloads)
	}
	if renew := st.NotAfter.AsTime().Sub(st.NextAttempt.AsTime()); renew != 30*24*time.Hour {
		t.Fatalf("renewal scheduled %v before expiry", renew)
	}
	real, _ := fs.ReadFile("/etc/ultrapanel/certs/example.com/fullchain.pem")
	if string(real) == string(placeholder) {
		t.Fatal("placeholder not replaced")
	}

	// Persisted across restarts; the same Want is a no-op.
	m2 := &CertManager{StateFile: m.StateFile, CertFiles: m.CertFiles, FS: fs, Log: quiet}
	m2.Load()
	m2.Want(siteA, "example.com", []string{"example.com", "www.example.com"})
	if st := m2.List()[0]; st.State != "issued" {
		t.Fatalf("after reload: %v", st)
	}
}

func TestSiteReconcilerOriginUnavailable(t *testing.T) {
	h := newHarness(t)
	h.r.LockedWebServer = webstack.Nginx

	// Tenant and site pinned to Apache must be rejected cleanly on an Nginx-locked host.
	if _, err := h.r.ApplyTenant(context.Background(), tenantID, tenant(100001), false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec when tenant uses Apache on Nginx-locked host, got %v", err)
	}

	h.tenant(t, tenantID, tenant(100001, onNginx))
	s := domain("apache-only.example", "8.4")
	s.WebServer = webstack.Apache
	_, err := h.r.Apply(context.Background(), siteA, s, false)
	if !errors.Is(err, ErrInvalidSpec) || !strings.Contains(err.Error(), "apache is not installed") {
		t.Fatalf("expected ErrInvalidSpec for missing apache, got %v", err)
	}

	h.site(t, siteB, domain("nginx-ok.example", "8.4"))
	if !strings.Contains(h.read(h.r.Paths.QuadletFile(100001, webstack.WebUnit)), "Rootfs=/var/lib/ultrapanel/web/nginx") {
		t.Fatal("expected rootless up-web container to use locked Nginx rootfs")
	}
}

func TestSingleSiteSuspensionKeepsSiblingSiteRunning(t *testing.T) {
	h := newHarness(t)
	p := h.r.Paths
	h.tenant(t, tenantID, tenant(100001, onNginx))

	h.site(t, siteA, domain("alpha.example", "8.4"))
	h.site(t, siteB, domain("beta.example", "8.4"))

	// Suspend only alpha.example while beta.example remains live.
	susA := domain("alpha.example", "8.4")
	susA.Suspended = true
	h.host.ran = nil
	c := h.site(t, siteA, susA)
	if len(c) == 0 || c[0].Reason != "Suspended" {
		t.Fatalf("expected Suspended condition for alpha.example, got %+v", c)
	}
	if !strings.Contains(h.read(p.EdgeFile("alpha.example")), "status 503") {
		t.Fatal("expected alpha.example edge vhost to serve 503 suspended page")
	}
	if h.fs.Exists(p.TenantOriginFile(100001, "alpha.example")) {
		t.Fatal("expected alpha.example origin vhost removed when suspended")
	}
	if !h.fs.Exists(p.TenantOriginFile(100001, "beta.example")) {
		t.Fatal("expected sibling beta.example origin vhost to remain active")
	}
	if strings.Contains(h.read(p.EdgeFile("beta.example")), "status 503") {
		t.Fatal("sibling beta.example must NOT serve suspended page")
	}
	userctl := "runuser -u t100001 -- env XDG_RUNTIME_DIR=/run/user/100001 systemctl --user "
	if h.ran(userctl+"stop up-php-fpm-84.service") || h.ran(userctl+"stop up-web.service") {
		t.Fatalf("sibling active site shares PHP 8.4 and up-web; must not stop shared containers: %v", h.host.ran)
	}
}

func TestPerSiteUIDIsolation(t *testing.T) {
	h := newHarness(t)
	p := h.r.Paths
	h.r.Tenants = &TenantReconciler{
		Root:     p.TenantRoot,
		RelayDir: p.RelayDir,
		KeysDir:  "/etc/ultrapanel/sftp/keys",
		Runner:   h.host,
		FS:       h.fs,
	}
	base := tenant(100000, onNginx)
	base.Limits = &agentv1.ResourceLimits{
		CpuMillicores: 1500, MemoryBytes: 1 << 30, TasksMax: 200, IopsLimit: 1200,
		DiskBytes: 5 << 30, Inodes: 100000,
	}
	h.tenant(t, tenantID, base)
	if err := h.r.Specs.Put(kindTenant, tenantID, base); err != nil {
		t.Fatal(err)
	}

	sA := domain("alpha.example", "8.4")
	sA.UnixUid = 100001
	sB := domain("beta.example", "8.3")
	sB.UnixUid = 100002
	sB.Docroot = "sites/beta.example/public"

	h.site(t, siteA, sA)
	if !h.ran("systemctl set-property user-100001.slice CPUQuota=150% MemoryMax=1073741824 MemorySwapMax=0 TasksMax=200 IOReadIOPSMax=/ 1200 IOWriteIOPSMax=/ 1200 IOReadIOPSMax=/srv/tenants 1200 IOWriteIOPSMax=/srv/tenants 1200") {
		t.Fatalf("expected dedicated slice cgroup limits for 100001, ran: %v", h.host.ran)
	}
	h.site(t, siteB, sB)
	if !h.ran("systemctl set-property user-100002.slice CPUQuota=150% MemoryMax=1073741824 MemorySwapMax=0 TasksMax=200 IOReadIOPSMax=/ 1200 IOWriteIOPSMax=/ 1200 IOReadIOPSMax=/srv/tenants 1200 IOWriteIOPSMax=/srv/tenants 1200") {
		t.Fatalf("expected dedicated slice cgroup limits for 100002, ran: %v", h.host.ran)
	}

	mcsA, _ := webstack.MCSLevel(100001)
	mcsB, _ := webstack.MCSLevel(100002)
	if mcsA == mcsB {
		t.Fatalf("MCS labels must differ per site UID: %s", mcsA)
	}
	if !strings.Contains(h.read(p.QuadletFile(100001, "up-php-fpm-84")), "SecurityLabelLevel="+mcsA) ||
		!strings.Contains(h.read(p.QuadletFile(100002, "up-php-fpm-83")), "SecurityLabelLevel="+mcsB) {
		t.Fatal("expected distinct SELinux MCS levels per site container")
	}
	if !strings.Contains(h.read(p.EdgeFile("alpha.example")), "127.0.0.1:10001") ||
		!strings.Contains(h.read(p.EdgeFile("beta.example")), "127.0.0.1:10002") {
		t.Fatal("expected dedicated per-site loopback origin ports in Caddy edges")
	}
	if h.fs.Exists(p.QuadletFile(100001, "up-php-fpm-83")) || h.fs.Exists(p.QuadletFile(100002, "up-php-fpm-84")) {
		t.Fatal("site containers must not run sibling site's PHP versions")
	}

	// Suspending siteA stops 100001's containers while 100002 stays up.
	susA := domain("alpha.example", "8.4")
	susA.UnixUid = 100001
	susA.Suspended = true
	h.site(t, siteA, susA)
	ctl101 := "runuser -u t100001 -- env XDG_RUNTIME_DIR=/run/user/100001 systemctl --user "
	ctl102 := "runuser -u t100002 -- env XDG_RUNTIME_DIR=/run/user/100002 systemctl --user "
	if !h.ran(ctl101+"stop up-php-fpm-84.service") || !h.ran(ctl101+"stop up-web.service") {
		t.Fatalf("expected 100001 containers stopped when alpha.example suspended: %v", h.host.ran)
	}
	if h.ran(ctl102+"stop up-php-fpm-83.service") || h.ran(ctl102+"stop up-web.service") {
		t.Fatalf("sibling site 100002 containers must stay running: %v", h.host.ran)
	}

	// Deleting siteA retires t100001 while leaving beta.example untouched.
	h.host.ran = nil
	if _, err := h.r.Apply(context.Background(), siteA, susA, true); err != nil {
		t.Fatal(err)
	}
	if !h.ran("usermod --expiredate 1 t100001") || !h.fs.Exists(p.EdgeFile("beta.example")) {
		t.Fatalf("expected t100001 expired and beta.example kept: ran=%v", h.host.ran)
	}
}

func TestMultiScopePHPIniReconciliation(t *testing.T) {
	h := newHarness(t)
	p := h.r.Paths

	tSpec := tenant(100001)
	tSpec.Php = &agentv1.PHPSpec{
		MaxChildren:   8,
		MaxUploadMb:   32,
		MemoryLimitMb: 256,
		Timezone:      "UTC",
		AllowUrlFopen: true,
		PlatformGlobalDirectives: map[string]string{
			"default_socket_timeout": "90",
		},
		GlobalDirectives: map[string]string{
			"short_open_tag": "On",
		},
		CliDirectives: map[string]string{
			"opcache.enable_cli": "On",
			"memory_limit":       "768M",
		},
	}
	h.tenant(t, tenantID, tSpec)

	sSpec := domain("sitephp.example", "8.4")
	sSpec.SitePhp = &agentv1.PHPSpec{
		GlobalDirectives: map[string]string{
			"upload_max_filesize": "200M",
			"post_max_size":       "210M",
		},
	}
	h.site(t, siteA, sSpec)

	fpmConf := h.read(p.PHPConfFile(100001, "8.4"))
	cliINI := h.read(p.PHPINIDir(100001, "8.4") + "/php-cli.ini")
	fpmINI := h.read(p.PHPINIDir(100001, "8.4") + "/php-fpm.ini")
	quadlet := h.read(p.QuadletFile(100001, "up-php-fpm-84"))

	if !strings.Contains(quadlet, "Environment=PHPRC=/srv/tenants/.php-ini") ||
		!strings.Contains(quadlet, "Volume=/etc/ultrapanel/tenants/100001/php-ini-84:/srv/tenants/.php-ini:ro") {
		t.Fatalf("PHP Quadlet missing PHPRC / php-ini volume mount:\n%s", quadlet)
	}
	if !strings.Contains(fpmConf, "php_admin_value[upload_max_filesize] = 200M") ||
		!strings.Contains(fpmConf, "php_admin_flag[short_open_tag] = On") ||
		strings.Contains(fpmConf, "opcache.enable_cli") {
		t.Fatalf("php-fpm.conf scope mismatch:\n%s", fpmConf)
	}
	if !strings.Contains(cliINI, "opcache.enable_cli = On") ||
		!strings.Contains(cliINI, "memory_limit = 768M") ||
		!strings.Contains(cliINI, "short_open_tag = On") ||
		strings.Contains(cliINI, "upload_max_filesize = 200M") {
		t.Fatalf("php-cli.ini scope mismatch:\n%s", cliINI)
	}
	if !strings.Contains(fpmINI, "upload_max_filesize = 200M") || strings.Contains(fpmINI, "opcache.enable_cli") {
		t.Fatalf("php-fpm.ini scope mismatch:\n%s", fpmINI)
	}
}
