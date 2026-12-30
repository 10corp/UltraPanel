// Command ultracli is UltraPanel's unified Native Go CLI (`ultracli`), supporting `--json`
// machine output across user, domains, ssl, php, wp, backup, waf, hooks, update, and transfer.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/apigen"
	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/config"
	"github.com/10corp/ultrapanel/internal/cpbackup"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
	"github.com/10corp/ultrapanel/internal/secretbox"
	"github.com/10corp/ultrapanel/internal/transfer"
	"github.com/10corp/ultrapanel/internal/version"
	"github.com/10corp/ultrapanel/internal/webstack"
	"github.com/10corp/ultrapanel/internal/wp"
)

type apiClient struct {
	baseURL string
	token   string
	jsonOut bool
	cl      *http.Client
}

func (c *apiClient) httpClient() *http.Client {
	if c.cl == nil {
		c.cl = &http.Client{Timeout: 30 * time.Second}
	}
	return c.cl
}

func (c *apiClient) call(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	if c.token == "" {
		return nil, errors.New("ULTRAPANEL_API_TOKEN or --token is required for control-plane API commands")
	}
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	u := strings.TrimRight(c.baseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var er struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &er) == nil && er.Error != "" {
			return nil, fmt.Errorf("API %s %s (%d): %s", method, path, resp.StatusCode, er.Error)
		}
		return nil, fmt.Errorf("API %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *apiClient) printRaw(raw json.RawMessage) error {
	var anyVal any
	if err := json.Unmarshal(raw, &anyVal); err != nil {
		_, werr := os.Stdout.Write(raw)
		return werr
	}
	return c.printOut(anyVal)
}

func (c *apiClient) printOut(v any) error {
	enc := json.NewEncoder(os.Stdout)
	if !c.jsonOut {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ultracli: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("ultracli", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "emit compact machine-readable JSON")
	apiURL := fs.String("url", envOr("ULTRAPANEL_API_URL", "http://127.0.0.1:8090"), "UltraPanel control-plane URL")
	token := fs.String("token", os.Getenv("ULTRAPANEL_API_TOKEN"), "UltraPanel bearer API token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return fmt.Errorf("usage: ultracli [--json] <user|domains|ssl|php|wp|apps|git|dns-cluster|dns-provider|server-profile|mail-queue|openapi|backup|waf|hooks|migrate|update|transfer|version> [subcommand] [flags]")
	}
	client := &apiClient{baseURL: *apiURL, token: *token, jsonOut: *jsonFlag}
	ctx := context.Background()

	switch rest[0] {
	case "version":
		return client.printOut(map[string]string{"version": version.Version})
	case "migrate":
		return client.runMigrate(ctx, rest[1:])
	case "dns-provider":
		return client.runDNSProvider(ctx, rest[1:])
	case "server-profile":
		return client.runServerProfile(ctx, rest[1:])
	case "openapi":
		return runOpenAPI(rest[1:])
	case "apps":
		return client.runApps(ctx, rest[1:])
	case "git":
		return client.runGit(ctx, rest[1:])
	case "dns-cluster":
		return client.runDNSCluster(ctx, rest[1:])
	case "mail-queue":
		return client.runMailQueue(ctx, rest[1:])
	case "user":
		return client.runUser(ctx, rest[1:])
	case "domains":
		return client.runDomains(ctx, rest[1:])
	case "ssl":
		return client.runSSL(ctx, rest[1:])
	case "php":
		return client.runPHP(ctx, rest[1:])
	case "wp":
		return client.runWP(ctx, rest[1:])
	case "backup":
		return client.runBackup(ctx, rest[1:])
	case "waf":
		return client.runWAF(ctx, rest[1:])
	case "hooks":
		return client.runHooks(ctx, rest[1:])
	case "update":
		return client.runUpdate(ctx, rest[1:])
	case "transfer":
		return client.runTransfer(ctx, rest[1:])
	case "import-cpmove":
		return client.runImportCpmove(rest[1:])
	default:
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

func (c *apiClient) runUser(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli user <list|create|suspend|unsuspend|quota|delete|impersonate>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "account UUID")
	username := fs.String("username", "", "account username")
	email := fs.String("email", "", "account email")
	plan := fs.String("plan", "", "plan UUID")
	node := fs.String("node", "", "node UUID")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "list":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/accounts", nil)
	case "create":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/accounts", map[string]string{
			"username": *username, "email": *email, "plan_id": *plan, "node_id": *node,
		})
	case "suspend":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/accounts/"+*id+"/suspend", map[string]string{})
	case "unsuspend":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/accounts/"+*id+"/unsuspend", map[string]string{})
	case "quota":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/accounts/"+*id+"/plan", map[string]string{"plan_id": *plan})
	case "delete":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/accounts/"+*id, nil)
	case "impersonate":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/accounts/"+*id, nil)
	default:
		return fmt.Errorf("unknown user action %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runDomains(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli domains <list|add|remove|suspend|unsuspend|origin-switch|cache-purge>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("domains "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "site UUID")
	account := fs.String("account", "", "account UUID")
	name := fs.String("name", "", "domain name")
	php := fs.String("php", "8.4", "PHP version")
	server := fs.String("server", "nginx", "origin web server: nginx|apache")
	reason := fs.String("reason", "", "suspension reason")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "list":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/sites", nil)
	case "add":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites", map[string]string{
			"account_id": *account, "name": *name, "php_version": *php,
		})
	case "remove":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/sites/"+*id, nil)
	case "suspend":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*id+"/suspend", map[string]string{"reason": *reason})
	case "unsuspend":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*id+"/unsuspend", map[string]string{})
	case "origin-switch":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*id+"/webserver", map[string]string{"web_server": *server})
	case "cache-purge":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*id+"/cache", map[string]string{"action": "clear"})
	default:
		return fmt.Errorf("unknown domains action %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runSSL(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli ssl <generate-csr|upload-ev|tls|status>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("ssl "+sub, flag.ContinueOnError)
	siteID := fs.String("site", "", "site UUID")
	org := fs.String("org", "", "Organization name")
	alg := fs.String("alg", "ecdsa-p256", "key algorithm: ecdsa-p256|rsa-2048|rsa-4096")
	certFile := fs.String("cert", "", "path to fullchain.pem")
	keyFile := fs.String("key", "", "path to privkey.pem (optional when generated from pending CSR)")
	forceHTTPS := fs.Bool("force-https", true, "redirect HTTP to HTTPS")
	minTLS := fs.String("min-tls", "1.2", "minimum TLS version: 1.2|1.3")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "generate-csr":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*siteID+"/ssl/csr", map[string]string{
			"Organization": *org, "KeyAlgorithm": *alg,
		})
	case "upload-ev":
		certPEM, rerr := os.ReadFile(*certFile)
		if rerr != nil {
			return rerr
		}
		var keyPEM []byte
		if *keyFile != "" {
			if keyPEM, rerr = os.ReadFile(*keyFile); rerr != nil {
				return rerr
			}
		}
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*siteID+"/ssl/custom", map[string]string{
			"fullchain_pem": string(certPEM), "private_key_pem": string(keyPEM),
		})
	case "tls":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/sites/"+*siteID+"/tls", map[string]any{
			"force_https": *forceHTTPS, "min_tls_version": *minTLS,
		})
	case "status":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/sites", nil)
	default:
		return fmt.Errorf("unknown ssl action %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runPHP(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		if c.token == "" {
			return c.printOut(map[string]any{"supported_versions": webstack.SupportedPHPVersions})
		}
		raw, err := c.call(ctx, http.MethodGet, "/api/v1/plans", nil)
		if err != nil {
			return err
		}
		return c.printRaw(raw)
	}
	if args[0] == "install-image" {
		fs := flag.NewFlagSet("php install-image", flag.ContinueOnError)
		ver := fs.String("version", "8.4", "PHP version (7.4..8.6)")
		source := fs.String("source", "repo", "image source: repo | almalinux10 | openpanel")
		exclusive := fs.Bool("exclusive-repo", true, "when -source=repo, restrict container DNF strictly to ultrapanel.repo + base OS")
		rootDir := fs.String("dir", "/var/lib/ultrapanel/php-fpm", "PHP rootfs directory")
		deployDir := fs.String("deploy-dir", "/usr/local/share/ultrapanel/el10", "Containerfile directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if !webstack.ValidPHP(*ver) {
			return fmt.Errorf("unsupported PHP version %q (supported: %v)", *ver, webstack.SupportedPHPVersions)
		}
		dest := filepath.Join(*rootDir, *ver)
		img := "localhost/ultrapanel/php-fpm:" + *ver
		var buildArgs []string
		switch *source {
		case "repo":
			tag := strings.ReplaceAll(*ver, ".", "")
			buildArgs = []string{"build"}
			if _, err := os.Stat("/etc/yum.repos.d/ultrapanel.repo"); err == nil {
				buildArgs = append(buildArgs, "-v", "/etc/yum.repos.d/ultrapanel.repo:/etc/yum.repos.d/ultrapanel.repo:ro")
			}
			if _, err := os.Stat("/etc/pki/rpm-gpg"); err == nil {
				buildArgs = append(buildArgs, "-v", "/etc/pki/rpm-gpg:/etc/pki/rpm-gpg:ro")
			}
			exVal := "no"
			if *exclusive {
				exVal = "yes"
			}
			buildArgs = append(buildArgs, "--build-arg", "TAG="+tag, "--build-arg", "EXCLUSIVE_REPO="+exVal, "-t", img, "-f", filepath.Join(*deployDir, "Containerfile.php-repo"), *deployDir)
		case "openpanel":
			buildArgs = []string{"build", "--build-arg", "VERSION=" + *ver, "-t", img, "-f", filepath.Join(*deployDir, "Containerfile.openpanel-php"), *deployDir}
		case "almalinux10":
			if *ver != "8.4" {
				return errors.New("AlmaLinux 10 official AppStream repository provides PHP 8.4; use -source repo for custom PHP 7.4-8.6+")
			}
			buildArgs = []string{"build", "--build-arg", "TAG=84", "-t", img, "-f", filepath.Join(*deployDir, "Containerfile"), *deployDir}
		case "remi":
			return errors.New("Remi PHP repository is disabled for security; use -source repo with custom signed ultrapanel-php RPMs")
		default:
			return fmt.Errorf("unsupported php image source %q (allowed: repo | almalinux10 | openpanel)", *source)
		}
		if out, err := exec.CommandContext(ctx, "podman", buildArgs...).CombinedOutput(); err != nil {
			return fmt.Errorf("podman build: %s: %w", strings.TrimSpace(string(out)), err)
		}
		cidOut, err := exec.CommandContext(ctx, "podman", "create", img, "true").Output()
		if err != nil {
			return fmt.Errorf("podman create: %w", err)
		}
		cid := strings.TrimSpace(string(cidOut))
		defer func() { _ = exec.Command("podman", "rm", cid).Run() }()
		tmpDest := dest + ".new"
		_ = os.RemoveAll(tmpDest)
		if err := os.MkdirAll(tmpDest, 0o755); err != nil {
			return err
		}
		expCmd := exec.CommandContext(ctx, "podman", "export", cid)
		tarCmd := exec.CommandContext(ctx, "tar", "-xp", "--numeric-owner", "-C", tmpDest)
		pipe, err := expCmd.StdoutPipe()
		if err != nil {
			return err
		}
		tarCmd.Stdin = pipe
		if err := tarCmd.Start(); err != nil {
			return err
		}
		if err := expCmd.Run(); err != nil {
			return err
		}
		if err := tarCmd.Wait(); err != nil {
			return err
		}
		_ = os.RemoveAll(filepath.Join(tmpDest, "run"))
		_ = os.MkdirAll(filepath.Join(tmpDest, "run"), 0o755)
		_ = os.RemoveAll(dest)
		if err := os.Rename(tmpDest, dest); err != nil {
			return err
		}
		_ = exec.CommandContext(ctx, "restorecon", "-R", dest).Run()
		return c.printOut(map[string]string{"version": *ver, "source": *source, "rootfs": dest})
	}
	return fmt.Errorf("php subcommand %q runs via site/node control endpoints", args[0])
}

func (c *apiClient) runWP(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli wp <install|update|clone|login-url>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("wp "+sub, flag.ContinueOnError)
	uid := fs.Uint("uid", 0, "tenant unix UID (>= 100000)")
	php := fs.String("php", "8.4", "PHP version")
	docroot := fs.String("docroot", "public_html", "docroot relative to tenant home")
	siteURL := fs.String("url", "", "site URL (https://...)")
	target := fs.String("target", "all", "update target: core|plugins|themes|all")
	dstDoc := fs.String("staging-docroot", "sites/staging", "staging docroot")
	dstURL := fs.String("staging-url", "", "staging URL")
	adminUser := fs.String("admin", "admin", "WP admin username")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	mgr := wp.Manager{}
	spec := wp.ExecSpec{UID: uint32(*uid), PHPVersion: *php, Docroot: *docroot}
	switch sub {
	case "update":
		out, err := mgr.Update(ctx, spec, *target)
		if err != nil {
			return err
		}
		return c.printOut(out)
	case "clone", "staging":
		dst := spec
		dst.Docroot = *dstDoc
		if err := mgr.CloneToStaging(ctx, spec, dst, *siteURL, *dstURL); err != nil {
			return err
		}
		return c.printOut(map[string]string{"cloned_to": *dstDoc, "url": *dstURL})
	case "login-url":
		sec := os.Getenv("ULTRAPANEL_WP_SSO_SECRET")
		if len(sec) < 32 {
			return errors.New("ULTRAPANEL_WP_SSO_SECRET must be set to at least 32 random bytes")
		}
		tok, err := wp.CreateAutoLogin(*siteURL, *adminUser, []byte(sec), 2*time.Minute, time.Now())
		if err != nil {
			return err
		}
		return c.printOut(tok)
	default:
		return fmt.Errorf("unknown wp action %q", sub)
	}
}

func (c *apiClient) runBackup(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli backup <list|prune>")
	}
	return c.printOut(map[string]any{"subcommand": args[0], "policy_keep_daily": 14, "policy_keep_weekly": 2})
}

func (c *apiClient) runWAF(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli waf <enable|disable|exclude-rule|bot-block>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("waf "+sub, flag.ContinueOnError)
	siteID := fs.String("site", "", "site UUID")
	paranoia := fs.Int("paranoia", 1, "OWASP CRS paranoia level 1..4")
	uaCSV := fs.String("ua", "", "comma-separated blocked User-Agent substrings")
	ruleID := fs.Int("rule", 0, "CRS rule ID to exclude")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	mode := "on"
	if sub == "disable" {
		mode = "off"
	}
	var ex []int32
	if *ruleID > 0 {
		ex = []int32{int32(*ruleID)}
	}
	var uas []string
	if *uaCSV != "" {
		for _, u := range strings.Split(*uaCSV, ",") {
			if u = strings.TrimSpace(u); u != "" {
				uas = append(uas, u)
			}
		}
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v1/sites/"+*siteID+"/waf", map[string]any{
		"mode": mode, "paranoia": *paranoia, "exceptions": ex, "blocked_user_agents": uas,
	})
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runHooks(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli hooks <list|register|test|delete>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("hooks "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "hook UUID")
	name := fs.String("name", "", "hook name")
	ev := fs.String("event", "user.create", "lifecycle event")
	phase := fs.String("phase", "post", "pre|post")
	targetType := fs.String("type", "webhook", "webhook|exec")
	target := fs.String("target", "", "URL or basename")
	secret := fs.String("secret", "", "HMAC secret")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "list":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/hooks", nil)
	case "register":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/hooks", map[string]any{
			"Name": *name, "Event": *ev, "Phase": *phase, "TargetType": *targetType, "Target": *target, "Secret": *secret, "Enabled": true,
		})
	case "test":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/hooks/"+*id+"/test", map[string]string{})
	case "delete":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/hooks/"+*id, nil)
	default:
		return fmt.Errorf("unknown hooks action %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runImportCpmove(args []string) error {
	fs := flag.NewFlagSet("import-cpmove", flag.ContinueOnError)
	filePath := fs.String("file", "", "path to cpmove-*.tar.gz or backup-*.tar.gz archive")
	if err := fs.Parse(args); err != nil {
		return err
	}
	target := strings.TrimSpace(*filePath)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("usage: ultracli import-cpmove [-file] <cpmove-*.tar.gz>")
	}
	f, err := os.Open(target)
	if err != nil {
		return err
	}
	defer f.Close()
	summary, err := cpbackup.Inspect(f)
	if err != nil {
		return err
	}
	return c.printOut(summary)
}

func (c *apiClient) runTransfer(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli transfer <pkgacct|restorepkg|push|pull|import-cpanel>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("transfer "+sub, flag.ContinueOnError)
	acct := fs.String("account", "", "source account username or UUID")
	toURI := fs.String("to", "", "ssh://... or mtls://... destination URI")
	fromURI := fs.String("from", "", "ssh://... or mtls://... source URI")
	filePath := fs.String("file", "", "archive path")
	toStdout := fs.Bool("stdout", false, "stream .tar.zst to stdout")
	fromStdin := fs.Bool("stdin", false, "read streamed archive from stdin")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch sub {
	case "import-cpanel":
		if *filePath == "" {
			return errors.New("-file path to cpmove-*.tar.gz required")
		}
		f, err := os.Open(*filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		summary, err := cpbackup.Inspect(f)
		if err != nil {
			return err
		}
		return c.printOut(summary)
	case "pkgacct":
		apiCfg, err := config.LoadAPI()
		if err != nil {
			return err
		}
		db, err := paneldb.Open(ctx, apiCfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		m, err := db.ExportManifest(ctx, paneldb.AllAccounts, *acct, true)
		if err != nil {
			return err
		}
		exp := &pkgacct.Exporter{
			HomeRoot:    envOr("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"),
			Compression: pkgacct.CompressionZstd,
			Dumper:      pkgacct.MySQLDumper{Socket: envOr("ULTRAPANEL_MYSQL_SOCKET", "/run/mysqld/mysqld.sock"), User: envOr("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent")},
		}
		if *toStdout || *filePath == "-" {
			_, _, err := transfer.PkgAcct(ctx, exp, m, os.Stdout)
			return err
		}
		f, err := os.Create(*filePath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, _, err = transfer.PkgAcct(ctx, exp, m, f)
		return err
	case "push":
		apiCfg, err := config.LoadAPI()
		if err != nil {
			return err
		}
		db, err := paneldb.Open(ctx, apiCfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		m, err := db.ExportManifest(ctx, paneldb.AllAccounts, *acct, true)
		if err != nil {
			return err
		}
		ep, err := transfer.ParseEndpoint(*toURI)
		if err != nil {
			return err
		}
		exp := &pkgacct.Exporter{
			HomeRoot:    envOr("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"),
			Compression: pkgacct.CompressionZstd,
			Dumper:      pkgacct.MySQLDumper{Socket: envOr("ULTRAPANEL_MYSQL_SOCKET", "/run/mysqld/mysqld.sock"), User: envOr("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent")},
		}
		agentDir := envOr("ULTRAPANEL_AGENT_DIR", "/etc/ultrapanel/agent")
		var res transfer.Result
		if ep.Mode == transfer.ModeSSH {
			res, err = transfer.PushOverSSH(ctx, exp, m, transfer.SSHConfig{Host: ep.Host, Port: ep.Port, User: ep.User}, transfer.RemoteRestoreOptions{})
		} else {
			res, err = transfer.PushOverMTLS(ctx, ep.Addr, transfer.MTLSConfig{
				CAFile: filepath.Join(agentDir, "ca.crt"), CertFile: filepath.Join(agentDir, "node.crt"), KeyFile: filepath.Join(agentDir, "node.key"),
			}, "", exp, m, transfer.RemoteRestoreOptions{})
		}
		if err != nil {
			return err
		}
		return c.printOut(res)
	case "restorepkg", "pull":
		apiCfg, err := config.LoadAPI()
		if err != nil {
			return err
		}
		db, err := paneldb.Open(ctx, apiCfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		caps, planID, nodeID, err := db.DestinationCaps(ctx, "", "")
		if err != nil {
			return err
		}
		box, err := secretbox.LoadOrCreateKEK(apiCfg.KEKFile)
		if err != nil {
			return err
		}
		ropts := restorepkg.Options{
			HomeRoot: envOr("ULTRAPANEL_TENANT_ROOT", "/srv/tenants"), Chown: os.Geteuid() == 0, VerifyChecksums: true, Caps: caps,
			Provisioner: cliProv{db: db, planID: planID, nodeID: nodeID, seal: box.Seal},
			Loader:      restorepkg.MySQLLoader{Socket: envOr("ULTRAPANEL_MYSQL_SOCKET", "/run/mysqld/mysqld.sock"), User: envOr("ULTRAPANEL_MYSQL_USER", "ultrapanel_agent"), EnsureDatabase: true},
		}
		if *fromURI != "" {
			ep, perr := transfer.ParseEndpoint(*fromURI)
			if perr != nil {
				return perr
			}
			var res transfer.Result
			if ep.Mode == transfer.ModeSSH {
				res, err = transfer.PullOverSSH(ctx, transfer.SSHConfig{Host: ep.Host, Port: ep.Port, User: ep.User}, *acct, transfer.RemoteExportOptions{}, ropts)
			} else {
				agentDir := envOr("ULTRAPANEL_AGENT_DIR", "/etc/ultrapanel/agent")
				res, err = transfer.PullOverMTLS(ctx, ep.Addr, transfer.MTLSConfig{
					CAFile: filepath.Join(agentDir, "ca.crt"), CertFile: filepath.Join(agentDir, "node.crt"), KeyFile: filepath.Join(agentDir, "node.key"),
				}, "", *acct, transfer.RemoteExportOptions{}, ropts)
			}
			if err != nil {
				return err
			}
			return c.printOut(res)
		}
		var r io.Reader = os.Stdin
		if !*fromStdin && *filePath != "-" && *filePath != "" {
			f, oerr := os.Open(*filePath)
			if oerr != nil {
				return oerr
			}
			defer f.Close()
			r = f
		}
		rep, _, err := transfer.RestorePkg(ctx, r, ropts)
		if err != nil {
			return err
		}
		return c.printOut(rep)
	default:
		return fmt.Errorf("unknown transfer action %q", sub)
	}
}

type cliProv struct {
	db             *paneldb.DB
	planID, nodeID string
	seal           paneldb.Sealer
}

func (p cliProv) Provision(ctx context.Context, m pkgacct.Manifest) (restorepkg.ProvisionResult, error) {
	return p.db.RestoreManifest(ctx, m, paneldb.RestoreDBOptions{PlanID: p.planID, NodeID: p.nodeID}, p.seal)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func runOpenAPI(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ContinueOnError)
	format := fs.String("format", "json", "json | yaml")
	serverURL := fs.String("server", "https://panel.example.com", "server base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.EqualFold(*format, "yaml") {
		_, err := os.Stdout.Write(apigen.SpecYAML(*serverURL, "UltraPanel"))
		return err
	}
	raw, err := apigen.SpecJSON(*serverURL, "UltraPanel")
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(raw))
	return err
}

func (c *apiClient) runApps(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "catalog" {
		return c.printOut(map[string]any{"catalog": appinstall.Catalog(), "runtimes": appinstall.SupportedRuntimes})
	}
	sub := args[0]
	fs := flag.NewFlagSet("apps "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "app deployment UUID")
	account := fs.String("account", "", "account UUID")
	domainID := fs.String("domain-id", "", "site domain UUID")
	kind := fs.String("kind", "nodejs", "cms | nodejs")
	slug := fs.String("slug", "", "app slug")
	name := fs.String("name", "", "app name")
	ver := fs.String("version", "22", "runtime version")
	docroot := fs.String("docroot", "public_html", "docroot")
	subdir := fs.String("subdir", "", "optional target subfolder for CMS install")
	port := fs.Int("port", 0, "loopback port (0 = auto-assign)")
	cmdStr := fs.String("cmd", "", "startup command")
	autoDB := fs.Bool("auto-db", false, "auto-create MySQL database & user for CMS")
	installDeps := fs.Bool("install-deps", false, "run npm install --omit=dev on runtime creation")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "list":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/apps", nil)
	case "create":
		payload := map[string]any{
			"account_id":      *account,
			"domain_id":       *domainID,
			"kind":            *kind,
			"app_slug":        *slug,
			"name":            *name,
			"runtime_version": *ver,
			"docroot":         *docroot,
			"port":            *port,
			"startup_cmd":     *cmdStr,
			"subdir":          *subdir,
			"auto_db":         *autoDB,
			"install_deps":    *installDeps,
		}
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/apps", payload)
	case "scan":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/apps/scan", map[string]string{"account_id": *account})
	case "start", "stop", "restart":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/apps/"+*id+"/"+sub, map[string]string{})
	case "delete":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/apps/"+*id, nil)
	default:
		return fmt.Errorf("unknown apps subcommand %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runGit(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli git <list|create|deploy|delete>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("git "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "git repo UUID")
	account := fs.String("account", "", "account UUID")
	name := fs.String("name", "", "repo name")
	repoURL := fs.String("repo", "", "git repository URL")
	branch := fs.String("branch", "main", "branch")
	dir := fs.String("dir", "public_html", "deploy dir")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "list":
		raw, err = c.call(ctx, http.MethodGet, "/api/v1/git", nil)
	case "create":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/git", paneldb.GitRepository{
			AccountID: *account, Name: *name, RepoURL: *repoURL, Branch: *branch, DeployDir: *dir,
		})
	case "deploy":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/git/"+*id+"/deploy", map[string]string{})
	case "delete":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/git/"+*id, nil)
	default:
		return fmt.Errorf("unknown git subcommand %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runDNSCluster(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		raw, err := c.call(ctx, http.MethodGet, "/api/v1/dns/cluster", nil)
		if err != nil {
			return err
		}
		return c.printRaw(raw)
	}
	sub := args[0]
	fs := flag.NewFlagSet("dns-cluster "+sub, flag.ContinueOnError)
	id := fs.String("id", "", "peer UUID")
	name := fs.String("name", "", "peer name")
	ip := fs.String("ipv4", "", "peer IPv4")
	port := fs.Int("port", 53, "port")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	var raw json.RawMessage
	var err error
	switch sub {
	case "add":
		raw, err = c.call(ctx, http.MethodPost, "/api/v1/dns/cluster", map[string]any{"name": *name, "ipv4": *ip, "port": *port})
	case "delete":
		raw, err = c.call(ctx, http.MethodDelete, "/api/v1/dns/cluster/"+*id, nil)
	default:
		return fmt.Errorf("unknown dns-cluster subcommand %q", sub)
	}
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}

func (c *apiClient) runMailQueue(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		fs := flag.NewFlagSet("mail-queue list", flag.ContinueOnError)
		nodeID := fs.String("node-id", "", "mail node UUID")
		if len(args) > 0 {
			_ = fs.Parse(args[1:])
		}
		raw, err := c.call(ctx, http.MethodGet, "/api/v1/mail/queue?node_id="+*nodeID, nil)
		if err != nil {
			return err
		}
		return c.printRaw(raw)
	}
	sub := args[0]
	fs := flag.NewFlagSet("mail-queue "+sub, flag.ContinueOnError)
	nodeID := fs.String("node-id", "", "mail node UUID")
	qid := fs.String("queue-id", "", "Postfix queue ID")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v1/mail/queue", map[string]string{
		"node_id": *nodeID, "action": sub, "queue_id": *qid,
	})
	if err != nil {
		return err
	}
	return c.printRaw(raw)
}
