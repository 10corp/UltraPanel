package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/dnsprov"
	"github.com/10corp/ultrapanel/internal/nav"
	"github.com/10corp/ultrapanel/internal/paneldb"
	"github.com/10corp/ultrapanel/internal/secretbox"
)

const defaultPanelKEKPath = "/var/lib/ultrapanel-api/kek"

func (c *apiClient) runDNSProvider(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli dns-provider <catalog|list|create|test|set-default|delete> [flags]")
	}
	sub := args[0]
	if sub == "catalog" {
		return c.printOut(dnsprov.Catalog())
	}

	fs := flag.NewFlagSet("dns-provider "+sub, flag.ContinueOnError)
	envFile := fs.String("env", "", "path to DB env file (default /etc/ultrapanel/migrator.env)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN override")
	kekFile := fs.String("kek", defaultPanelKEKPath, "path to master KEK file (0600)")
	id := fs.String("id", "", "DNS provider profile UUID")
	provider := fs.String("provider", "", "provider ID (cloudflare, route53, digitalocean, hetzner, linode, vultr, powerdns-external, rfc2136)")
	name := fs.String("name", "", "profile display name")
	scopeFlag := fs.String("scope", "admin", "owner scope: admin | reseller | account")
	resellerID := fs.String("reseller-id", "", "reseller UUID when -scope=reseller")
	accountID := fs.String("account-id", "", "account UUID when -scope=account")
	credsFile := fs.String("creds-file", "", "root-only 0600 file containing JSON or KEY=VALUE credentials")
	isDefault := fs.Bool("default", false, "mark as default provider for the owner scope")
	skipTest := fs.Bool("skip-test", false, "save without validating live provider connectivity")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	dsn, src, err := resolveMigratorDSN(*dsnFlag, *envFile)
	if err != nil {
		return fmt.Errorf("dns-provider %s (%s): %w", sub, src, err)
	}
	db, err := paneldb.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	switch sub {
	case "list":
		profs, err := db.ListDNSProviderProfiles(ctx, paneldb.AllAccounts)
		if err != nil {
			return err
		}
		return c.printOut(profs)

	case "create":
		if strings.TrimSpace(*provider) == "" {
			return errors.New("--provider is required")
		}
		creds, err := loadDNSCredsInput(*credsFile)
		if err != nil {
			return err
		}
		defer func() {
			for k := range creds {
				creds[k] = ""
			}
		}()
		box, err := loadExistingKEK(*kekFile)
		if err != nil {
			return err
		}
		display := strings.TrimSpace(*name)
		if display == "" {
			if m, ok := dnsprov.Get(*provider); ok {
				display = m.DisplayName
			} else {
				display = *provider
			}
		}
		if !*skipTest {
			p, err := dnsprov.Build(*provider, creds, dnsprov.Options{})
			if err != nil {
				return err
			}
			vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			verr := p.Validate(vctx)
			cancel()
			if verr != nil {
				return fmt.Errorf("provider validation failed: %w", verr)
			}
		}
		prof, err := db.CreateDNSProviderProfile(ctx, paneldb.AllAccounts, paneldb.DNSProviderProfileInput{
			OwnerScope:  *scopeFlag,
			ResellerID:  *resellerID,
			AccountID:   *accountID,
			Provider:    *provider,
			DisplayName: display,
			IsDefault:   *isDefault,
			Credentials: creds,
		}, box.Seal)
		if err != nil {
			return err
		}
		return c.printOut(prof)

	case "test":
		if *id == "" {
			return errors.New("--id is required")
		}
		box, err := loadExistingKEK(*kekFile)
		if err != nil {
			return err
		}
		prof, creds, err := db.GetDNSProviderCredentials(ctx, paneldb.AllAccounts, *id, box.Open)
		if err != nil {
			return err
		}
		defer func() {
			for k := range creds {
				creds[k] = ""
			}
		}()
		p, err := dnsprov.Build(prof.Provider, creds, dnsprov.Options{})
		if err != nil {
			_ = db.UpdateDNSProviderStatus(ctx, *id, err)
			return err
		}
		vctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		verr := p.Validate(vctx)
		cancel()
		_ = db.UpdateDNSProviderStatus(ctx, *id, verr)
		if verr != nil {
			return verr
		}
		return c.printOut(map[string]any{"ok": true, "id": *id, "provider": prof.Provider})

	case "set-default":
		if *id == "" {
			return errors.New("--id is required")
		}
		if err := db.SetDefaultDNSProviderProfile(ctx, paneldb.AllAccounts, *id); err != nil {
			return err
		}
		return c.printOut(map[string]any{"ok": true, "default_id": *id})

	case "delete":
		if *id == "" {
			return errors.New("--id is required")
		}
		if err := db.DeleteDNSProviderProfile(ctx, paneldb.AllAccounts, *id); err != nil {
			return err
		}
		return c.printOut(map[string]any{"deleted": true, "id": *id})

	default:
		return fmt.Errorf("unknown dns-provider subcommand %q", sub)
	}
}

func (c *apiClient) runServerProfile(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ultracli server-profile <get|set> [flags]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("server-profile "+sub, flag.ContinueOnError)
	envFile := fs.String("env", "", "path to DB env file (default /etc/ultrapanel/migrator.env)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN override")
	profileFlag := fs.String("profile", string(nav.ProfileFullStack), "server profile: full_stack | web_only | mail_only | dns_only")
	overridesFlag := fs.String("overrides", "", "comma-separated module toggles e.g. dns=true,mail=false")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	dsn, _, err := resolveMigratorDSN(*dsnFlag, *envFile)
	if err != nil {
		return err
	}
	db, err := paneldb.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	switch sub {
	case "get":
		st, err := db.ServerProfile(ctx)
		if err != nil {
			return err
		}
		return c.printOut(st)
	case "set":
		sp := nav.ServerProfile(strings.ToLower(strings.TrimSpace(*profileFlag)))
		overrides := map[nav.Module]bool{}
		for _, tok := range strings.Split(*overridesFlag, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				return fmt.Errorf("invalid override %q (want module=true|false)", tok)
			}
			b := strings.ToLower(strings.TrimSpace(v))
			if b != "true" && b != "false" {
				return fmt.Errorf("invalid override value %q (want true or false)", v)
			}
			overrides[nav.Module(strings.TrimSpace(k))] = b == "true"
		}
		if err := db.SaveServerProfile(ctx, paneldb.ServerProfileSettings{
			Profile:   sp,
			Overrides: overrides,
		}, ""); err != nil {
			return err
		}
		return c.printOut(map[string]any{"profile": sp, "overrides": overrides})
	default:
		return fmt.Errorf("unknown server-profile subcommand %q", sub)
	}
}

func loadExistingKEK(path string) (*secretbox.Box, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read master KEK %s (ensure panel-api initialized it): %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return secretbox.New(b)
}

func loadDNSCredsInput(path string) (map[string]string, error) {
	if strings.TrimSpace(path) != "" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("read creds file %s: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", path)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf("%s has overly permissive mode %04o (must not be group/world readable)", path, perm)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		return parseDNSCredsBytes(raw)
	}
	if env := strings.TrimSpace(os.Getenv("ULTRAPANEL_DNS_CREDS")); env != "" {
		return parseDNSCredsBytes([]byte(env))
	}
	return nil, errors.New("provide --creds-file (0600 JSON or KEY=VALUE) or ULTRAPANEL_DNS_CREDS env var")
}

func parseDNSCredsBytes(raw []byte) (map[string]string, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return nil, errors.New("credentials input is empty")
	}
	if strings.HasPrefix(s, "{") {
		out := map[string]string{}
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, fmt.Errorf("parse JSON credentials: %w", err)
		}
		return out, nil
	}
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid credentials line (expected key=value)")
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no credentials found in input")
	}
	return out, nil
}
