// Package dnsprov implements pluggable, ApisCP-style DNS provider integrations
// with uniform zone/record management, ACME DNS-01 hooks, secret redaction,
// and outbound SSRF protections.
package dnsprov

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/10corp/ultrapanel/internal/dnszone"
)

const BuiltinPowerDNSID = "powerdns-local"

var (
	ErrUnknownProvider = errors.New("dnsprov: unknown DNS provider")
	ErrInvalidConfig   = errors.New("dnsprov: invalid provider configuration")
	ErrNotSupported    = errors.New("dnsprov: operation not supported by provider")
	ErrZoneNotFound    = errors.New("dnsprov: zone not found at provider")
)

// FieldSchema describes one credential or configuration input for a provider form.
type FieldSchema struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"` // "text" | "secret" | "url" | "select" | "bool"
	Required    bool     `json:"required,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	Options     []string `json:"options,omitempty"`
	Default     string   `json:"default,omitempty"`
}

// ProviderMeta advertises a provider's capabilities and credential form fields.
type ProviderMeta struct {
	ID                 string        `json:"id"`
	DisplayName        string        `json:"display_name"`
	Description        string        `json:"description"`
	SupportsZoneCRUD   bool          `json:"supports_zone_crud"`
	SupportsDNS01      bool          `json:"supports_dns01"`
	SupportsRecordList bool          `json:"supports_record_list"`
	Fields             []FieldSchema `json:"fields"`
}

// LocalBackend abstracts UltraPanel's built-in local PowerDNS / agent zone store
// so ACME DNS-01 and uniform provider calls work seamlessly without circular imports.
type LocalBackend interface {
	EnsureZone(ctx context.Context, origin string, nameservers []string) error
	DeleteZone(ctx context.Context, origin string) error
	ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error)
	UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error
	DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error
	Nameservers(ctx context.Context, origin string) ([]string, error)
}

// Provider defines the uniform contract implemented by every DNS integration.
type Provider interface {
	Name() string
	Meta() ProviderMeta
	Validate(ctx context.Context) error
	EnsureZone(ctx context.Context, origin string, nameservers []string) error
	DeleteZone(ctx context.Context, origin string) error
	ListRecords(ctx context.Context, origin string) ([]dnszone.Record, error)
	UpsertRecord(ctx context.Context, origin string, rec dnszone.Record) error
	DeleteRecord(ctx context.Context, origin string, rec dnszone.Record) error
	Nameservers(ctx context.Context, origin string) ([]string, error)
	PresentDNS01(ctx context.Context, origin, fqdn, value string) error
	CleanUpDNS01(ctx context.Context, origin, fqdn, value string) error
}

// BulkZoneSyncer is optionally implemented by providers that can replace an entire
// zone atomically in a single API transaction (e.g. PowerDNS).
type BulkZoneSyncer interface {
	SyncZone(ctx context.Context, origin string, nameservers []string, desired []dnszone.Record) error
}

// Options holds trusted runtime dependencies (never deserialized from untrusted user input).
type Options struct {
	HTTPClient     *http.Client
	BaseURL        string // test-only override for httptest servers
	LocalBackend   LocalBackend
	Nameservers    []string
	DialTCP        func(ctx context.Context, network, addr string) (net.Conn, error)
	AllowPrivateIP bool // test-only override for local httptest / loopback servers
}

// Factory constructs a configured Provider instance from non-secret + decrypted credentials.
type Factory func(creds map[string]string, opts Options) (Provider, error)

type entry struct {
	meta    ProviderMeta
	factory Factory
}

var (
	regMu    sync.RWMutex
	registry = map[string]entry{}
)

// Register registers a named DNS provider implementation in the global catalog.
func Register(meta ProviderMeta, factory Factory) {
	id := strings.ToLower(strings.TrimSpace(meta.ID))
	if id == "" || factory == nil {
		panic("dnsprov: invalid provider registration")
	}
	meta.ID = id
	regMu.Lock()
	registry[id] = entry{meta: meta, factory: factory}
	regMu.Unlock()
}

// Get looks up metadata for a registered provider by ID.
func Get(id string) (ProviderMeta, bool) {
	regMu.RLock()
	e, ok := registry[strings.ToLower(strings.TrimSpace(id))]
	regMu.RUnlock()
	if !ok {
		return ProviderMeta{}, false
	}
	return e.meta, true
}

// Catalog returns all registered providers sorted cleanly with powerdns-local first.
func Catalog() []ProviderMeta {
	regMu.RLock()
	out := make([]ProviderMeta, 0, len(registry))
	for _, e := range registry {
		out = append(out, e.meta)
	}
	regMu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == BuiltinPowerDNSID {
			return true
		}
		if out[j].ID == BuiltinPowerDNSID {
			return false
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Build instantiates a registered Provider with the supplied credentials and runtime options.
func Build(id string, creds map[string]string, opts Options) (Provider, error) {
	regMu.RLock()
	e, ok := registry[strings.ToLower(strings.TrimSpace(id))]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, id)
	}
	clean := make(map[string]string, len(creds))
	for k, v := range creds {
		clean[k] = strings.TrimSpace(v)
	}
	return e.factory(clean, opts)
}

// SplitAndValidateCredentials validates raw form/API inputs against provider metadata,
// splitting non-secret config keys from secret keys while rejecting unknown keys.
func SplitAndValidateCredentials(id string, raw map[string]string, opts Options) (nonSecret, secrets map[string]string, hint string, err error) {
	meta, ok := Get(id)
	if !ok {
		return nil, nil, "", fmt.Errorf("%w: %q", ErrUnknownProvider, id)
	}
	known := make(map[string]FieldSchema, len(meta.Fields))
	for _, f := range meta.Fields {
		known[f.Name] = f
	}
	nonSecret = map[string]string{}
	secrets = map[string]string{}
	merged := map[string]string{}

	for k, v := range raw {
		f, exists := known[k]
		if !exists {
			return nil, nil, "", fmt.Errorf("%w: unsupported field %q", ErrInvalidConfig, k)
		}
		val := strings.TrimSpace(v)
		if val == "" && f.Default != "" {
			val = f.Default
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return nil, nil, "", fmt.Errorf("%w: field %q contains disallowed control characters", ErrInvalidConfig, k)
		}
		merged[k] = val
		if f.Kind == "secret" {
			if val != "" {
				secrets[k] = val
			}
		} else if val != "" {
			nonSecret[k] = val
		}
	}
	for _, f := range meta.Fields {
		if merged[f.Name] == "" && f.Default != "" {
			merged[f.Name] = f.Default
			if f.Kind != "secret" {
				nonSecret[f.Name] = f.Default
			}
		}
		if f.Kind == "select" && merged[f.Name] != "" && !slices.Contains(f.Options, merged[f.Name]) {
			return nil, nil, "", fmt.Errorf("%w: invalid option %q for %s", ErrInvalidConfig, merged[f.Name], f.Name)
		}
		if f.Kind == "bool" && merged[f.Name] != "" {
			v := strings.ToLower(merged[f.Name])
			if v != "true" && v != "false" {
				return nil, nil, "", fmt.Errorf("%w: field %s must be true or false", ErrInvalidConfig, f.Name)
			}
			nonSecret[f.Name] = v
			merged[f.Name] = v
		}
		if f.Required && merged[f.Name] == "" {
			return nil, nil, "", fmt.Errorf("%w: %s is required", ErrInvalidConfig, f.Label)
		}
	}

	// Build verifies provider-specific rules (such as token vs key+email or SSRF URLs).
	if _, err := Build(id, merged, opts); err != nil {
		return nil, nil, "", err
	}

	for _, f := range meta.Fields {
		if f.Kind == "secret" && secrets[f.Name] != "" {
			hint = MaskSecret(secrets[f.Name])
			break
		}
	}
	return nonSecret, secrets, hint, nil
}

// MaskSecret redacts a secret while retaining at most the last 4 characters for visual identification.
func MaskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "••••"
	}
	return "••••" + s[len(s)-4:]
}

// MaskCredentials returns a copy of creds with all secret fields masked and safe to display in UI/API.
func MaskCredentials(id string, creds map[string]string) map[string]string {
	meta, ok := Get(id)
	if !ok {
		return nil
	}
	secretSet := make(map[string]bool)
	for _, f := range meta.Fields {
		if f.Kind == "secret" {
			secretSet[f.Name] = true
		}
	}
	out := make(map[string]string, len(creds))
	for k, v := range creds {
		if secretSet[k] {
			out[k] = MaskSecret(v)
		} else {
			out[k] = v
		}
	}
	return out
}

// SyncZone converges an entire zone on p using BulkZoneSyncer if supported or by diffing
// individual records via ListRecords/UpsertRecord/DeleteRecord while preserving active
// transient _acme-challenge TXT records.
func SyncZone(ctx context.Context, p Provider, origin string, nameservers []string, desired []dnszone.Record) error {
	if p == nil {
		return errors.New("dnsprov: nil provider")
	}
	org := normOrigin(origin)
	if !dnszone.ValidOrigin(org) {
		return dnszone.Error("Invalid zone origin.")
	}
	normDesired := make([]dnszone.Record, len(desired))
	for i, r := range desired {
		nr, err := dnszone.Normalize(org, r)
		if err != nil {
			return err
		}
		normDesired[i] = nr
	}
	if bulk, ok := p.(BulkZoneSyncer); ok {
		return bulk.SyncZone(ctx, org, nameservers, normDesired)
	}
	if err := p.EnsureZone(ctx, org, nameservers); err != nil {
		return err
	}
	current, err := p.ListRecords(ctx, org)
	if err != nil {
		return err
	}

	keyOf := func(r dnszone.Record) string {
		return strings.ToLower(r.Name) + "\x00" + strings.ToUpper(r.Type) + "\x00" + r.Content + "\x00" + fmt.Sprint(r.Priority)
	}
	wantMap := make(map[string]dnszone.Record, len(normDesired))
	for _, r := range normDesired {
		wantMap[keyOf(r)] = r
	}
	curMap := make(map[string]dnszone.Record, len(current))
	for _, r := range current {
		nr, err := dnszone.Normalize(org, r)
		if err != nil {
			continue
		}
		curMap[keyOf(nr)] = nr
	}

	// Remove records no longer desired (never touching apex NS/SOA or live ACME TXT challenges).
	for k, cur := range curMap {
		if cur.Type == "SOA" || (cur.Name == "@" && cur.Type == "NS") || strings.HasPrefix(cur.Name, "_acme-challenge") {
			continue
		}
		if _, keep := wantMap[k]; !keep {
			if err := p.DeleteRecord(ctx, org, cur); err != nil {
				return err
			}
		}
	}
	// Upsert missing or changed-TTL records.
	for k, want := range wantMap {
		if want.Name == "@" && want.Type == "NS" {
			// External DNS providers assign their own authoritative NS; skip NS mutation on cloud providers.
			continue
		}
		cur, exists := curMap[k]
		if exists && cur.TTL == want.TTL {
			continue
		}
		if err := p.UpsertRecord(ctx, org, want); err != nil {
			return err
		}
	}
	return nil
}
