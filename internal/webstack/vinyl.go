package webstack

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// VCL is Vinyl Cache 9.1 LTS's main configuration, the same on every server. It includes RoutesVCL.
//
//go:embed default.vcl
var VCL []byte

func (p Paths) VCLFile() string       { return p.VinylDir + "/default.vcl" }
func (p Paths) RoutesVCLFile() string { return p.VinylDir + "/routes.vcl" }

// VCLPrefix starts the names of the configurations the agent loads into Vinyl Cache. Only
// those may ever be discarded.
const VCLPrefix = "up_"

// VCLName names a configuration inside Vinyl Cache after its content, so a changed one gets
// loaded under a new name and an unchanged one isn't loaded twice.
func VCLName(routes []byte) string {
	h := sha256.New()
	h.Write(VCL)
	h.Write(routes)
	return fmt.Sprintf("%s%x", VCLPrefix, h.Sum(nil)[:10])
}

// VinylPreset is how Vinyl Cache treats a site's cookies and addresses.
type VinylPreset string

const (
	PresetNone      VinylPreset = "none"
	PresetWordPress VinylPreset = "wordpress"
	PresetDrupal11  VinylPreset = "drupal11"
)

// VinylSettings are what an account can choose for its cache. There is no way to give
// Vinyl Cache code: every field has a strict form.
type VinylSettings struct {
	Enabled             bool
	DefaultTTLSeconds   int // 0 = 300
	Preset              VinylPreset
	PurgeToken          string // hex; "" = nothing can be cleared
	CustomBypassPaths   []string
	CustomBypassCookies []string
}

// SiteOriginOverride routes a single site (with its aliases) to a different origin than
// the account's default (e.g., Apache for live .htaccess while the account defaults to Nginx).
type SiteOriginOverride struct {
	Names     []string
	WebServer string
}

// SiteVinylTarget maps a per-website container backend (domain id + site UID) inside Vinyl.
type SiteVinylTarget struct {
	SiteID string
	UID    uint32
}

// AccountVinylConfig is one account in routes.vcl.
type AccountVinylConfig struct {
	AccountID string
	UID       uint32
	WebServer string
	VinylSettings
	SiteOverrides []SiteOriginOverride
	Targets       []SiteVinylTarget
}

const (
	MinVinylTTL, MaxVinylTTL = 10, 7 * 86400
	MaxBypass                = 20 // paths, and cookies
	defaultVinylTTL          = 300
)

var (
	reAccountID  = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,64}$`)
	rePurgeToken = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	reBypassPath = regexp.MustCompile(`^/[A-Za-z0-9/._~-]{0,199}$`)
	reCookieName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// ValidBypassPath reports whether p can be an exception from the cache.
func ValidBypassPath(p string) bool {
	return reBypassPath.MatchString(p) && !strings.Contains(p, "..") && !strings.Contains(p, "//")
}

// ValidBypassCookie reports whether name is a plain cookie name.
func ValidBypassCookie(name string) bool { return reCookieName.MatchString(name) }

// Validate checks the settings before anything is rendered.
func (v VinylSettings) Validate() error {
	switch {
	case !slices.Contains([]VinylPreset{"", PresetNone, PresetWordPress, PresetDrupal11}, v.Preset):
		return invalid("vinyl preset %q", v.Preset)
	case v.DefaultTTLSeconds != 0 && (v.DefaultTTLSeconds < MinVinylTTL || v.DefaultTTLSeconds > MaxVinylTTL):
		return invalid("vinyl default_ttl_seconds %d", v.DefaultTTLSeconds)
	case v.PurgeToken != "" && !rePurgeToken.MatchString(v.PurgeToken):
		return invalid("vinyl purge token") // never quote it: errors are logged
	case len(v.CustomBypassPaths) > MaxBypass || len(v.CustomBypassCookies) > MaxBypass:
		return invalid("more than %d vinyl exceptions", MaxBypass)
	}
	for _, p := range v.CustomBypassPaths {
		if !ValidBypassPath(p) {
			return invalid("vinyl bypass path %q", p)
		}
	}
	for _, c := range v.CustomBypassCookies {
		if !ValidBypassCookie(c) {
			return invalid("vinyl bypass cookie %q", c)
		}
	}
	return nil
}

// RenderRoutesVCL renders the per-tenant backends and VCL subroutines that route each account
// to its rootless up-web container and enforce cache presets and purge tokens. Accounts are sorted,
// so the same set always gives the same text.
func RenderRoutesVCL(accounts []AccountVinylConfig) ([]byte, error) {
	accounts = slices.Clone(accounts)
	slices.SortFunc(accounts, func(a, b AccountVinylConfig) int { return strings.Compare(a.AccountID, b.AccountID) })
	var backends, route, token, ttl strings.Builder
	elseif := func(b *strings.Builder) string {
		if b.Len() == 0 {
			return "\t"
		}
		return " else "
	}
	seenBackends := map[uint32]bool{}
	writeBackend := func(uid uint32) string {
		name := fmt.Sprintf("tenant_t%d", uid)
		if !seenBackends[uid] {
			seenBackends[uid] = true
			fmt.Fprintf(&backends, "backend %s {\n\t.host = \"127.0.0.1\";\n\t.port = \"%d\";\n\t.connect_timeout = 5s;\n\t.first_byte_timeout = 305s;\n\t.between_bytes_timeout = 60s;\n\t.max_connections = 1000;\n\t.probe = ultrapanel_origin;\n}\n\n",
				name, TenantWebPort(uid))
		}
		return name
	}
	for i, a := range accounts {
		switch {
		case !reAccountID.MatchString(a.AccountID):
			return nil, invalid("account id %q", a.AccountID)
		case a.UID < MinUID:
			return nil, invalid("unix_uid %d below the tenant range", a.UID)
		case i > 0 && accounts[i-1].AccountID == a.AccountID:
			return nil, invalid("account %s twice", a.AccountID)
		case a.WebServer != Nginx && a.WebServer != Apache:
			return nil, invalid("web_server %q", a.WebServer)
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		targets := slices.Clone(a.Targets)
		slices.SortFunc(targets, func(x, y SiteVinylTarget) int { return strings.Compare(x.SiteID, y.SiteID) })
		for _, t := range targets {
			if !reID.MatchString(t.SiteID) {
				return nil, invalid("site id %q", t.SiteID)
			}
			if t.UID < MinUID {
				return nil, invalid("site unix_uid %d below the tenant range", t.UID)
			}
		}

		backendName := writeBackend(a.UID)
		for _, t := range targets {
			if t.UID != a.UID {
				_ = writeBackend(t.UID)
			}
		}
		fmt.Fprintf(&route, "%sif (req.http.X-UltraPanel-Account == \"%s\") {\n\t\tset req.backend_hint = %s;\n", elseif(&route), a.AccountID, backendName)
		for _, t := range targets {
			if t.UID != a.UID {
				fmt.Fprintf(&route, "\t\tif (req.http.X-UltraPanel-Site == \"%s\") {\n\t\t\tset req.backend_hint = tenant_t%d;\n\t\t}\n", t.SiteID, t.UID)
			}
		}
		if !a.Enabled {
			route.WriteString("\t\treturn (pass);\n\t}")
			continue // nothing of it is cached, so nothing needs a lifetime or clearing
		}
		preset := a.Preset
		if preset == "" {
			preset = PresetNone
		}
		fmt.Fprintf(&route, "\t\tset req.http.X-UltraPanel-Preset = \"%s\";\n", preset)
		if len(a.CustomBypassPaths) > 0 {
			q := make([]string, len(a.CustomBypassPaths))
			for i, p := range a.CustomBypassPaths {
				q[i] = regexp.QuoteMeta(strings.TrimSuffix(p, "/"))
			}
			fmt.Fprintf(&route, "\t\tif (req.url ~ \"^(%s)(/|\\?|$)\") {\n\t\t\treturn (pass);\n\t\t}\n", strings.Join(q, "|"))
		}
		if len(a.CustomBypassCookies) > 0 {
			q := make([]string, len(a.CustomBypassCookies))
			for i, c := range a.CustomBypassCookies {
				q[i] = regexp.QuoteMeta(c)
			}
			fmt.Fprintf(&route, "\t\tif (req.http.Cookie ~ \"(^|;\\s*)(%s)=\") {\n\t\t\treturn (pass);\n\t\t}\n", strings.Join(q, "|"))
		}
		route.WriteString("\t}")

		if a.PurgeToken != "" {
			fmt.Fprintf(&token, "%sif (req.http.X-UltraPanel-Account == \"%s\" && req.http.X-UltraPanel-Purge == \"%s\") {\n\t\tset req.http.X-UltraPanel-Authorized = \"yes\";\n\t}",
				elseif(&token), a.AccountID, a.PurgeToken)
		}
		seconds := a.DefaultTTLSeconds
		if seconds == 0 {
			seconds = defaultVinylTTL
		}
		fmt.Fprintf(&ttl, "%sif (bereq.http.X-UltraPanel-Account == \"%s\") {\n\t\tset beresp.ttl = %ds;\n\t}", elseif(&ttl), a.AccountID, seconds)
	}
	if backends.Len() == 0 {
		backends.WriteString("backend ultrapanel_none {\n\t.host = \"127.0.0.1\";\n\t.port = \"9\";\n}\n\n")
	}
	unknown := "\treturn (synth(404, \"Not found\"));"
	if route.Len() > 0 {
		unknown = " else {\n\t\treturn (synth(404, \"Not found\"));\n\t}"
	}
	return fmt.Appendf(nil, `%s# Holds the accounts' backends, routing and purge tokens: readable by root and Vinyl Cache only.

%ssub ultrapanel_route_account {
%s%s
}

sub ultrapanel_verify_purge_token {
%s
}

sub ultrapanel_account_ttl {
%s
}
`, managed, backends.String(), route.String(), unknown, token.String(), ttl.String()), nil
}

// ── clearing

// Limits of a clear request.
const (
	MaxPurgeURL  = 2048
	MaxPurgeTags = 100
)

var (
	rePurgeURL     = regexp.MustCompile(`^/[A-Za-z0-9/._~+@%,=:!&?*;()'$\[\]-]*$`)
	rePurgePattern = regexp.MustCompile(`^\^/[A-Za-z0-9/._~+@%,=:!&?*()|\[\]\\$^{}-]*$`)
	reCacheTag     = regexp.MustCompile(`^[A-Za-z0-9_:.-]{1,255}$`)
)

// ValidPurgeURL reports whether u is the path and query of one page.
func ValidPurgeURL(u string) bool { return len(u) <= MaxPurgeURL && rePurgeURL.MatchString(u) }

// ValidPurgePattern reports whether p is a regular expression on path and query, starting
// with ^/. It has no white space, which is what separates the parts of a ban.
func ValidPurgePattern(p string) bool {
	if len(p) > 256 || !rePurgePattern.MatchString(p) {
		return false
	}
	_, err := regexp.Compile(p)
	return err == nil
}

// PurgePrefix is the pattern that matches every address below a path.
func PurgePrefix(p string) string { return "^" + regexp.QuoteMeta(p) }

// ValidCacheTags reports whether these are Drupal cache tags ("node:12", "config:system.site").
func ValidCacheTags(tags []string) bool {
	return len(tags) > 0 && len(tags) <= MaxPurgeTags && !slices.ContainsFunc(tags, func(t string) bool { return !reCacheTag.MatchString(t) })
}
