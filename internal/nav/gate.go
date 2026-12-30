// Package nav implements two-layer declarative sidebar and HTTP route gating:
// server profiles map to module capability flags, and every item/route is gated
// by role, RBAC permission, required modules, tenant feature flags, migration state,
// and step-up authentication from one embedded source of truth.
package nav

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

//go:embed navigation.yaml
var defaultNavigationYAML []byte

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleReseller Role = "reseller"
	RoleUser     Role = "user"
)

type ServerProfile string

const (
	ProfileFullStack ServerProfile = "full_stack"
	ProfileWebOnly   ServerProfile = "web_only"
	ProfileMailOnly  ServerProfile = "mail_only"
	ProfileDNSOnly   ServerProfile = "dns_only"
)

type Module string

const (
	ModCore     Module = "core"
	ModWeb      Module = "web"
	ModDB       Module = "db"
	ModMail     Module = "mail"
	ModDNS      Module = "dns"
	ModSSLEdge  Module = "ssl_edge"
	ModCVETrivy Module = "cve_trivy"
	ModCVEWP    Module = "cve_wp"
)

var (
	validProfiles = map[ServerProfile]bool{
		ProfileFullStack: true,
		ProfileWebOnly:   true,
		ProfileMailOnly:  true,
		ProfileDNSOnly:   true,
	}
	validModules = map[Module]bool{
		ModCore: true, ModWeb: true, ModDB: true, ModMail: true,
		ModDNS: true, ModSSLEdge: true, ModCVETrivy: true, ModCVEWP: true,
	}
	validRoles = map[Role]bool{
		RoleAdmin: true, RoleReseller: true, RoleUser: true,
	}
)

// ValidProfile reports whether p is a recognized server profile.
func ValidProfile(p ServerProfile) bool { return validProfiles[p] }

// ValidModule reports whether m is a recognized capability module flag.
func ValidModule(m Module) bool { return validModules[m] }

// AllModules returns all recognized capability module flags in canonical display order.
func AllModules() []Module {
	return []Module{ModCore, ModWeb, ModDB, ModMail, ModDNS, ModSSLEdge, ModCVETrivy, ModCVEWP}
}

type Config struct {
	Version      int
	Profiles     map[ServerProfile]Profile
	AdminSidebar []Group
	UserSidebar  []Group
}

// ProfileModules returns the module set enabled by preset p.
func (c Config) ProfileModules(p ServerProfile) map[Module]bool {
	out := map[Module]bool{ModCore: true}
	if prof, ok := c.Profiles[p]; ok {
		for _, m := range prof.Modules {
			if ValidModule(m) {
				out[m] = true
			}
		}
	}
	return out
}

type Profile struct {
	Modules []Module
}

type Group struct {
	Group string
	Label string
	Items []Item
}

type Item struct {
	ID          string
	Label       string
	Route       string
	Roles       []Role
	Permission  string
	RequiresAll []Module
	RequiresAny []Module
	FeatureFlag string
	StepUpAuth  bool
	Hidden      bool
}

// Principal represents the authenticated actor and active context.
type Principal struct {
	Role          Role
	Impersonating bool            // true when Admin/Reseller uses "Login As User" on an owned account
	AccountMoving bool            // true during live transfer/migration (blocks mutations per M5)
	RecentSignIn  bool            // satisfies M7 step-up checks
	Permissions   map[string]bool // explicit RBAC grants
	FeatureFlags  map[string]bool // tenant package/feature-list allowances
}

// Registry is immutable after startup; safe for concurrent reads.
type Registry struct {
	cfg            Config
	profile        ServerProfile
	enabledModules map[Module]bool
	byID           map[string]Item
}

// DefaultConfig parses the embedded navigation.yaml manifest using a strict zero-dependency parser.
func DefaultConfig() (Config, error) {
	return ParseConfig(defaultNavigationYAML)
}

// DefaultRegistry loads navigation.yaml and builds a Registry for activeProfile + overrides.
func DefaultRegistry(activeProfile ServerProfile, moduleOverrides map[Module]bool) (*Registry, error) {
	if activeProfile == "" {
		activeProfile = ProfileFullStack
	}
	cfg, err := DefaultConfig()
	if err != nil {
		return nil, err
	}
	return NewRegistry(cfg, activeProfile, moduleOverrides)
}

// ParseConfig parses the declarative navigation.yaml format strictly (zero external dependencies).
// Rejects unknown keys, unknown modules/roles/profiles, missing required fields, or bad indentation.
func ParseConfig(raw []byte) (Config, error) {
	cfg := Config{Profiles: make(map[ServerProfile]Profile)}
	lines := strings.Split(string(raw), "\n")

	section := "" // "", "profiles", "admin_sidebar", "user_sidebar"
	var curProfile ServerProfile
	var curSidebar *[]Group
	var curGroup *Group
	var curItem *Item

	flushItem := func() {
		if curGroup != nil && curItem != nil {
			curGroup.Items = append(curGroup.Items, *curItem)
			curItem = nil
		}
	}
	flushGroup := func() {
		flushItem()
		if curSidebar != nil && curGroup != nil {
			*curSidebar = append(*curSidebar, *curGroup)
			curGroup = nil
		}
	}

	for ln, full := range lines {
		lineNo := ln + 1
		if strings.ContainsRune(full, '\x00') {
			return Config{}, fmt.Errorf("nav: line %d contains NUL byte", lineNo)
		}
		trimmed := strings.TrimSpace(full)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(full) - len(strings.TrimLeft(full, " "))
		if strings.ContainsRune(full[:indent], '\t') {
			return Config{}, fmt.Errorf("nav: line %d uses tab indentation", lineNo)
		}
		k, v, hasColon := strings.Cut(trimmed, ":")
		if !hasColon {
			return Config{}, fmt.Errorf("nav: line %d missing ':'", lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)

		switch indent {
		case 0:
			flushGroup()
			curProfile = ""
			curSidebar = nil
			switch k {
			case "version":
				n, err := strconv.Atoi(v)
				if err != nil || n != 1 {
					return Config{}, fmt.Errorf("nav: unsupported schema version %q", v)
				}
				cfg.Version = n
			case "profiles":
				section = "profiles"
			case "admin_sidebar":
				section = "admin_sidebar"
				curSidebar = &cfg.AdminSidebar
			case "user_sidebar":
				section = "user_sidebar"
				curSidebar = &cfg.UserSidebar
			default:
				return Config{}, fmt.Errorf("nav: line %d unknown top-level key %q", lineNo, k)
			}

		case 2:
			if section == "profiles" {
				p := ServerProfile(k)
				if !ValidProfile(p) {
					return Config{}, fmt.Errorf("nav: line %d unknown profile %q", lineNo, k)
				}
				curProfile = p
				cfg.Profiles[p] = Profile{}
				continue
			}
			if (section == "admin_sidebar" || section == "user_sidebar") && k == "- group" {
				flushGroup()
				curGroup = &Group{Group: v}
				continue
			}
			return Config{}, fmt.Errorf("nav: line %d unexpected key %q at indent 2", lineNo, k)

		case 4:
			if section == "profiles" && curProfile != "" && k == "modules" {
				mods, err := parseInlineModules(v, lineNo)
				if err != nil {
					return Config{}, err
				}
				cfg.Profiles[curProfile] = Profile{Modules: mods}
				continue
			}
			if curGroup != nil {
				switch k {
				case "label":
					curGroup.Label = v
				case "items":
					// container key
				default:
					return Config{}, fmt.Errorf("nav: line %d unknown group key %q", lineNo, k)
				}
				continue
			}
			return Config{}, fmt.Errorf("nav: line %d unexpected key %q at indent 4", lineNo, k)

		case 6:
			if curGroup != nil && k == "- id" {
				flushItem()
				curItem = &Item{ID: v}
				continue
			}
			return Config{}, fmt.Errorf("nav: line %d unexpected key %q at indent 6", lineNo, k)

		case 8:
			if curItem == nil {
				return Config{}, fmt.Errorf("nav: line %d item field %q outside item", lineNo, k)
			}
			switch k {
			case "label":
				curItem.Label = v
			case "route":
				if !strings.HasPrefix(v, "/") {
					return Config{}, fmt.Errorf("nav: line %d route %q must start with '/'", lineNo, v)
				}
				curItem.Route = v
			case "roles":
				roles, err := parseInlineRoles(v, lineNo)
				if err != nil {
					return Config{}, err
				}
				curItem.Roles = roles
			case "permission":
				curItem.Permission = v
			case "requires_all":
				mods, err := parseInlineModules(v, lineNo)
				if err != nil {
					return Config{}, err
				}
				curItem.RequiresAll = mods
			case "requires_any":
				mods, err := parseInlineModules(v, lineNo)
				if err != nil {
					return Config{}, err
				}
				curItem.RequiresAny = mods
			case "feature_flag":
				curItem.FeatureFlag = v
			case "step_up_auth":
				b, err := strconv.ParseBool(v)
				if err != nil {
					return Config{}, fmt.Errorf("nav: line %d invalid boolean %q for step_up_auth", lineNo, v)
				}
				curItem.StepUpAuth = b
			case "hidden":
				b, err := strconv.ParseBool(v)
				if err != nil {
					return Config{}, fmt.Errorf("nav: line %d invalid boolean %q for hidden", lineNo, v)
				}
				curItem.Hidden = b
			default:
				return Config{}, fmt.Errorf("nav: line %d unknown item key %q", lineNo, k)
			}

		default:
			return Config{}, fmt.Errorf("nav: line %d unexpected indentation %d", lineNo, indent)
		}
	}
	flushGroup()
	if cfg.Version != 1 {
		return Config{}, errors.New("nav: missing schema version 1")
	}
	if len(cfg.Profiles) == 0 {
		return Config{}, errors.New("nav: at least one profile is required")
	}
	return cfg, nil
}

func parseInlineList(v string, lineNo int) ([]string, error) {
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil, fmt.Errorf("nav: line %d expected inline list [...], got %q", lineNo, v)
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil, nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			return nil, fmt.Errorf("nav: line %d empty element in list", lineNo)
		}
		out = append(out, s)
	}
	return out, nil
}

func parseInlineModules(v string, lineNo int) ([]Module, error) {
	raw, err := parseInlineList(v, lineNo)
	if err != nil {
		return nil, err
	}
	out := make([]Module, 0, len(raw))
	for _, s := range raw {
		m := Module(s)
		if !ValidModule(m) {
			return nil, fmt.Errorf("nav: line %d unknown module %q", lineNo, s)
		}
		out = append(out, m)
	}
	return out, nil
}

func parseInlineRoles(v string, lineNo int) ([]Role, error) {
	raw, err := parseInlineList(v, lineNo)
	if err != nil {
		return nil, err
	}
	out := make([]Role, 0, len(raw))
	for _, s := range raw {
		r := Role(s)
		if !validRoles[r] {
			return nil, fmt.Errorf("nav: line %d unknown role %q", lineNo, s)
		}
		out = append(out, r)
	}
	return out, nil
}

// NewRegistry builds an immutable navigation/gating Registry from cfg, activeProfile, and moduleOverrides.
// core module can never be disabled.
func NewRegistry(cfg Config, activeProfile ServerProfile, moduleOverrides map[Module]bool) (*Registry, error) {
	prof, ok := cfg.Profiles[activeProfile]
	if !ok {
		return nil, errors.New("nav: unknown server profile")
	}

	mods := make(map[Module]bool, len(prof.Modules))
	for _, m := range prof.Modules {
		if ValidModule(m) {
			mods[m] = true
		}
	}
	for m, enabled := range moduleOverrides {
		if m == ModCore || !ValidModule(m) {
			continue
		}
		mods[m] = enabled
	}
	mods[ModCore] = true

	byID := make(map[string]Item)
	for _, g := range append(slices.Clone(cfg.AdminSidebar), cfg.UserSidebar...) {
		for _, it := range g.Items {
			if it.ID == "" || it.Permission == "" || len(it.Roles) == 0 {
				return nil, fmt.Errorf("nav: invalid item %q (id, permission, and roles required)", it.ID)
			}
			if _, dup := byID[it.ID]; dup {
				return nil, errors.New("nav: duplicate item id: " + it.ID)
			}
			byID[it.ID] = it
		}
	}

	return &Registry{
		cfg:            cfg,
		profile:        activeProfile,
		enabledModules: mods,
		byID:           byID,
	}, nil
}

// Profile returns the active ServerProfile.
func (r *Registry) Profile() ServerProfile { return r.profile }

// ModuleEnabled reports whether module m is enabled in this Registry.
func (r *Registry) ModuleEnabled(m Module) bool {
	if r == nil {
		return false
	}
	return r.enabledModules[m]
}

// Item looks up one registered navigation/gate item by ID.
func (r *Registry) Item(id string) (Item, bool) {
	if r == nil {
		return Item{}, false
	}
	it, ok := r.byID[id]
	return it, ok
}

// AllowItem evaluates role, permission, module capabilities, and tenant feature flags (fail-closed).
func (r *Registry) AllowItem(p Principal, it Item, isMutation bool) bool {
	if r == nil || len(it.Roles) == 0 || it.Permission == "" {
		return false
	}

	// Effective role: Admin/Reseller impersonating a tenant evaluates User CP items as RoleUser.
	effectiveRole := p.Role
	if p.Impersonating && (p.Role == RoleAdmin || p.Role == RoleReseller) {
		effectiveRole = RoleUser
	}
	if !slices.Contains(it.Roles, effectiveRole) {
		return false
	}

	// Fine-grained RBAC check (Admin bypasses only if explicitly granted "*").
	if !p.Permissions[it.Permission] && !p.Permissions["*"] {
		return false
	}

	// Server-profile module checks (all required + at least one of any).
	for _, m := range it.RequiresAll {
		if !r.enabledModules[m] {
			return false
		}
	}
	if len(it.RequiresAny) > 0 {
		matched := false
		for _, m := range it.RequiresAny {
			if r.enabledModules[m] {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Package / Feature List gate (applies to User scope).
	if it.FeatureFlag != "" && effectiveRole == RoleUser && !p.FeatureFlags[it.FeatureFlag] {
		return false
	}

	// Block mutations on accounts mid-migration (M5) and enforce step-up auth (M7).
	if isMutation {
		if p.AccountMoving && (effectiveRole == RoleUser || p.Role == RoleReseller) {
			return false
		}
		if it.StepUpAuth && !p.RecentSignIn {
			return false
		}
	}

	return true
}

// VisibleSidebar returns only groups/items permitted for the principal.
func (r *Registry) VisibleSidebar(p Principal, scope string) []Group {
	if r == nil {
		return nil
	}
	var src []Group
	switch scope {
	case "admin":
		if p.Role != RoleAdmin && p.Role != RoleReseller {
			return nil
		}
		src = r.cfg.AdminSidebar
	case "user":
		src = r.cfg.UserSidebar
	default:
		return nil
	}

	out := make([]Group, 0, len(src))
	for _, g := range src {
		filtered := make([]Item, 0, len(g.Items))
		for _, it := range g.Items {
			if it.Hidden {
				continue
			}
			if r.AllowItem(p, it, false) {
				filtered = append(filtered, it)
			}
		}
		if len(filtered) > 0 {
			out = append(out, Group{Group: g.Group, Label: g.Label, Items: filtered})
		}
	}
	return out
}

// RequireGate is HTTP middleware that enforces the exact same item gate on backend handlers.
func (r *Registry) RequireGate(itemID string, isMutation bool, extractPrincipal func(*http.Request) (Principal, bool)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if r == nil || extractPrincipal == nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			it, ok := r.byID[itemID]
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			p, ok := extractPrincipal(req)
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if !r.AllowItem(p, it, isMutation) {
				if isMutation && it.StepUpAuth && !p.RecentSignIn {
					http.Error(w, "recent sign-in required", http.StatusPreconditionRequired)
					return
				}
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, req)
		})
	}
}
