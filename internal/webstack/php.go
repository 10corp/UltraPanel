package webstack

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SupportedPHPVersions lists the multi-PHP versions supported safely in rootless Podman Quadlets:
// built strictly from self-hosted custom hardened ultrapanel-php<XY> RPMs (`repo.10corp.com`)
// for 7.4-8.6+, plus optional AlmaLinux 10 official AppStream `php8.4` or OCI fallbacks.
// PHP 7.4+ guarantees native MySQL caching_sha2_password compatibility with Percona Server 9.7 LTS.
var SupportedPHPVersions = []string{"7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6"}

const (
	PHPScopeGlobal = "global" // Applies to both Web (PHP-FPM) and CLI
	PHPScopeSite   = "site"   // Applies to one website (and its docroot assets)
	PHPScopeCLI    = "cli"    // Applies strictly to CLI usage (php-cli.ini)
)

// OpenPanelPHPImage returns the canonical OpenPanel OCI image reference for a supported PHP version.
func OpenPanelPHPImage(version string) string {
	if !ValidPHP(version) {
		return ""
	}
	return "docker.io/openpanel/php-fpm:" + version
}

var (
	reTimezone    = regexp.MustCompile(`^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){0,3}$`)
	reINIKey      = regexp.MustCompile(`^[a-z][a-z0-9_.]{1,63}$`)
	reINISize     = regexp.MustCompile(`^([1-9][0-9]{0,5})([KkMmGg]?)$`)
	reINIErrorRep = regexp.MustCompile(`^[A-Za-z0-9_~ &|^()+-]{1,96}$`)
	reINICharset  = regexp.MustCompile(`^[A-Za-z0-9._-]{2,32}$`)
)

// PHPDirectiveMeta describes a validated php.ini directive supported across Global, Website, and CLI scopes.
type PHPDirectiveMeta struct {
	Name        string
	Kind        string // size_mb | int | bool | timezone | error_reporting | string
	MinInt      int
	MaxInt      int
	Example     string
	Description string
}

var safeDirectiveCatalog = []PHPDirectiveMeta{
	{Name: "memory_limit", Kind: "size_mb", MinInt: 64, MaxInt: 8192, Example: "256M", Description: "Maximum PHP script memory (clamped by container RAM plan)"},
	{Name: "upload_max_filesize", Kind: "size_mb", MinInt: 1, MaxInt: 2048, Example: "128M", Description: "Maximum size of an uploaded file"},
	{Name: "post_max_size", Kind: "size_mb", MinInt: 1, MaxInt: 2049, Example: "128M", Description: "Maximum size of HTTP POST payload"},
	{Name: "max_execution_time", Kind: "int", MinInt: 0, MaxInt: 86400, Example: "120", Description: "Maximum script execution time in seconds (0 = unlimited for CLI)"},
	{Name: "max_input_time", Kind: "int", MinInt: -1, MaxInt: 3600, Example: "120", Description: "Maximum time parsing POST/GET/upload input"},
	{Name: "max_input_vars", Kind: "int", MinInt: 100, MaxInt: 50000, Example: "3000", Description: "Maximum input variables per request"},
	{Name: "max_input_nesting_level", Kind: "int", MinInt: 16, MaxInt: 512, Example: "64", Description: "Maximum input variable nesting depth"},
	{Name: "max_file_uploads", Kind: "int", MinInt: 1, MaxInt: 200, Example: "20", Description: "Maximum files uploaded simultaneously"},
	{Name: "file_uploads", Kind: "bool", Example: "On", Description: "Allow HTTP file uploads"},
	{Name: "default_socket_timeout", Kind: "int", MinInt: 5, MaxInt: 600, Example: "60", Description: "Default timeout for socket-based streams in seconds"},
	{Name: "date.timezone", Kind: "timezone", Example: "UTC", Description: "Default IANA timezone for date/time functions"},
	{Name: "display_errors", Kind: "bool", Example: "Off", Description: "Print errors to output"},
	{Name: "display_startup_errors", Kind: "bool", Example: "Off", Description: "Print PHP startup sequence errors"},
	{Name: "log_errors", Kind: "bool", Example: "On", Description: "Write PHP errors to container error log"},
	{Name: "html_errors", Kind: "bool", Example: "Off", Description: "Format errors with HTML tags"},
	{Name: "ignore_repeated_errors", Kind: "bool", Example: "On", Description: "Suppress repeated error messages"},
	{Name: "error_reporting", Kind: "error_reporting", Example: "E_ALL & ~E_DEPRECATED & ~E_STRICT", Description: "PHP error reporting bitmask expression"},
	{Name: "allow_url_fopen", Kind: "bool", Example: "On", Description: "Allow fopen/file_get_contents on HTTP/FTP URLs"},
	{Name: "short_open_tag", Kind: "bool", Example: "Off", Description: "Recognize <? short PHP open tags"},
	{Name: "default_charset", Kind: "charset", Example: "UTF-8", Description: "Default Content-Type character set"},
	{Name: "output_buffering", Kind: "int", MinInt: 0, MaxInt: 65536, Example: "4096", Description: "Output buffer size in bytes (0 = off)"},
	{Name: "zlib.output_compression", Kind: "bool", Example: "Off", Description: "Compress HTTP responses with zlib"},
	{Name: "implicit_flush", Kind: "bool", Example: "Off", Description: "Flush output layer automatically after every output block"},
	{Name: "session.gc_maxlifetime", Kind: "int", MinInt: 60, MaxInt: 2592000, Example: "1440", Description: "Seconds before session data is eligible for GC"},
	{Name: "session.cookie_lifetime", Kind: "int", MinInt: 0, MaxInt: 31536000, Example: "0", Description: "Session cookie lifetime in seconds (0 = browser session)"},
	{Name: "session.cookie_secure", Kind: "bool", Example: "On", Description: "Send session cookies only over HTTPS"},
	{Name: "pcre.backtrack_limit", Kind: "int", MinInt: 10000, MaxInt: 10000000, Example: "1000000", Description: "PCRE regex backtracking limit"},
	{Name: "pcre.recursion_limit", Kind: "int", MinInt: 1000, MaxInt: 1000000, Example: "100000", Description: "PCRE regex recursion depth limit"},
	{Name: "realpath_cache_size", Kind: "size_kb", MinInt: 16, MaxInt: 65536, Example: "4096K", Description: "Realpath cache buffer size"},
	{Name: "realpath_cache_ttl", Kind: "int", MinInt: 0, MaxInt: 86400, Example: "120", Description: "Realpath cache TTL in seconds"},
	{Name: "opcache.enable", Kind: "bool", Example: "On", Description: "Enable Zend OPcache bytecode cache"},
	{Name: "opcache.enable_cli", Kind: "bool", Example: "Off", Description: "Enable OPcache for PHP CLI invocations"},
	{Name: "opcache.memory_consumption", Kind: "int", MinInt: 16, MaxInt: 1024, Example: "128", Description: "OPcache shared memory storage in MB"},
	{Name: "opcache.max_accelerated_files", Kind: "int", MinInt: 200, MaxInt: 100000, Example: "20000", Description: "Maximum cached PHP scripts in OPcache hash table"},
	{Name: "opcache.revalidate_freq", Kind: "int", MinInt: 0, MaxInt: 3600, Example: "2", Description: "How often OPcache checks script timestamps (seconds)"},
	{Name: "opcache.validate_timestamps", Kind: "bool", Example: "On", Description: "Revalidate PHP script timestamps on request"},
	{Name: "opcache.interned_strings_buffer", Kind: "int", MinInt: 4, MaxInt: 128, Example: "16", Description: "OPcache interned strings buffer in MB"},
	{Name: "zend.assertions", Kind: "int", MinInt: -1, MaxInt: 1, Example: "-1", Description: "Assertion generation (-1 = production zero-cost)"},
	{Name: "precision", Kind: "int", MinInt: 1, MaxInt: 53, Example: "14", Description: "Significant digits displayed in floating point numbers"},
	{Name: "serialize_precision", Kind: "int", MinInt: -1, MaxInt: 53, Example: "-1", Description: "Floating point precision during JSON/serialize"},
}

var safeDirectiveMap = func() map[string]PHPDirectiveMeta {
	m := make(map[string]PHPDirectiveMeta, len(safeDirectiveCatalog))
	for _, d := range safeDirectiveCatalog {
		m[d.Name] = d
	}
	return m
}()

// blockedDirectives are strictly reserved to container hardening / root FPM config.
var blockedDirectives = map[string]bool{
	"extension":          true,
	"zend_extension":     true,
	"extension_dir":      true,
	"enable_dl":          true,
	"open_basedir":       true,
	"disable_functions":  true,
	"disable_classes":    true,
	"sendmail_path":      true,
	"allow_url_include":  true,
	"auto_prepend_file":  true,
	"auto_append_file":   true,
	"expose_php":         true,
	"doc_root":           true,
	"user_dir":           true,
	"session.save_path":  true,
	"upload_tmp_dir":     true,
	"sys_temp_dir":       true,
	"cgi.force_redirect": true,
}

// SafeDirectiveCatalog returns metadata for all customer-editable php.ini directives.
func SafeDirectiveCatalog() []PHPDirectiveMeta {
	out := make([]PHPDirectiveMeta, len(safeDirectiveCatalog))
	copy(out, safeDirectiveCatalog)
	return out
}

// PHPSettings holds php.ini overrides for one scope (Global Web+CLI, Website-specific Web, or CLI-only).
type PHPSettings struct {
	MemoryLimitMB    int               `json:"memory_limit_mb,omitempty"`    // 0 = inherit/auto (64..min(256, MemoryMB/2))
	MaxExecutionTime int               `json:"max_execution_time,omitempty"` // 0 = inherit/120, allowed 10..600 (Web)
	MaxInputVars     int               `json:"max_input_vars,omitempty"`     // 0 = inherit/3000, allowed 1000..20000
	DisplayErrors    bool              `json:"display_errors,omitempty"`
	Timezone         string            `json:"timezone,omitempty"`        // e.g. UTC
	AllowURLFopen    *bool             `json:"allow_url_fopen,omitempty"` // nil = inherit (or On)
	EnableExec       bool              `json:"enable_exec,omitempty"`     // false keeps exec/proc_open/system disabled
	Directives       map[string]string `json:"directives,omitempty"`      // safe validated INI key=value pairs
}

// HasOverrides reports whether any typed field or custom directive is explicitly set.
func (s PHPSettings) HasOverrides() bool {
	return s.MemoryLimitMB != 0 || s.MaxExecutionTime != 0 || s.MaxInputVars != 0 ||
		s.DisplayErrors || strings.TrimSpace(s.Timezone) != "" || s.AllowURLFopen != nil ||
		s.EnableExec || len(s.Directives) > 0
}

func (s PHPSettings) withDefaults(planMemoryMB int) PHPSettings {
	if s.MemoryLimitMB == 0 {
		s.MemoryLimitMB = 256
		if planMemoryMB > 0 {
			s.MemoryLimitMB = max(64, min(256, planMemoryMB/2))
		}
	} else if planMemoryMB > 0 {
		s.MemoryLimitMB = max(64, min(s.MemoryLimitMB, planMemoryMB))
	}
	if s.MaxExecutionTime == 0 {
		s.MaxExecutionTime = 120
	}
	if s.MaxInputVars == 0 {
		s.MaxInputVars = 3000
	}
	if s.Timezone == "" {
		s.Timezone = "UTC"
	}
	if s.AllowURLFopen == nil {
		on := true
		s.AllowURLFopen = &on
	}
	return s
}

func (s PHPSettings) Validate(planMemoryMB int) error {
	return s.ValidateForScope(PHPScopeGlobal, planMemoryMB, false)
}

// ValidateForScope validates typed settings and extra Directives against safety & plan constraints.
func (s PHPSettings) ValidateForScope(scope string, planMemoryMB int, isAdmin bool) error {
	if s.MemoryLimitMB != 0 {
		maxMem := 8192
		if !isAdmin {
			maxMem = 4096
		}
		if planMemoryMB > 0 {
			maxMem = planMemoryMB
		}
		if s.MemoryLimitMB < 64 || s.MemoryLimitMB > maxMem {
			return invalid("php memory_limit_mb %d (must be 64..%d)", s.MemoryLimitMB, maxMem)
		}
	}
	maxExecCap := 600
	minExec := 10
	if scope == PHPScopeCLI {
		minExec, maxExecCap = 0, 86400
	}
	if s.MaxExecutionTime != 0 && (s.MaxExecutionTime < minExec || s.MaxExecutionTime > maxExecCap) {
		return invalid("php max_execution_time %d (must be %d..%d)", s.MaxExecutionTime, minExec, maxExecCap)
	}
	if s.MaxInputVars != 0 && (s.MaxInputVars < 100 || s.MaxInputVars > 50000) {
		return invalid("php max_input_vars %d (must be 100..50000)", s.MaxInputVars)
	}
	if tz := strings.TrimSpace(s.Timezone); tz != "" && !reTimezone.MatchString(tz) {
		return invalid("php timezone %q", s.Timezone)
	}
	if len(s.Directives) > 0 {
		if _, err := ValidateDirectives(s.Directives, scope, planMemoryMB, isAdmin); err != nil {
			return err
		}
	}
	return nil
}

// AllowFopenFlag returns "On" or "Off".
func (s PHPSettings) AllowFopenFlag() string {
	if s.AllowURLFopen != nil && !*s.AllowURLFopen {
		return "Off"
	}
	return "On"
}

// DisplayErrorsFlag returns "On" or "Off".
func (s PHPSettings) DisplayErrorsFlag() string {
	if s.DisplayErrors {
		return "On"
	}
	return "Off"
}

// DisableFunctions returns the php_admin_value[disable_functions] value.
func (s PHPSettings) DisableFunctions() string {
	if s.EnableExec {
		return "pcntl_exec,popen,dl,show_source,highlight_file"
	}
	return "exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl,show_source,highlight_file"
}

// ParsePHPSizeMB converts INI size strings like "256M", "1G", "65536K" into megabytes.
func ParsePHPSizeMB(raw string) (int, string, error) {
	v := strings.TrimSpace(raw)
	m := reINISize.FindStringSubmatch(v)
	if len(m) != 3 {
		return 0, "", invalid("php size %q (use e.g. 128M or 1G)", raw)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, "", invalid("php size %q", raw)
	}
	unit := strings.ToUpper(m[2])
	switch unit {
	case "":
		// Raw bytes or bare MB when small: treat as bytes if >= 1048576, else invalid/ambiguous unless K/M/G
		if n < 1048576 {
			return 0, "", invalid("php size %q must include K, M, or G suffix", raw)
		}
		mb := n / (1024 * 1024)
		return mb, strconv.Itoa(mb) + "M", nil
	case "K":
		mb := max(1, (n+1023)/1024)
		return mb, strconv.Itoa(n) + "K", nil
	case "M":
		return n, strconv.Itoa(n) + "M", nil
	case "G":
		if n > 64 {
			return 0, "", invalid("php size %q too large", raw)
		}
		return n * 1024, strconv.Itoa(n) + "G", nil
	default:
		return 0, "", invalid("php size %q", raw)
	}
}

// ValidateDirectives validates and normalizes a map of INI directive overrides for one scope.
func ValidateDirectives(in map[string]string, scope string, planMemoryMB int, isAdmin bool) (map[string]string, error) {
	if len(in) > 64 {
		return nil, invalid("too many php.ini directives (max 64 per scope)")
	}
	out := make(map[string]string, len(in))
	for rawK, rawV := range in {
		k := strings.ToLower(strings.TrimSpace(rawK))
		v := strings.TrimSpace(rawV)
		if k == "" && v == "" {
			continue
		}
		if !reINIKey.MatchString(k) {
			return nil, invalid("php.ini directive name %q", rawK)
		}
		if blockedDirectives[k] {
			return nil, invalid("php.ini directive %q is locked by container hardening", k)
		}
		if strings.ContainsAny(v, "\r\n\x00;") {
			return nil, invalid("php.ini directive %s value contains forbidden characters", k)
		}
		meta, ok := safeDirectiveMap[k]
		if !ok {
			return nil, invalid("php.ini directive %q is not in the supported allowlist", k)
		}
		norm, err := validateDirectiveValue(meta, v, scope, planMemoryMB, isAdmin)
		if err != nil {
			return nil, err
		}
		out[k] = norm
	}
	return out, nil
}

func validateDirectiveValue(meta PHPDirectiveMeta, val, scope string, planMemoryMB int, isAdmin bool) (string, error) {
	switch meta.Kind {
	case "bool":
		switch strings.ToLower(val) {
		case "on", "true", "1", "yes":
			return "On", nil
		case "off", "false", "0", "no":
			return "Off", nil
		default:
			return "", invalid("php.ini %s %q (must be On or Off)", meta.Name, val)
		}
	case "int":
		n, err := strconv.Atoi(val)
		if err != nil {
			return "", invalid("php.ini %s %q (must be a whole number)", meta.Name, val)
		}
		maxInt := meta.MaxInt
		minInt := meta.MinInt
		if meta.Name == "max_execution_time" && scope != PHPScopeCLI {
			minInt, maxInt = 10, 600
		}
		if n < minInt || n > maxInt {
			return "", invalid("php.ini %s %d (must be %d..%d)", meta.Name, n, minInt, maxInt)
		}
		return strconv.Itoa(n), nil
	case "size_mb":
		mb, norm, err := ParsePHPSizeMB(val)
		if err != nil {
			return "", err
		}
		maxMB := meta.MaxInt
		if meta.Name == "memory_limit" {
			if !isAdmin && maxMB > 4096 {
				maxMB = 4096
			}
			if planMemoryMB > 0 && mb > planMemoryMB {
				return "", invalid("php.ini memory_limit %s exceeds container plan RAM %dM", norm, planMemoryMB)
			}
		}
		if !isAdmin && (meta.Name == "upload_max_filesize" || meta.Name == "post_max_size") && mb > 1024 {
			return "", invalid("php.ini %s %s exceeds customer max 1024M", meta.Name, norm)
		}
		if mb < meta.MinInt || mb > maxMB {
			return "", invalid("php.ini %s %s (must be %dM..%dM)", meta.Name, norm, meta.MinInt, maxMB)
		}
		return norm, nil
	case "size_kb":
		m := reINISize.FindStringSubmatch(val)
		if len(m) != 3 {
			return "", invalid("php.ini %s %q (use e.g. 4096K or 4M)", meta.Name, val)
		}
		n, _ := strconv.Atoi(m[1])
		kb := n
		suffix := strings.ToUpper(m[2])
		switch suffix {
		case "K":
		case "M":
			kb = n * 1024
		case "G":
			kb = n * 1024 * 1024
		default:
			return "", invalid("php.ini %s %q requires K or M suffix", meta.Name, val)
		}
		if kb < meta.MinInt || kb > meta.MaxInt {
			return "", invalid("php.ini %s %q out of range (%dK..%dK)", meta.Name, val, meta.MinInt, meta.MaxInt)
		}
		return strconv.Itoa(n) + suffix, nil
	case "timezone":
		if !reTimezone.MatchString(val) {
			return "", invalid("php.ini date.timezone %q", val)
		}
		return val, nil
	case "error_reporting":
		if !reINIErrorRep.MatchString(val) {
			return "", invalid("php.ini error_reporting %q", val)
		}
		return val, nil
	case "charset":
		if !reINICharset.MatchString(val) {
			return "", invalid("php.ini default_charset %q", val)
		}
		return val, nil
	default:
		return "", invalid("unsupported directive metadata %s", meta.Name)
	}
}

// ParseDirectivesText parses `key = value` lines (skipping blank lines and `#`/`;` comments)
// and validates every entry for the target scope.
func ParseDirectivesText(raw, scope string, planMemoryMB int, isAdmin bool) (map[string]string, error) {
	parsed := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for idx, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return nil, invalid("line %d: expected key = value syntax (%q)", idx+1, t)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if _, dup := parsed[key]; dup {
			return nil, invalid("line %d: duplicate directive %q", idx+1, key)
		}
		parsed[key] = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), `"`))
	}
	return ValidateDirectives(parsed, scope, planMemoryMB, isAdmin)
}

// FormatDirectives renders a sorted `key = value` text block for textarea editors and INI files.
func FormatDirectives(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, m[k])
	}
	return b.String()
}

// MergePHPDirectives merges directive maps in precedence order (later layers override earlier).
func MergePHPDirectives(layers ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, layer := range layers {
		maps.Copy(out, layer)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func layerToDirectives(s PHPSettings) map[string]string {
	out := map[string]string{}
	if s.MemoryLimitMB != 0 {
		out["memory_limit"] = strconv.Itoa(s.MemoryLimitMB) + "M"
	}
	if s.MaxExecutionTime != 0 {
		out["max_execution_time"] = strconv.Itoa(s.MaxExecutionTime)
	}
	if s.MaxInputVars != 0 {
		out["max_input_vars"] = strconv.Itoa(s.MaxInputVars)
	}
	if s.Timezone != "" {
		out["date.timezone"] = s.Timezone
	}
	if s.DisplayErrors {
		out["display_errors"] = "On"
	}
	if s.AllowURLFopen != nil {
		out["allow_url_fopen"] = s.AllowFopenFlag()
	}
	maps.Copy(out, s.Directives)
	return out
}

func overlayPHPSettings(base, override PHPSettings) PHPSettings {
	res := base
	res.Directives = MergePHPDirectives(layerToDirectives(base), layerToDirectives(override))
	if override.EnableExec {
		res.EnableExec = true
	}
	return res
}

func resolveDirectiveDefaults(merged map[string]string, baseSettings PHPSettings, planMemoryMB int, forCLI bool) map[string]string {
	if merged == nil {
		merged = map[string]string{}
	}
	def := baseSettings.withDefaults(planMemoryMB)
	setIfAbsent := func(k, v string) {
		if _, exists := merged[k]; !exists && v != "" {
			merged[k] = v
		}
	}
	setIfAbsent("memory_limit", strconv.Itoa(def.MemoryLimitMB)+"M")
	if planMemoryMB > 0 {
		if cur, ok := merged["memory_limit"]; ok {
			if mb, _, err := ParsePHPSizeMB(cur); err == nil && mb > planMemoryMB {
				merged["memory_limit"] = strconv.Itoa(planMemoryMB) + "M"
			} else if mb > 0 && mb < 64 {
				merged["memory_limit"] = "64M"
			}
		}
	}
	if !forCLI {
		setIfAbsent("max_execution_time", strconv.Itoa(def.MaxExecutionTime))
	}
	setIfAbsent("max_input_vars", strconv.Itoa(def.MaxInputVars))
	setIfAbsent("date.timezone", def.Timezone)
	setIfAbsent("display_errors", def.DisplayErrorsFlag())
	setIfAbsent("allow_url_fopen", def.AllowFopenFlag())
	return merged
}

// EffectiveWebSettings resolves Admin Platform Global -> Account Global -> Website-specific Web settings.
func EffectiveWebSettings(a Account, s *Site) PHPSettings {
	plat := PHPSettings{Directives: a.PlatformPHPGlobal}
	acct := overlayPHPSettings(plat, a.PHPIni)
	if s != nil {
		acct = overlayPHPSettings(acct, s.PHPIni)
	}
	return acct
}

// EffectiveCLISettings resolves Admin Platform Global -> Account Global -> Admin Platform CLI -> Account CLI settings.
func EffectiveCLISettings(a Account) PHPSettings {
	platG := PHPSettings{Directives: a.PlatformPHPGlobal}
	acctG := overlayPHPSettings(platG, a.PHPIni)
	platC := overlayPHPSettings(acctG, PHPSettings{Directives: a.PlatformPHPCLI})
	return overlayPHPSettings(platC, a.PHPCLISettings)
}

func (s PHPSettings) toDirectiveMap(planMemoryMB int, forCLI bool) map[string]string {
	merged := layerToDirectives(s)
	return resolveDirectiveDefaults(merged, s, planMemoryMB, forCLI)
}

func isBoolDirective(k string) bool {
	m, ok := safeDirectiveMap[k]
	return ok && m.Kind == "bool"
}

// SortedExtraWebDirectives returns normalized extra Web directives (excluding the core keys
// emitted explicitly in the php-fpm.conf pool template) for clean non-duplicated emission.
func SortedExtraWebDirectives(a Account, s *Site) []struct {
	Key, Val string
	IsBool   bool
} {
	eff := EffectiveWebSettings(a, s)
	m := eff.toDirectiveMap(a.MemoryMB, false)
	// Remove keys already emitted directly inside phpConfTmpl header lines unless overridden non-standardly:
	skip := map[string]bool{
		"memory_limit": true, "max_execution_time": true, "max_input_vars": true,
		"display_errors": true, "date.timezone": true, "allow_url_fopen": true,
		"upload_max_filesize": true, "post_max_size": true,
	}
	var keys []string
	for k := range m {
		if !skip[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := make([]struct {
		Key, Val string
		IsBool   bool
	}, 0, len(keys))
	for _, k := range keys {
		out = append(out, struct {
			Key, Val string
			IsBool   bool
		}{Key: k, Val: m[k], IsBool: isBoolDirective(k)})
	}
	return out
}
