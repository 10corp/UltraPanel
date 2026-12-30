package wp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/netguard"
)

const (
	// WordfenceScannerFeedURL is Wordfence Intelligence's free unauthenticated v2 vulnerability scanner JSON feed.
	WordfenceScannerFeedURL = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/scanner"
	// WPVulnerabilityBaseURL is the free open WPVulnerability JSON API base URL.
	WPVulnerabilityBaseURL = "https://www.wpvulnerability.net"
)

// VersionRange defines one vulnerable inclusive/exclusive version interval.
type VersionRange struct {
	FromVersion   string `json:"from_version"`   // "*" = unbounded lower
	FromInclusive bool   `json:"from_inclusive"` // true -> >=, false -> >
	ToVersion     string `json:"to_version"`     // "*" = unbounded upper
	ToInclusive   bool   `json:"to_inclusive"`   // true -> <=, false -> <
}

// Advisory represents a normalized WordPress core, plugin, or theme vulnerability entry.
type Advisory struct {
	ID           string         `json:"id"`
	SoftwareKind string         `json:"software_kind"` // core | plugin | theme
	Slug         string         `json:"slug"`          // "wordpress" for core
	Title        string         `json:"title"`
	CVEID        string         `json:"cve_id,omitempty"`
	Severity     string         `json:"severity"` // critical | high | medium | low | info
	CVSSScore    float64        `json:"cvss_score"`
	Ranges       []VersionRange `json:"affected_ranges"`
	FixedIn      string         `json:"fixed_in,omitempty"`
	ReferenceURL string         `json:"reference_url,omitempty"`
	Source       string         `json:"source"` // wordfence | wpvulnerability
}

// VulnMatch pairs a discovered site component with a matching vulnerability advisory.
type VulnMatch struct {
	Docroot          string
	SoftwareKind     string
	Slug             string
	SoftwareName     string
	InstalledVersion string
	FixedIn          string
	CVEID            string
	Severity         string
	CVSSScore        float64
	Title            string
	ReferenceURL     string
	AdvisoryID       string
}

type wfScannerEntry struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	CVE   string `json:"cve"`
	CVSS  struct {
		Score  float64 `json:"score"`
		Rating string  `json:"rating"`
	} `json:"cvss"`
	References []string `json:"references"`
	Software   []struct {
		Type             string                  `json:"type"` // core | plugin | theme
		Name             string                  `json:"name"`
		Slug             string                  `json:"slug"`
		Patched          bool                    `json:"patched"`
		PatchedVersions  []string                `json:"patched_versions"`
		AffectedVersions map[string]VersionRange `json:"affected_versions"`
	} `json:"software"`
}

// FetchWordfenceScannerFeed streams Wordfence's free scanner JSON feed and normalizes core/plugin/theme advisories.
func FetchWordfenceScannerFeed(ctx context.Context, client *http.Client, feedURL string) ([]Advisory, error) {
	if feedURL == "" {
		feedURL = WordfenceScannerFeedURL
	}
	if client == nil {
		if _, err := netguard.ValidatePublicURL(feedURL, false); err != nil {
			return nil, err
		}
		client = netguard.NewPublicHTTPClient(90 * time.Second)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "UltraPanel-WP-Scanner/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wp vuln feed %s returned HTTP %d", feedURL, resp.StatusCode)
	}
	// Cap download cleanly at 256 MiB while streaming object entries.
	return ParseWordfenceScannerFeed(io.LimitReader(resp.Body, 256<<20))
}

// ParseWordfenceScannerFeed parses Wordfence's scanner feed JSON (`{uuid: entry, ...}`) incrementally
// using a streaming JSON decoder to avoid materializing excessive heap state.
func ParseWordfenceScannerFeed(r io.Reader) ([]Advisory, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("wordfence feed: expected top-level JSON object")
	}

	var out []Advisory
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		keyStr, _ := keyTok.(string)

		var entry wfScannerEntry
		if err := dec.Decode(&entry); err != nil {
			return nil, fmt.Errorf("wordfence feed entry %s: %w", keyStr, err)
		}
		baseID := strings.TrimSpace(entry.ID)
		if baseID == "" {
			baseID = keyStr
		}
		ref := ""
		if len(entry.References) > 0 {
			ref = strings.TrimSpace(entry.References[0])
		}
		sev := NormalizeSeverity(entry.CVSS.Score, entry.CVSS.Rating)

		for idx, sw := range entry.Software {
			kind := strings.ToLower(strings.TrimSpace(sw.Type))
			if kind != "core" && kind != "plugin" && kind != "theme" {
				continue
			}
			slug := strings.ToLower(strings.TrimSpace(sw.Slug))
			if kind == "core" && (slug == "" || slug == "wordpress-core") {
				slug = "wordpress"
			}
			if slug == "" || len(sw.AffectedVersions) == 0 {
				continue
			}
			ranges := make([]VersionRange, 0, len(sw.AffectedVersions))
			for _, vr := range sw.AffectedVersions {
				if vr.FromVersion == "" && vr.ToVersion == "" {
					continue
				}
				ranges = append(ranges, vr)
			}
			if len(ranges) == 0 {
				continue
			}
			sort.Slice(ranges, func(i, j int) bool {
				return ranges[i].FromVersion+":"+ranges[i].ToVersion < ranges[j].FromVersion+":"+ranges[j].ToVersion
			})
			fixedIn := ""
			if len(sw.PatchedVersions) > 0 {
				fixedIn = strings.TrimSpace(sw.PatchedVersions[len(sw.PatchedVersions)-1])
			}
			advID := fmt.Sprintf("wf:%s:%s:%s:%d", baseID, kind, slug, idx)
			out = append(out, Advisory{
				ID:           advID,
				SoftwareKind: kind,
				Slug:         slug,
				Title:        strings.TrimSpace(entry.Title),
				CVEID:        strings.ToUpper(strings.TrimSpace(entry.CVE)),
				Severity:     sev,
				CVSSScore:    entry.CVSS.Score,
				Ranges:       ranges,
				FixedIn:      fixedIn,
				ReferenceURL: ref,
				Source:       "wordfence",
			})
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseWPVulnerabilityJSON parses responses from https://www.wpvulnerability.net/{core|plugin|theme}/{slug}/.
func ParseWPVulnerabilityJSON(kind, slug string, r io.Reader) ([]Advisory, error) {
	var env struct {
		Error   int    `json:"error"`
		Message string `json:"message"`
		Data    struct {
			Plugin          string `json:"plugin"`
			Theme           string `json:"theme"`
			Vulnerabilities []struct {
				UUID     string `json:"uuid"`
				Name     string `json:"name"`
				Operator struct {
					MinVersion  string `json:"min_version"`
					MinOperator string `json:"min_operator"` // ge | gt | ""
					MaxVersion  string `json:"max_version"`
					MaxOperator string `json:"max_operator"` // le | lt | ""
					Unfixed     string `json:"unfixed"`
				} `json:"operator"`
				Source []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
					Link string `json:"link"`
				} `json:"source"`
				Impact struct {
					CVSS struct {
						Score    string `json:"score"`
						Severity string `json:"severity"`
					} `json:"cvss"`
				} `json:"impact"`
			} `json:"vulnerability"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 8<<20)).Decode(&env); err != nil {
		return nil, err
	}
	if env.Error != 0 {
		return nil, fmt.Errorf("wpvulnerability API error: %s", env.Message)
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	slug = strings.ToLower(strings.TrimSpace(slug))
	if kind == "core" {
		slug = "wordpress"
	}
	var out []Advisory
	for _, v := range env.Data.Vulnerabilities {
		vr := VersionRange{
			FromVersion:   strings.TrimSpace(v.Operator.MinVersion),
			FromInclusive: v.Operator.MinOperator != "gt",
			ToVersion:     strings.TrimSpace(v.Operator.MaxVersion),
			ToInclusive:   v.Operator.MaxOperator != "lt",
		}
		if vr.FromVersion == "" {
			vr.FromVersion = "*"
			vr.FromInclusive = true
		}
		if vr.ToVersion == "" {
			vr.ToVersion = "*"
			vr.ToInclusive = true
		}
		score, _ := strconv.ParseFloat(strings.TrimSpace(v.Impact.CVSS.Score), 64)
		cve, ref := "", ""
		for _, s := range v.Source {
			if strings.HasPrefix(strings.ToUpper(s.ID), "CVE-") && cve == "" {
				cve = strings.ToUpper(s.ID)
			}
			if ref == "" && s.Link != "" {
				ref = s.Link
			}
		}
		fixedIn := ""
		if v.Operator.Unfixed != "1" && vr.ToVersion != "*" && !vr.ToInclusive {
			fixedIn = vr.ToVersion
		}
		out = append(out, Advisory{
			ID:           "wpv:" + strings.TrimSpace(v.UUID),
			SoftwareKind: kind,
			Slug:         slug,
			Title:        strings.TrimSpace(v.Name),
			CVEID:        cve,
			Severity:     NormalizeSeverity(score, v.Impact.CVSS.Severity),
			CVSSScore:    score,
			Ranges:       []VersionRange{vr},
			FixedIn:      fixedIn,
			ReferenceURL: ref,
			Source:       "wpvulnerability",
		})
	}
	return out, nil
}

// NormalizeSeverity maps a numeric CVSS score or provider label to critical|high|medium|low|info.
func NormalizeSeverity(score float64, rating string) string {
	switch strings.ToLower(strings.TrimSpace(rating)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(rating))
	case "none":
		return "info"
	}
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "medium"
	}
}

// CompareWPVersion compares two PHP/WordPress version strings (`6.7.1`, `2.0-beta1`, `1.10 > 1.2`).
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareWPVersion(a, b string) int {
	pa, preA := splitWPVersion(a)
	pb, preB := splitWPVersion(b)
	n := max(len(pa), len(pb))
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1 // release > pre-release
	}
	if preB == "" {
		return -1
	}
	if preA < preB {
		return -1
	}
	return 1
}

func splitWPVersion(raw string) ([]int, string) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(raw), "v"))
	main, pre, _ := strings.Cut(v, "-")
	parts := strings.Split(main, ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		digits := strings.Builder{}
		for _, r := range p {
			if r >= '0' && r <= '9' {
				digits.WriteRune(r)
			} else {
				break
			}
		}
		if digits.Len() == 0 {
			nums = append(nums, 0)
			continue
		}
		n, _ := strconv.Atoi(digits.String())
		nums = append(nums, n)
	}
	return nums, pre
}

// MatchesRanges checks whether installedVer falls inside any vulnerable VersionRange.
func MatchesRanges(installedVer string, ranges []VersionRange) bool {
	v := strings.TrimSpace(installedVer)
	if v == "" || v == "0" || v == "unknown" {
		return false
	}
	for _, r := range ranges {
		if r.FromVersion != "" && r.FromVersion != "*" {
			cmp := CompareWPVersion(v, r.FromVersion)
			if cmp < 0 || (cmp == 0 && !r.FromInclusive) {
				continue
			}
		}
		if r.ToVersion != "" && r.ToVersion != "*" {
			cmp := CompareWPVersion(v, r.ToVersion)
			if cmp > 0 || (cmp == 0 && !r.ToInclusive) {
				continue
			}
		}
		return true
	}
	return false
}

// MatchInventory evaluates scanned WordPress installations against indexed advisories without touching external APIs.
func MatchInventory(installs []ScannedInstall, advisories []Advisory) []VulnMatch {
	type key struct{ kind, slug string }
	idx := make(map[key][]Advisory)
	for _, a := range advisories {
		k := key{kind: strings.ToLower(a.SoftwareKind), slug: strings.ToLower(a.Slug)}
		idx[k] = append(idx[k], a)
	}
	var out []VulnMatch
	seen := make(map[string]bool)
	for _, inst := range installs {
		comps := inst.Components
		if len(comps) == 0 && inst.Version != "" && inst.Version != "unknown" {
			comps = []ComponentInfo{{Kind: "core", Slug: "wordpress", Name: "WordPress Core", Version: inst.Version}}
		}
		for _, c := range comps {
			k := key{kind: strings.ToLower(c.Kind), slug: strings.ToLower(c.Slug)}
			for _, adv := range idx[k] {
				if !MatchesRanges(c.Version, adv.Ranges) {
					continue
				}
				dedup := inst.Docroot + "|" + k.kind + "|" + k.slug + "|" + adv.ID
				if seen[dedup] {
					continue
				}
				seen[dedup] = true
				out = append(out, VulnMatch{
					Docroot:          inst.Docroot,
					SoftwareKind:     k.kind,
					Slug:             k.slug,
					SoftwareName:     c.Name,
					InstalledVersion: c.Version,
					FixedIn:          adv.FixedIn,
					CVEID:            adv.CVEID,
					Severity:         adv.Severity,
					CVSSScore:        adv.CVSSScore,
					Title:            adv.Title,
					ReferenceURL:     adv.ReferenceURL,
					AdvisoryID:       adv.ID,
				})
			}
		}
	}
	return out
}
