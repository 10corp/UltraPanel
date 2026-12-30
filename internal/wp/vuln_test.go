package wp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanInventoryAndVulnMatcher(t *testing.T) {
	home := t.TempDir()
	doc := filepath.Join(home, "100001", "public_html")
	for _, rel := range []string{
		"wp-includes",
		"wp-content/plugins/contact-form-7",
		"wp-content/mu-plugins",
		"wp-content/themes/astra",
	} {
		if err := os.MkdirAll(filepath.Join(doc, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(rel, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(doc, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("wp-config.php", "<?php // config\n")
	mustWrite("wp-includes/version.php", "<?php $wp_version = '6.4.2';\n")
	mustWrite("wp-content/plugins/contact-form-7/wp-contact-form-7.php", "<?php\n/*\nPlugin Name: Contact Form 7\nVersion: 5.8.1\n*/\n")
	mustWrite("wp-content/mu-plugins/up-mu.php", "<?php\n/*\nPlugin Name: Must Use Helper\nVersion: 1.0.0\n*/\n")
	mustWrite("wp-content/themes/astra/style.css", "/*\nTheme Name: Astra\nVersion: 4.5.0\n*/\n")

	installs, err := ScanInventory(home, 100001)
	if err != nil {
		t.Fatalf("ScanInventory: %v", err)
	}
	if len(installs) != 1 || installs[0].Version != "6.4.2" {
		t.Fatalf("unexpected installs: %+v", installs)
	}
	if len(installs[0].Components) != 4 {
		t.Fatalf("expected 4 components (core, plugin, mu-plugin, theme), got %+v", installs[0].Components)
	}

	wfFeed := `{
		"11111111-aaaa-4000-8000-000000000001": {
			"id": "11111111-aaaa-4000-8000-000000000001",
			"title": "Contact Form 7 <= 5.8.3 Arbitrary File Upload",
			"cve": "CVE-2026-1001",
			"cvss": {"score": 9.8, "rating": "Critical"},
			"references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/1"],
			"software": [{
				"type": "plugin",
				"name": "Contact Form 7",
				"slug": "contact-form-7",
				"patched": true,
				"patched_versions": ["5.8.4"],
				"affected_versions": {
					"<= 5.8.3": {"from_version": "*", "from_inclusive": true, "to_version": "5.8.3", "to_inclusive": true}
				}
			}]
		},
		"22222222-bbbb-4000-8000-000000000002": {
			"id": "22222222-bbbb-4000-8000-000000000002",
			"title": "Astra < 4.5.0 XSS (already patched in 4.5.0)",
			"cve": "CVE-2026-1002",
			"cvss": {"score": 6.1, "rating": "Medium"},
			"software": [{
				"type": "theme",
				"name": "Astra",
				"slug": "astra",
				"patched": true,
				"patched_versions": ["4.5.0"],
				"affected_versions": {
					"< 4.5.0": {"from_version": "*", "from_inclusive": true, "to_version": "4.5.0", "to_inclusive": false}
				}
			}]
		}
	}`
	advisories, err := ParseWordfenceScannerFeed(strings.NewReader(wfFeed))
	if err != nil {
		t.Fatalf("ParseWordfenceScannerFeed: %v", err)
	}

	wpvJSON := `{
		"error": 0,
		"message": null,
		"data": {
			"vulnerability": [{
				"uuid": "core-vuln-1",
				"name": "WordPress Core < 6.4.3 XSS",
				"operator": {"min_version": "6.0", "min_operator": "ge", "max_version": "6.4.3", "max_operator": "lt", "unfixed": "0"},
				"source": [{"id": "CVE-2026-2001", "name": "CVE", "link": "https://www.wpvulnerability.net/core/6.4.2/"}],
				"impact": {"cvss": {"score": "7.5", "severity": "h"}}
			}]
		}
	}`
	wpvAdvs, err := ParseWPVulnerabilityJSON("core", "wordpress", strings.NewReader(wpvJSON))
	if err != nil {
		t.Fatalf("ParseWPVulnerabilityJSON: %v", err)
	}
	advisories = append(advisories, wpvAdvs...)

	matches := MatchInventory(installs, advisories)
	if len(matches) != 2 {
		t.Fatalf("expected exactly 2 matches (CF7 + Core, NOT patched Astra 4.5.0), got %+v", matches)
	}
	if matches[0].CVEID == "" || matches[1].CVEID == "" {
		t.Fatalf("expected CVE IDs on matches: %+v", matches)
	}
	if CompareWPVersion("1.10.2", "1.2.9") <= 0 || CompareWPVersion("6.7", "6.7.0") != 0 {
		t.Fatal("WP version comparator failed edge cases")
	}
}
