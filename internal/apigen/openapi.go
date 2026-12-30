// Package apigen emits UltraPanel's OpenAPI 3.1.0 machine-readable specification (JSON & YAML)
// documenting all /api/v1 endpoints with bearer-token scope annotations.
package apigen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type EndpointDoc struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Summary     string   `json:"summary"`
	Tag         string   `json:"tag"`
	Scope       string   `json:"scope"`
	RequestBody bool     `json:"request_body,omitempty"`
	Params      []string `json:"params,omitempty"`
}

// Catalog returns every documented UltraPanel /api/v1 REST endpoint.
func Catalog() []EndpointDoc {
	return []EndpointDoc{
		{Method: "GET", Path: "/api/v1/me", Summary: "Current principal, scopes, and account context", Tag: "Auth", Scope: "any"},
		{Method: "GET", Path: "/api/v1/openapi.json", Summary: "Download OpenAPI 3.1 specification (JSON)", Tag: "Auth", Scope: "any"},
		{Method: "GET", Path: "/api/v1/openapi.yaml", Summary: "Download OpenAPI 3.1 specification (YAML)", Tag: "Auth", Scope: "any"},

		{Method: "GET", Path: "/api/v1/accounts", Summary: "List hosting accounts", Tag: "Accounts", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/accounts", Summary: "Provision a new hosting account", Tag: "Accounts", Scope: "accounts:modify", RequestBody: true},
		{Method: "GET", Path: "/api/v1/accounts/{id}", Summary: "Inspect one account", Tag: "Accounts", Scope: "accounts:read", Params: []string{"id"}},
		{Method: "POST", Path: "/api/v1/accounts/{id}/suspend", Summary: "Suspend an account", Tag: "Accounts", Scope: "accounts:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/accounts/{id}/unsuspend", Summary: "Unsuspend an account", Tag: "Accounts", Scope: "accounts:modify", Params: []string{"id"}},
		{Method: "POST", Path: "/api/v1/accounts/{id}/plan", Summary: "Change account hosting plan", Tag: "Accounts", Scope: "accounts:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/accounts/{id}/password", Summary: "Reset account password", Tag: "Accounts", Scope: "accounts:full", Params: []string{"id"}, RequestBody: true},
		{Method: "DELETE", Path: "/api/v1/accounts/{id}", Summary: "Terminate hosting account", Tag: "Accounts", Scope: "accounts:full", Params: []string{"id"}},

		{Method: "GET", Path: "/api/v1/sites", Summary: "List websites & domains", Tag: "Sites", Scope: "domains:read"},
		{Method: "POST", Path: "/api/v1/sites", Summary: "Create website & vhost", Tag: "Sites", Scope: "domains:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/cache", Summary: "Toggle or purge Vinyl Cache", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/firewall", Summary: "Update Coraza WAF mode & rule exclusions", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/waf", Summary: "Update WAF paranoia level, blocked bots & Basic Auth", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/tls", Summary: "Update Force HTTPS and min TLS version", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/redirect", Summary: "Set or clear 301 HTTPS domain redirect", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/ssl/csr", Summary: "Generate ECDSA/RSA CSR (key encrypted at rest)", Tag: "SSL", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/ssl/custom", Summary: "Validate & install Custom or EV SSL certificate", Tag: "SSL", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/webserver", Summary: "Switch origin web server (nginx or apache)", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/suspend", Summary: "Suspend one site individually while leaving sibling sites active", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/sites/{id}/unsuspend", Summary: "Unsuspend a single site", Tag: "Sites", Scope: "domains:modify", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/sites/{id}/logs", Summary: "Tail site access & error logs", Tag: "Sites", Scope: "domains:read", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/sites/{id}", Summary: "Delete site vhost", Tag: "Sites", Scope: "domains:full", Params: []string{"id"}},

		{Method: "GET", Path: "/api/v1/apps/catalog", Summary: "List 1-click installable CMS & runtime catalog", Tag: "Apps", Scope: "domains:read"},
		{Method: "GET", Path: "/api/v1/apps", Summary: "List deployed CMS apps and Node.js runtimes", Tag: "Apps", Scope: "domains:read"},
		{Method: "POST", Path: "/api/v1/apps", Summary: "Install CMS app or create Node.js runtime container", Tag: "Apps", Scope: "domains:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/apps/scan", Summary: "Scan tenant homes for existing CMS & Node.js applications", Tag: "Apps", Scope: "domains:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/apps/{id}/start", Summary: "Start stopped Node.js runtime container", Tag: "Apps", Scope: "domains:modify", Params: []string{"id"}},
		{Method: "POST", Path: "/api/v1/apps/{id}/stop", Summary: "Stop running Node.js runtime container", Tag: "Apps", Scope: "domains:modify", Params: []string{"id"}},
		{Method: "POST", Path: "/api/v1/apps/{id}/restart", Summary: "Restart Node.js runtime container", Tag: "Apps", Scope: "domains:modify", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/apps/{id}", Summary: "Remove deployed CMS/runtime app", Tag: "Apps", Scope: "domains:full", Params: []string{"id"}},

		{Method: "GET", Path: "/api/v1/git", Summary: "List Git repositories", Tag: "Git", Scope: "domains:read"},
		{Method: "POST", Path: "/api/v1/git", Summary: "Register and clone Git repository into site", Tag: "Git", Scope: "domains:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/git/{id}/deploy", Summary: "Pull & deploy latest Git branch commit", Tag: "Git", Scope: "domains:modify", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/git/{id}", Summary: "Remove Git repository registration", Tag: "Git", Scope: "domains:full", Params: []string{"id"}},

		{Method: "POST", Path: "/api/v1/wordpress/scan", Summary: "Scan tenant docroots for existing WordPress installs", Tag: "WordPress", Scope: "domains:read", RequestBody: true},
		{Method: "POST", Path: "/api/v1/wordpress/debug", Summary: "Toggle WP_DEBUG and WP_DEBUG_LOG", Tag: "WordPress", Scope: "domains:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/wordpress/maintenance", Summary: "Toggle WordPress maintenance mode", Tag: "WordPress", Scope: "domains:modify", RequestBody: true},

		{Method: "GET", Path: "/api/v1/databases", Summary: "List MySQL databases", Tag: "Databases", Scope: "databases:read"},
		{Method: "POST", Path: "/api/v1/databases", Summary: "Create MySQL database", Tag: "Databases", Scope: "databases:modify", RequestBody: true},
		{Method: "DELETE", Path: "/api/v1/databases/{id}", Summary: "Delete MySQL database", Tag: "Databases", Scope: "databases:full", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/database-users", Summary: "List MySQL users", Tag: "Databases", Scope: "databases:read"},
		{Method: "POST", Path: "/api/v1/database-users", Summary: "Create MySQL user", Tag: "Databases", Scope: "databases:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/database-users/{id}/remote-hosts", Summary: "Allow remote MySQL host/CIDR", Tag: "Databases", Scope: "databases:modify", Params: []string{"id"}, RequestBody: true},
		{Method: "POST", Path: "/api/v1/database-users/{id}/password", Summary: "Reset MySQL user password", Tag: "Databases", Scope: "databases:full", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/database-users/{id}", Summary: "Delete MySQL user", Tag: "Databases", Scope: "databases:full", Params: []string{"id"}},

		{Method: "GET", Path: "/api/v1/dns/zones", Summary: "List hosted DNS zones", Tag: "DNS", Scope: "dns:read"},
		{Method: "POST", Path: "/api/v1/dns/zones", Summary: "Create DNS zone (with optional template)", Tag: "DNS", Scope: "dns:modify", RequestBody: true},
		{Method: "GET", Path: "/api/v1/dns/cluster", Summary: "List DNS secondary cluster peers", Tag: "DNS", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/dns/cluster", Summary: "Add DNS secondary cluster peer & push zones", Tag: "DNS", Scope: "accounts:modify", RequestBody: true},
		{Method: "DELETE", Path: "/api/v1/dns/cluster/{id}", Summary: "Remove DNS secondary cluster peer", Tag: "DNS", Scope: "accounts:full", Params: []string{"id"}},

		{Method: "GET", Path: "/api/v1/mail", Summary: "List mail domains", Tag: "Mail", Scope: "mail:read"},
		{Method: "GET", Path: "/api/v1/mail/{id}/deliverability", Summary: "Check live DNS MX/SPF/DKIM/DMARC records", Tag: "Mail", Scope: "domains:read", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/mail/{id}/tracking", Summary: "List email delivery tracking events", Tag: "Mail", Scope: "mail:read", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/mail/queue", Summary: "Inspect Postfix mail queue", Tag: "Mail", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/mail/queue", Summary: "Flush/retry/hold/delete queued mail", Tag: "Mail", Scope: "accounts:modify", RequestBody: true},

		{Method: "GET", Path: "/api/v1/cron", Summary: "List scheduled tenant cron jobs", Tag: "Automation", Scope: "cron:read"},
		{Method: "POST", Path: "/api/v1/cron", Summary: "Create tenant cron job", Tag: "Automation", Scope: "cron:modify", RequestBody: true},
		{Method: "GET", Path: "/api/v1/backups/runs", Summary: "List backup runs & recovery points", Tag: "Backups", Scope: "backups:read"},

		{Method: "GET", Path: "/api/v1/firewall/rules", Summary: "List nftables firewall rules & rendered ruleset", Tag: "Security", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/firewall/rules", Summary: "Add nftables firewall rule", Tag: "Security", Scope: "accounts:modify", RequestBody: true},
		{Method: "DELETE", Path: "/api/v1/firewall/rules/{id}", Summary: "Delete nftables firewall rule", Tag: "Security", Scope: "accounts:full", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/hooks", Summary: "List lifecycle event hooks", Tag: "Integrations", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/hooks", Summary: "Create lifecycle event hook", Tag: "Integrations", Scope: "accounts:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/hooks/{id}/test", Summary: "Send test event to hook", Tag: "Integrations", Scope: "accounts:modify", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/hooks/{id}", Summary: "Delete hook", Tag: "Integrations", Scope: "accounts:full", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/notifications", Summary: "List alert notification channels", Tag: "Integrations", Scope: "accounts:read"},
		{Method: "POST", Path: "/api/v1/notifications", Summary: "Create alert notification channel", Tag: "Integrations", Scope: "accounts:modify", RequestBody: true},
		{Method: "POST", Path: "/api/v1/notifications/{id}/test", Summary: "Send test alert", Tag: "Integrations", Scope: "accounts:modify", Params: []string{"id"}},
		{Method: "DELETE", Path: "/api/v1/notifications/{id}", Summary: "Delete alert channel", Tag: "Integrations", Scope: "accounts:full", Params: []string{"id"}},
		{Method: "GET", Path: "/api/v1/branding", Summary: "Get white-label branding configuration", Tag: "System", Scope: "accounts:read"},
		{Method: "PUT", Path: "/api/v1/branding", Summary: "Update white-label branding configuration", Tag: "System", Scope: "accounts:modify", RequestBody: true},
		{Method: "GET", Path: "/api/v1/security/captcha", Summary: "Get login captcha configuration", Tag: "System", Scope: "accounts:read"},
		{Method: "PUT", Path: "/api/v1/security/captcha", Summary: "Update login captcha configuration", Tag: "System", Scope: "accounts:modify", RequestBody: true},
		{Method: "GET", Path: "/api/v1/system/services", Summary: "Get systemd core service health", Tag: "System", Scope: "accounts:read"},
		{Method: "GET", Path: "/api/v1/plans", Summary: "List hosting plans", Tag: "Plans", Scope: "plans:read"},
	}
}

func buildSpecMap(serverURL, brandName string) map[string]any {
	if serverURL == "" {
		serverURL = "https://panel.example.com"
	}
	if brandName == "" {
		brandName = "UltraPanel"
	}
	paths := map[string]map[string]any{}
	for _, ep := range Catalog() {
		pitem, ok := paths[ep.Path]
		if !ok {
			pitem = map[string]any{}
			paths[ep.Path] = pitem
		}
		op := map[string]any{
			"summary":     ep.Summary,
			"description": "Required token scope: " + ep.Scope,
			"tags":        []string{ep.Tag},
			"responses": map[string]any{
				"200": map[string]any{"description": "Success"},
				"401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden / missing scope"},
				"422": map[string]any{"description": "Validation error"},
			},
		}
		if len(ep.Params) > 0 {
			params := make([]map[string]any, 0, len(ep.Params))
			for _, p := range ep.Params {
				params = append(params, map[string]any{
					"name":     p,
					"in":       "path",
					"required": true,
					"schema":   map[string]any{"type": "string"},
				})
			}
			op["parameters"] = params
		}
		if ep.RequestBody {
			op["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{"schema": map[string]any{"type": "object"}},
				},
			}
		}
		pitem[strings.ToLower(ep.Method)] = op
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       brandName + " REST API",
			"version":     "1.0.0",
			"description": "Programmatic REST API for hosting automation, multi-server clustering, WordPress, Apps, Git, Mail, DNS, and Security.",
		},
		"servers":  []map[string]any{{"url": serverURL}},
		"security": []map[string]any{{"BearerAuth": []string{}}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "op_<id>_<secret>",
				},
			},
		},
		"paths": paths,
	}
}

// SpecJSON returns the pretty-printed OpenAPI 3.1.0 JSON specification.
func SpecJSON(serverURL, brandName string) ([]byte, error) {
	return json.MarshalIndent(buildSpecMap(serverURL, brandName), "", "  ")
}

// SpecYAML renders the OpenAPI 3.1.0 specification in deterministic YAML without third-party YAML deps.
func SpecYAML(serverURL, brandName string) []byte {
	var b bytes.Buffer
	m := buildSpecMap(serverURL, brandName)
	b.WriteString("openapi: \"3.1.0\"\ninfo:\n")
	fmt.Fprintf(&b, "  title: %q\n  version: \"1.0.0\"\n", brandName+" REST API")
	b.WriteString("servers:\n")
	if serverURL == "" {
		serverURL = "https://panel.example.com"
	}
	fmt.Fprintf(&b, "  - url: %q\n", serverURL)
	b.WriteString("security:\n  - BearerAuth: []\ncomponents:\n  securitySchemes:\n    BearerAuth:\n      type: http\n      scheme: bearer\npaths:\n")
	pathsMap := m["paths"].(map[string]map[string]any)
	keys := make([]string, 0, len(pathsMap))
	for k := range pathsMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, p := range keys {
		fmt.Fprintf(&b, "  %q:\n", p)
		methods := pathsMap[p]
		mkeys := make([]string, 0, len(methods))
		for mk := range methods {
			mkeys = append(mkeys, mk)
		}
		sort.Strings(mkeys)
		for _, mk := range mkeys {
			op := methods[mk].(map[string]any)
			fmt.Fprintf(&b, "    %s:\n", mk)
			fmt.Fprintf(&b, "      summary: %q\n", op["summary"])
			fmt.Fprintf(&b, "      description: %q\n", op["description"])
			tags := op["tags"].([]string)
			fmt.Fprintf(&b, "      tags: [%q]\n", tags[0])
			b.WriteString("      responses:\n        \"200\":\n          description: \"Success\"\n")
		}
	}
	return b.Bytes()
}
