package webstack

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
)

// CaddyShared are the files imported by /etc/caddy/Caddyfile for edge defaults.
func (p Paths) CaddyShared() map[string][]byte {
	return map[string][]byte{
		p.CaddyDir + "/global.caddy": []byte(managed + caddyGlobal),
	}
}

const caddyGlobal = `
# Unknown host names on HTTP: health check answers 204, everything else 404.
:80 {
	handle ` + HealthPath + ` {
		respond 204
	}
	respond 404
}
`

var caddyEdgeTmpl = template.Must(template.New("caddy-edge").Parse(managed + `
{{- define "acme"}}
	handle /.well-known/acme-challenge/* {
		root * {{.ACME}}
		file_server
	}
{{- end}}
{{- define "site_handler"}}
{{- if .Suspended}}

	# Suspended or moving: return 503 with the static unavailable page.
	handle {
		root * {{.SuspendedDir}}
		rewrite * /index.html
		file_server {
			status 503
		}
	}
{{- else if .Redirect}}

	handle {
		redir * {{.Redirect}} 301
	}
{{- else}}

	route {
		crowdsec
{{- if .BlockedUA}}
		@blocked_ua {
{{- range .BlockedUA}}
			header User-Agent *{{.}}*
{{- end}}
		}
		respond @blocked_ua 403
{{- end}}
{{- if .BasicAuth}}
		basic_auth {
{{- range .BasicAuth}}
			{{.Username}} {{.BcryptHash}}
{{- end}}
		}
{{- end}}
{{- if .WAF}}
		coraza_waf {
			directives ` + "`" + `
				Include {{.CRSSetup}}
{{- if ge .WAFParanoia 2}}
				SecAction "id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level={{.WAFParanoia}}"
{{- end}}
				Include {{.CRSRules}}/*.conf
				SecRuleEngine {{if eq .WAF "on"}}On{{else}}DetectionOnly{{end}}
				SecAuditEngine RelevantOnly
				SecAuditLogFormat JSON
				SecAuditLog {{.WAFLog}}
				SecAuditLogParts ABIJDEFHZ
{{- range .WAFExcept}}
				SecRuleRemoveById {{.}}
{{- end}}
			` + "`" + `
		}
{{- end}}
		request_body {
			max_size {{.BodyMB}}MB
		}
		reverse_proxy {{.Upstreams}} {
{{- if .HasFallback}}
			lb_policy first
			fail_duration 5s
			max_fails 1
{{- end}}
			header_up X-Real-IP {remote_host}
			header_up X-Forwarded-For {remote_host}
			header_up X-Forwarded-Proto {scheme}
			header_up X-UltraPanel-Account "{{.Account}}"
			header_up X-UltraPanel-Site "{{.SiteID}}"
			header_up -X-UltraPanel-Purge
			header_up -X-Forwarded-Host
			header_up -Forwarded
			header_up -Proxy
			header_down -X-Powered-By
			header_down -X-Generator
			header_down -X-Varnish
			header_down -X-Vinyl
			header_down -Via
			header_down -Cache-Tags
			header_down -X-Drupal-Cache-Tags
			header_down -X-Drupal-Cache-Contexts
			header_down -X-Drupal-Cache-Max-Age
		}
	}
{{- end}}
{{- end}}
{{.HTTPNames}} {
{{- template "acme" .}}
{{- if .ForceHTTPS}}
	redir https://{host}{uri} 301
{{- else}}
{{- template "site_handler" .}}
{{- end}}
}

{{.HTTPSNames}} {
{{- if eq .MinTLS "1.3"}}
	tls {{.Cert}} {{.Key}} {
		protocols tls1.3
	}
{{- else}}
	tls {{.Cert}} {{.Key}}
{{- end}}
	log {
		output file {{.Log}}.access.log {
			roll_size 100mb
			roll_keep 14
		}
	}
{{- if .HSTS}}
	header Strict-Transport-Security "max-age=31536000"
{{- end}}
{{- template "acme" .}}
{{- template "site_handler" .}}
}
`))

// RenderEdge renders the public Caddy site block for one site: TLS, CrowdSec HTTP Bouncer,
// Coraza WAF, and reverse proxying to Vinyl Cache (viaVinyl) with automatic failover to the
// site's origin web server (Nginx or Apache).
func (p Paths) RenderEdge(s Site, a Account, viaVinyl bool) ([]byte, error) {
	a = a.withDefaults()
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	for _, d := range []string{p.CaddyDir, p.CRSSetup, p.CRSRules} {
		if !validHostPath(d) {
			return nil, invalid("path %q in the agent's settings", d)
		}
	}
	origin := TenantOriginAddr(s.UID)
	upstreams := origin
	if s.AppPort != 0 {
		if !ValidAppPort(s.AppPort) {
			return nil, invalid("app_port %d is reserved or out of allowed runtime range", s.AppPort)
		}
		upstreams = fmt.Sprintf("127.0.0.1:%d", s.AppPort)
		viaVinyl = false
	} else if viaVinyl {
		upstreams = VinylAddr + " " + origin
	}
	names := s.Names()
	httpNames := make([]string, len(names))
	httpsNames := make([]string, len(names))
	for i, n := range names {
		httpNames[i] = "http://" + n
		httpsNames[i] = "https://" + n
	}
	cert, key := p.CertFiles(s.Name)
	waf := ""
	if s.Firewalled() {
		waf = s.WAF
	}
	var b bytes.Buffer
	err := caddyEdgeTmpl.Execute(&b, map[string]any{
		"HTTPNames":    strings.Join(httpNames, ", "),
		"HTTPSNames":   strings.Join(httpsNames, ", "),
		"Log":          p.LogDir + "/" + s.Name,
		"ACME":         p.ACMEWebroot,
		"Cert":         cert,
		"Key":          key,
		"HSTS":         s.HSTS && !s.Suspended,
		"ForceHTTPS":   !s.NoForceHTTPS,
		"MinTLS":       s.MinTLS,
		"Suspended":    s.Suspended,
		"SuspendedDir": p.SuspendedDir,
		"Redirect":     s.RedirectTo,
		"Upstreams":    upstreams,
		"HasFallback":  viaVinyl,
		"Account":      a.ID,
		"SiteID":       s.ID,
		"BodyMB":       a.UploadMB + 1,
		"WAF":          waf,
		"WAFParanoia":  s.WAFParanoia,
		"CRSSetup":     p.CRSSetup,
		"CRSRules":     p.CRSRules,
		"WAFLog":       p.WAFLog(s.Name),
		"WAFExcept":    s.WAFExcept,
		"BlockedUA":    s.BlockedUserAgents,
		"BasicAuth":    s.BasicAuth,
	})
	return b.Bytes(), err
}

func (p Paths) check(s Site, a Account) error {
	if err := errors.Join(s.Validate(), a.Validate()); err != nil {
		return err
	}
	if _, err := MCSLevel(s.UID); err != nil {
		return err
	}
	if s.AccountID != "" {
		if s.AccountID != a.ID {
			return invalid("the site isn't this account's")
		}
	} else if s.UID != a.UID {
		return invalid("the site isn't this account's")
	}
	for _, d := range []string{p.TenantRoot, p.CertDir, p.ACMEWebroot, p.CaddyDir, p.NginxDir, p.ApacheDir, p.TenantRunDir, p.LogDir, p.SuspendedDir} {
		if !validHostPath(d) {
			return invalid("path %q in the agent's settings", d)
		}
	}
	return nil
}
