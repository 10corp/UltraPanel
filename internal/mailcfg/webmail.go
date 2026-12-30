package mailcfg

import (
	_ "embed"
	"fmt"
	"strings"

	"github.com/10corp/ultrapanel/internal/webstack"
)

const (
	WebmailRoundcube  = "roundcube"
	WebmailSnappyMail = "snappymail"
)

// SnappyMailSSOPlugin is embedded for SnappyMail's sso bridge.
//
//go:embed ultrapanel_snappymail_sso.php
var SnappyMailSSOPlugin []byte

// ValidWebmailClient reports whether c is a supported webmail frontend.
func ValidWebmailClient(c string) bool {
	return c == WebmailRoundcube || c == WebmailSnappyMail
}

// NormalizeWebmailClient returns c if valid, or WebmailRoundcube otherwise.
func NormalizeWebmailClient(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	if ValidWebmailClient(c) {
		return c
	}
	return WebmailRoundcube
}

// WebmailRedirectURL constructs the 1-click SSO URL on port 2096 for either
// Roundcube (at root `/` or `/roundcube/` when SnappyMail owns `/`) or SnappyMail (`/snappymail/`).
func WebmailRedirectURL(host, client, activeDefault, token string) string {
	c := NormalizeWebmailClient(client)
	def := NormalizeWebmailClient(activeDefault)
	if c == WebmailSnappyMail {
		if def == WebmailSnappyMail {
			return fmt.Sprintf("https://%s:2096/?ultrapanel_sso=%s", host, token)
		}
		return fmt.Sprintf("https://%s:2096/snappymail/?ultrapanel_sso=%s", host, token)
	}
	if def == WebmailSnappyMail {
		return fmt.Sprintf("https://%s:2096/roundcube/?_task=login&ultrapanel_sso=%s", host, token)
	}
	return fmt.Sprintf("https://%s:2096/?_task=login&ultrapanel_sso=%s", host, token)
}

// SnappyMailConfig renders SnappyMail's domain/auth & SSO configuration.
func SnappyMailConfig(c Roundcube, ssoKey string) ([]byte, error) {
	if !webstack.ValidDomain(c.Host) || !reSecret.MatchString(c.MasterPassword) || !reSecret.MatchString(ssoKey) || !rePath.MatchString(c.TokenDir) {
		return nil, Error("snappymail settings")
	}
	return fmt.Appendf(nil, `<?php
// Written by panel-agent. Changes here are lost.
return [
  'host' => %q,
  'imap_port' => 993,
  'imap_secure' => 'SSL',
  'smtp_port' => 587,
  'smtp_secure' => 'STARTTLS',
  'master_user' => %q,
  'master_password' => %q,
  'token_dir' => %q,
  'sso_key' => %q,
];
`, c.Host, MasterUser, c.MasterPassword, c.TokenDir, ssoKey), nil
}

// RenderRoundcubeQuadlet renders the rootless Podman Quadlet container for Roundcube on 127.0.0.1:2097.
func RenderRoundcubeQuadlet(confFile, dataDir, tokenDir string) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
[Unit]
Description=UltraPanel Roundcube Webmail Container
After=network-online.target dovecot.service postfix.service

[Container]
Image=docker.io/roundcube/roundcubemail:1.6-fpm-alpine
ContainerName=up-roundcube
PublishPort=127.0.0.1:2097:80
Volume=%s:/var/www/html/config/config.inc.php:ro,Z
Volume=%s:/var/roundcube/db:rw,Z
Volume=%s:/run/ultrapanel/webmail:rw,Z
NoNewPrivileges=true
DropCapability=ALL
ReadOnly=false
PidsLimit=64

[Service]
MemoryMax=384M
MemorySwapMax=0
CPUQuota=100%%
TasksMax=64

[Install]
WantedBy=default.target
`, confFile, dataDir, tokenDir))
}

// RenderSnappyMailQuadlet renders the rootless Podman Quadlet container for SnappyMail on 127.0.0.1:2098.
func RenderSnappyMailQuadlet(dataDir, tokenDir string) []byte {
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
[Unit]
Description=UltraPanel SnappyMail Webmail Container
After=network-online.target dovecot.service postfix.service

[Container]
Image=ghcr.io/the-djmaze/snappymail:latest
ContainerName=up-snappymail
PublishPort=127.0.0.1:2098:8888
Volume=%s:/var/lib/snappymail:rw,Z
Volume=%s:/run/ultrapanel/webmail:rw,Z
NoNewPrivileges=true
DropCapability=ALL
PidsLimit=64

[Service]
MemoryMax=384M
MemorySwapMax=0
CPUQuota=100%%
TasksMax=64

[Install]
WantedBy=default.target
`, dataDir, tokenDir))
}

// RenderWebmailCaddy writes /etc/caddy/conf.d/webmail.caddy routing :2095 -> :2096
// and exposing both /roundcube/* and /snappymail/* plus switching `/` to activeClient.
func RenderWebmailCaddy(activeClient string) []byte {
	rootUpstream := "127.0.0.1:2097"
	if NormalizeWebmailClient(activeClient) == WebmailSnappyMail {
		rootUpstream = "127.0.0.1:2098"
	}
	return []byte(fmt.Sprintf(`# Written by panel-agent. Changes here are lost.
:2095 {
	redir https://{host}:2096{uri} 301
}

:2096 {
	tls internal
	handle_path /roundcube/* {
		reverse_proxy 127.0.0.1:2097
	}
	handle_path /snappymail/* {
		reverse_proxy 127.0.0.1:2098
	}
	handle {
		reverse_proxy %s
	}
}
`, rootUpstream))
}
