package webstack

import (
	"bytes"
	"text/template"
)

const apacheContainerConf = `ServerRoot "/etc/httpd"
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule alias_module modules/mod_alias.so
LoadModule dir_module modules/mod_dir.so
LoadModule mime_module modules/mod_mime.so
LoadModule headers_module modules/mod_headers.so
LoadModule setenvif_module modules/mod_setenvif.so
LoadModule rewrite_module modules/mod_rewrite.so
LoadModule remoteip_module modules/mod_remoteip.so
LoadModule reqtimeout_module modules/mod_reqtimeout.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_fcgi_module modules/mod_proxy_fcgi.so

ServerName ultrapanel.invalid
ServerAdmin root@localhost
TypesConfig /etc/mime.types
AddDefaultCharset off
PidFile /tmp/httpd.pid
ErrorLog /dev/stderr
LogLevel warn
Timeout 310
KeepAlive On
RequestReadTimeout header=20-40,MinRate=500 body=60,MinRate=500
EnableSendfile On
ProxyRequests Off

Listen 8080
ServerTokens Prod
ServerSignature Off
TraceEnable Off
UseCanonicalName Off
FileETag MTime Size
ProxyTimeout 305
LimitRequestBody 135266304

RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 127.0.0.1 169.254.0.0/16
RequestHeader unset Proxy early
RequestHeader unset X-UltraPanel-Purge early
SetEnvIfNoCase X-Forwarded-Proto "^https$" HTTPS=on

<Directory "/">
    AllowOverride None
    Options None
    Require all denied
</Directory>

<VirtualHost *:8080>
    ServerName ultrapanel.invalid
    RedirectMatch 204 "^` + HealthPath + `$"
    RedirectMatch 503 "^(?!` + HealthPath + `$)"
</VirtualHost>

IncludeOptional /etc/ultrapanel/web/sites/*.conf
`

// ApacheShared are the files every Apache origin vhost relies on, included by httpd.conf.
func (p Paths) ApacheShared() map[string][]byte {
	return map[string][]byte{
		p.ApacheDir + "/main.conf": []byte(managed + apacheMain),
	}
}

const apacheMain = `
Listen ` + OriginApacheAddr + `
ServerTokens Prod
ServerSignature Off
TraceEnable Off
UseCanonicalName Off
FileETag MTime Size
ProxyTimeout 305
LimitRequestBody 135266304

# Only Caddy and Vinyl Cache connect here on loopback, and they say who the visitor is.
RemoteIPHeader X-Real-IP
RemoteIPInternalProxy 127.0.0.1
RequestHeader unset Proxy early
RequestHeader unset X-UltraPanel-Purge early
SetEnvIfNoCase X-Forwarded-Proto "^https$" HTTPS=on

# Nothing outside a site's docroot is served or searched for .htaccess.
<Directory "/">
    AllowOverride None
    Options None
    Require all denied
</Directory>

# Names no site here has, and Vinyl Cache's health check.
<VirtualHost ` + OriginApacheAddr + `>
    ServerName ultrapanel.invalid
    RedirectMatch 204 "^` + HealthPath + `$"
    RedirectMatch 503 "^(?!` + HealthPath + `$)"
</VirtualHost>
`

var apacheTmpl = template.Must(template.New("apache").Parse(managed + `<VirtualHost *:8080>
    # https: what visitors use, so what redirects made here must say.
    ServerName https://{{.Name}}:443
{{- range .Aliases}}
    ServerAlias {{.}}
{{- end}}
    DocumentRoot "{{.Docroot}}"
    ErrorLog /dev/stderr
    LogLevel warn

    <Directory "{{.Docroot}}">
        Require all granted
        # Live .htaccess support per site (ADR-005). CGI/exec modules are not loaded.
        AllowOverride All
        # A link to something that isn't the tenant's own leads nowhere.
        Options SymLinksIfOwnerMatch
{{- if .Socket}}
        DirectoryIndex index.php index.html
        FallbackResource /index.php
        CGIPassAuth On
{{- else}}
        DirectoryIndex index.html
{{- end}}
    </Directory>

    RedirectMatch 404 "(^|/)\.(?!well-known/)"
{{- if .Socket}}
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:{{.Socket}}|fcgi://localhost/"
    </FilesMatch>
    <FilesMatch "(?i)\.(php[0-9s]|phtml|phar)$">
        Require all denied
    </FilesMatch>
{{- else}}
    <FilesMatch "(?i)\.(php[0-9s]?|phtml|phar)$">
        Require all denied
    </FilesMatch>
{{- end}}
    # Uploads: a PHP file here is an attack, not a page.
    <LocationMatch "(?i)(^|/)` + noPHPDirs + `/.*\.(php[0-9s]?|phtml|phar)(/|$)">
        Require all denied
    </LocationMatch>
</VirtualHost>
`))

// RenderOriginApache renders the Apache mpm_event origin vhost with live .htaccess support
// and PHP-FPM Unix-socket proxying. WAF runs at the Caddy edge (Coraza WAF).
func (p Paths) RenderOriginApache(s Site, a Account) ([]byte, error) {
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	data := map[string]any{
		"Name": s.Name, "Aliases": s.Aliases, "Docroot": p.Docroot(s), "Log": p.LogDir + "/" + s.Name, "Socket": "",
	}
	if s.PHPVersion != "" {
		data["Socket"] = p.PHPSocket(s.UID, s.PHPVersion)
	}
	var b bytes.Buffer
	err := apacheTmpl.Execute(&b, data)
	return b.Bytes(), err
}

// RenderOrigin renders the vhost for the site's effective origin web server.
func (p Paths) RenderOrigin(s Site, a Account) ([]byte, error) {
	if s.EffectiveWebServer(a) == Nginx {
		return p.RenderOriginNginx(s, a)
	}
	return p.RenderOriginApache(s, a)
}
