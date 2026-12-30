package webstack

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"

	"github.com/10corp/ultrapanel/internal/webstack/nginxval"
)

// ErrRules wraps ErrInvalid: the customer's own Nginx rules were refused.
var ErrRules = fmt.Errorf("%w Nginx rules", ErrInvalid)

// RulesPolicy is what the account's plan allows in Nginx rules.
func RulesPolicy(uploadMB int) nginxval.Policy {
	if uploadMB <= 0 || uploadMB > MaxUploadMB {
		uploadMB = defaultUploadMB
	}
	return nginxval.Policy{MaxBodyBytes: int64(uploadMB) << 20}
}

const nginxContainerConf = `pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {
    worker_connections 2048;
}
http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log off;
    sendfile on;
    tcp_nopush on;
    keepalive_timeout 65;

    client_body_temp_path /tmp/nginx_client_body;
    proxy_temp_path /tmp/nginx_proxy;
    fastcgi_temp_path /tmp/nginx_fastcgi;
    uwsgi_temp_path /tmp/nginx_uwsgi;
    scgi_temp_path /tmp/nginx_scgi;

    server_tokens off;
    server_names_hash_bucket_size 512;
    server_names_hash_max_size 8192;
    types_hash_max_size 4096;
    index index.php index.html;

    client_max_body_size 129m;

    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_min_length 1024;
    gzip_types text/plain text/css text/xml application/json application/javascript text/javascript application/xml application/rss+xml application/atom+xml image/svg+xml application/manifest+json;

    fastcgi_buffer_size 64k;
    fastcgi_buffers 8 64k;
    fastcgi_busy_buffers_size 128k;
    fastcgi_read_timeout 305s;
    fastcgi_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Buffering X-Accel-Charset;

    map $http_x_forwarded_proto $ultrapanel_https {
        default "";
        https on;
    }
    map $http_x_forwarded_proto $ultrapanel_scheme {
        default http;
        https https;
    }

    server {
        listen 8080 default_server;
        server_name _;
        access_log off;
        location = ` + HealthPath + ` {
            return 204;
        }
        location / {
            return 503;
        }
    }

    include /etc/ultrapanel/web/sites/*.conf;
}
`

const containerFastCGIPath = "/etc/ultrapanel/web/fastcgi.conf"

// RenderNginxFastCGI returns the hardened fastcgi.conf mounted inside a tenant's rootless Nginx container.
func RenderNginxFastCGI() []byte {
	return []byte(managed + nginxFastCGI)
}

// NginxShared are the files every Nginx origin vhost relies on: http.conf goes into
// nginx.conf's http block, fastcgi.conf into every PHP location.
func (p Paths) NginxShared() map[string][]byte {
	return map[string][]byte{
		p.NginxDir + "/http.conf":    []byte(managed + nginxHTTP),
		p.NginxDir + "/fastcgi.conf": []byte(managed + nginxFastCGI),
	}
}

const nginxHTTP = `
server_tokens off;
server_names_hash_bucket_size 512;
server_names_hash_max_size 8192;
types_hash_max_size 4096;
index index.php index.html;

client_max_body_size 129m;

gzip on;
gzip_vary on;
gzip_proxied any;
gzip_min_length 1024;
gzip_types text/plain text/css text/xml application/json application/javascript text/javascript application/xml application/rss+xml application/atom+xml image/svg+xml application/manifest+json;

fastcgi_buffer_size 64k;
fastcgi_buffers 8 64k;
fastcgi_busy_buffers_size 128k;
fastcgi_read_timeout 305s;

fastcgi_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Buffering X-Accel-Charset;

# The origin speaks plain HTTP on loopback; Caddy at the edge says how the visitor came.
map $http_x_forwarded_proto $ultrapanel_https {
    default "";
    https on;
}
map $http_x_forwarded_proto $ultrapanel_scheme {
    default http;
    https https;
}

server {
    listen ` + OriginNginxAddr + ` default_server;
    server_name _;
    access_log off;
    location = ` + HealthPath + ` {
        return 204;
    }
    # 503 and not 404: a site can be asked for in the moment before a reload has taken
    # effect, and Vinyl Cache keeps a 404.
    location / {
        return 503;
    }
}
`

const nginxFastCGI = `
fastcgi_param QUERY_STRING $query_string;
fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type;
fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri;
fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol;
fastcgi_param REQUEST_SCHEME $ultrapanel_scheme;
fastcgi_param HTTPS $ultrapanel_https if_not_empty;
fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param SERVER_SOFTWARE nginx;
fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param REMOTE_PORT $remote_port;
fastcgi_param SERVER_ADDR $server_addr;
fastcgi_param SERVER_PORT 443;
fastcgi_param SERVER_NAME $host;
fastcgi_param REDIRECT_STATUS 200;
# A visitor's Proxy header must not become PHP's HTTP_PROXY setting.
fastcgi_param HTTP_PROXY "";
`

// ── Nginx as the origin

// noPHPDirs is where uploads go. A PHP file there is an attack, not a page.
const noPHPDirs = `(wp-content/uploads|sites/[^/]+/(files|private))`

var originNginxTmpl = template.Must(template.New("origin-nginx").Parse(managed + `server {
    listen 8080;
    server_name {{.Names}};
    root {{.Docroot}};
    access_log off;
    error_log /dev/stderr warn;
    # Only Caddy and Vinyl Cache connect here via rootless PublishPort, and they say who the visitor is.
    set_real_ip_from 127.0.0.1;
    set_real_ip_from 169.254.0.0/16;
    real_ip_header X-Real-IP;
    absolute_redirect off;
    # A link to something that isn't the tenant's own leads nowhere.
    disable_symlinks if_not_owner from={{.Home}};

    # The panel's own rules. Nginx takes the first regular expression that matches, so these
    # come before the site's rules, which can't get PHP or hidden files into their hands.
{{range .Guards}}    {{.}}
{{end}}
{{- if .Rules}}
    # The site's own rules, checked and written again by the panel.
{{.Rules}}
{{- end}}
{{- if .Root}}
    location / {
        {{.Fallback}}
    }
{{- end}}
}
`))

// guards are the locations that decide about PHP and hidden files. They stand at the top of
// the vhost, and again inside each ^~ location of the site's rules, because Nginx doesn't
// look at the outer ones there.
func (p Paths) guards(s Site) []string {
	out := []string{
		`location ~ (^|/)\.(?!well-known/) {`,
		`    return 404;`,
		`}`,
		`location ~* (^|/)` + noPHPDirs + `/.*\.(php[0-9s]?|phtml|phar)(/|$) {`,
		`    return 403;`,
		`}`,
	}
	if s.PHPVersion != "" {
		out = append(out,
			`location ~ \.php(/|$) {`,
			`    fastcgi_split_path_info ^(.+?\.php)(/.*)?$;`,
			`    set $ultrapanel_path_info $fastcgi_path_info;`,
			`    try_files $fastcgi_script_name =404;`,
			`    include `+containerFastCGIPath+`;`,
			`    fastcgi_param PATH_INFO $ultrapanel_path_info;`,
			`    fastcgi_pass unix:`+p.PHPSocket(s.UID, s.PHPVersion)+`;`,
			`}`)
	}
	return append(out,
		`location ~* \.(php[0-9s]?|phtml|phar)(/|$) {`,
		`    return 403;`,
		`}`)
}

// RenderOriginNginx renders the vhost with the site's files, PHP and own rules.
// errors.Is(err, ErrRules) is true when the rules are what is wrong.
func (p Paths) RenderOriginNginx(s Site, a Account) ([]byte, error) {
	a = a.withDefaults()
	if err := p.check(s, a); err != nil {
		return nil, err
	}
	rules, err := nginxval.Validate(s.NginxRules, RulesPolicy(a.UploadMB))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRules, err)
	}
	guards := p.guards(s)
	fallback := "try_files $uri $uri/ =404;"
	if s.PHPVersion != "" {
		fallback = "try_files $uri $uri/ /index.php$is_args$args;" // how WordPress, Drupal and others get their addresses
	}
	text := rules.Render(1, func(l nginxval.Location) []string {
		var add []string
		if l.Path == "/" && l.Modifier != "=" && !l.Has("try_files") && !l.Has("return") && !l.Has("rewrite") {
			add = append(add, fallback)
		}
		switch {
		case l.Modifier == "^~":
			add = append(add, guards...)
		case l.Modifier == "=" && strings.HasSuffix(l.Path, ".php"):
			if s.PHPVersion == "" {
				return append(add, "return 403;")
			}
			add = append(add, "include "+containerFastCGIPath+";", "fastcgi_pass unix:"+p.PHPSocket(s.UID, s.PHPVersion)+";")
		}
		return add
	})
	// Caddy ends TLS, so $scheme is always http here.
	text = strings.ReplaceAll(text, "$scheme", "$ultrapanel_scheme")
	var b bytes.Buffer
	err = originNginxTmpl.Execute(&b, map[string]any{
		"Names": strings.Join(s.Names(), " "), "Docroot": p.Docroot(s), "Home": p.Home(s.UID), "Log": p.LogDir + "/" + s.Name,
		"Guards": guards, "Rules": text, "Fallback": fallback,
		"Root": !rules.HasLocation("/") && !rules.Has("try_files"),
	})
	return b.Bytes(), err
}

// LimitsByAddress reports whether the site's rules let only some addresses in. Vinyl Cache
// would answer before those rules are looked at, so such a site isn't cached.
func (s Site) LimitsByAddress(a Account) bool {
	if s.EffectiveWebServer(a) != Nginx || s.NginxRules == "" {
		return false
	}
	rules, err := nginxval.Validate(s.NginxRules, RulesPolicy(a.withDefaults().UploadMB))
	return err == nil && rules.LimitsByAddress()
}

// PreviewRules renders rules as they will be written, for the panel.
func PreviewRules(raw string, uploadMB int) (string, error) {
	return nginxval.ValidateAndRender(raw, RulesPolicy(uploadMB))
}
