package webstack

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math"
	"path"
	"strings"
	"text/template"
)

// ValkeyUnit is the systemd service base name for a tenant's Valkey 9 container.
const ValkeyUnit = "up-valkey"

// WebUnit is the systemd service base name for a tenant's rootless Nginx/Apache container.
const WebUnit = "up-web"

// PHPUnit is the systemd service base name for a PHP version ("up-php-fpm-84").
func PHPUnit(version string) string { return "up-php-fpm-" + PHPTag(version) }

func (p Paths) QuadletFile(uid uint32, unit string) string {
	return path.Join(p.QuadletDir, fmt.Sprint(uid), unit+".container")
}

// PHPConfFile is the PHP-FPM configuration of one tenant and PHP version.
func (p Paths) PHPConfFile(uid uint32, version string) string {
	return path.Join(p.TenantConf(uid), "php-fpm-"+PHPTag(version)+".conf")
}

// TmpfilesFile tells systemd-tmpfiles to make the tenant's socket folders, also after a restart.
func (p Paths) TmpfilesFile(uid uint32) string {
	return fmt.Sprintf("/etc/tmpfiles.d/ultrapanel-tenant-%d.conf", uid)
}

// ── SELinux categories

const (
	mcsCategories = 1024
	// MaxTenants is how many pairs of two different categories there are.
	MaxTenants = mcsCategories * (mcsCategories - 1) / 2 // 523,776
)

// MCSLevel is the tenant's own SELinux level, a pair of categories that no other tenant
// has: a container of one tenant can't touch another's files even if it got to see them.
// It is computed from the user id, so it never has to be stored and never changes.
func MCSLevel(uid uint32) (string, error) {
	if uid < MinUID || uid-MinUID >= MaxTenants {
		return "", invalid("unix_uid %d has no SELinux level", uid)
	}
	n := int(uid - MinUID)
	// Pairs in the order (0,1) (0,2) (1,2) (0,3) …: b*(b-1)/2 of them come before the first with b.
	b := int((1 + math.Sqrt(float64(1+8*n))) / 2)
	for b*(b-1)/2 > n { // the root may be rounded up or down
		b--
	}
	for b*(b+1)/2 <= n {
		b++
	}
	return fmt.Sprintf("s0:c%d,c%d", n-b*(b-1)/2, b), nil
}

// RenderTmpfiles makes the folders for the tenant's sockets. Both PHP-FPM and Valkey run
// as the tenant UID inside rootless containers under its MCS level.
func (p Paths) RenderTmpfiles(uid uint32) ([]byte, error) {
	level, err := MCSLevel(uid)
	if err != nil {
		return nil, err
	}
	run := p.TenantRun(uid)
	return fmt.Appendf(nil, `%[1]sd %[2]s 0711 root root -
d %[2]s/php-fpm 0700 %[3]d %[3]d -
d %[2]s/valkey 0700 %[3]d %[3]d -
t %[2]s/php-fpm - - - - security.selinux=system_u:object_r:container_file_t:%[4]s
t %[2]s/valkey - - - - security.selinux=system_u:object_r:container_file_t:%[4]s
`, managed, run, uid, level), nil
}

// ── PHP-FPM

var phpConfTmpl = template.Must(template.New("php-fpm").Parse(`; Managed by panel-agent. Local edits are overwritten.
[global]
error_log = /proc/self/fd/2
daemonize = no

; No user or group: PHP-FPM already runs as the tenant and couldn't change to anyone else.
[www]
listen = /run/php-fpm/php{{.Tag}}.sock
; Open to all, because the folder around the socket isn't: only the tenant and the web
; servers (group up-web) can pass into it.
listen.mode = 0666
listen.backlog = 256

pm = ondemand
pm.max_children = {{.Children}}
pm.process_idle_timeout = 30s
pm.max_requests = 500
request_terminate_timeout = 300s
security.limit_extensions = .php

clear_env = yes
catch_workers_output = yes
decorate_workers_output = no
env[HOME] = {{.Home}}
env[TMPDIR] = {{.Home}}/.php/tmp
env[ULTRAPANEL_ACCOUNT] = {{.Account}}
{{- if .Token}}
; For the site's own cache plugin. It can only clear this account's pages in Vinyl Cache.
env[ULTRAPANEL_PURGE_URL] = http://127.0.0.1:6081
env[ULTRAPANEL_PURGE_TOKEN] = {{.Token}}
{{- end}}

php_admin_value[open_basedir] = {{.Home}}/:/tmp/:/run/valkey/{{if .MySQLDir}}:{{.MySQLDir}}/{{end}}
; In the home folder, so they count towards the tenant's disk space.
php_admin_value[session.save_path] = {{.Home}}/.php/sessions
php_admin_value[upload_tmp_dir] = {{.Home}}/.php/tmp
php_admin_value[sys_temp_dir] = {{.Home}}/.php/tmp
php_admin_value[memory_limit] = {{.MemoryLimit}}
php_admin_value[upload_max_filesize] = {{.UploadMax}}
php_admin_value[post_max_size] = {{.PostMax}}
php_admin_value[max_execution_time] = {{.MaxExec}}
php_admin_value[max_input_vars] = {{.MaxInputVars}}
php_admin_flag[display_errors] = {{.DisplayErrors}}
php_admin_value[date.timezone] = {{.Timezone}}
php_admin_flag[allow_url_fopen] = {{.AllowURLFopen}}
php_admin_value[sendmail_path] = "/usr/bin/msmtp -C /etc/ultrapanel/relay/msmtprc -t -i --read-envelope-from"
; Starting other programs. WordPress and Drupal don't need it; Composer, Drush, WP-CLI and
; ImageMagick's command line do, and don't work inside a site.
php_admin_value[disable_functions] = {{.DisableFunctions}}
{{- range .ExtraDirectives}}
{{- if .IsBool}}
php_admin_flag[{{.Key}}] = {{.Val}}
{{- else}}
php_admin_value[{{.Key}}] = {{.Val}}
{{- end}}
{{- end}}
`))

// RenderPHPConf renders the PHP-FPM configuration for one tenant and PHP version.
func (p Paths) RenderPHPConf(a Account, version string) ([]byte, error) {
	return p.RenderPHPConfForSite(a, nil, version)
}

// RenderPHPConfForSite renders the PHP-FPM configuration merging platform, account-global, and optional website-specific settings.
func (p Paths) RenderPHPConfForSite(a Account, s *Site, version string) ([]byte, error) {
	a = a.withDefaults()
	if err := p.checkUnit(a, version); err != nil {
		return nil, err
	}
	if s != nil {
		if err := s.PHPIni.ValidateForScope(PHPScopeSite, a.MemoryMB, false); err != nil {
			return nil, err
		}
	}
	eff := EffectiveWebSettings(a, s)
	dm := eff.toDirectiveMap(a.MemoryMB, false)
	uploadMax := fmt.Sprintf("%dM", a.UploadMB)
	if v := dm["upload_max_filesize"]; v != "" {
		uploadMax = v
	}
	postMax := fmt.Sprintf("%dM", a.UploadMB+1)
	if v := dm["post_max_size"]; v != "" {
		postMax = v
	}
	var b bytes.Buffer
	err := phpConfTmpl.Execute(&b, map[string]any{
		"Tag": PHPTag(version), "Children": a.PHPChildren, "Home": p.Home(a.UID), "Account": a.ID, "Token": a.Vinyl.PurgeToken,
		"MySQLDir": p.MySQLSocketDir, "MemoryLimit": dm["memory_limit"], "UploadMax": uploadMax, "PostMax": postMax,
		"MaxExec": dm["max_execution_time"], "MaxInputVars": dm["max_input_vars"],
		"DisplayErrors": dm["display_errors"], "Timezone": dm["date.timezone"],
		"AllowURLFopen": dm["allow_url_fopen"], "DisableFunctions": eff.DisableFunctions(),
		"ExtraDirectives": SortedExtraWebDirectives(a, s),
	})
	return b.Bytes(), err
}

// RenderPHPINIFiles generates the mounted php-cli.ini (Global + CLI-only) and php-fpm.ini (Global + Site-specific)
// for a tenant's PHP container, preserving any base production php.ini content supplied by the rootfs.
func (p Paths) RenderPHPINIFiles(a Account, s *Site, version string, basePHPIni []byte) (cliINI, fpmINI []byte, err error) {
	a = a.withDefaults()
	if err := p.checkUnit(a, version); err != nil {
		return nil, nil, err
	}
	if s != nil {
		if err := s.PHPIni.ValidateForScope(PHPScopeSite, a.MemoryMB, false); err != nil {
			return nil, nil, err
		}
	}
	home := p.Home(a.UID)
	buildINI := func(scopeNote string, directives map[string]string, isCLI bool) []byte {
		var buf bytes.Buffer
		if len(basePHPIni) > 0 {
			buf.Write(bytes.TrimRight(basePHPIni, "\r\n"))
			buf.WriteString("\n\n")
		} else {
			buf.WriteString("[PHP]\n")
		}
		fmt.Fprintf(&buf, "; UltraPanel managed %s overrides (%s, t%d)\n", scopeNote, version, a.UID)
		buf.WriteString("expose_php = Off\n")
		buf.WriteString("enable_dl = Off\n")
		buf.WriteString("allow_url_include = Off\n")
		fmt.Fprintf(&buf, "session.save_path = %q\n", home+"/.php/sessions")
		fmt.Fprintf(&buf, "upload_tmp_dir = %q\n", home+"/.php/tmp")
		fmt.Fprintf(&buf, "sys_temp_dir = %q\n", home+"/.php/tmp")
		if p.MySQLSocketDir != "" {
			sock := path.Join(p.MySQLSocketDir, "mysqld.sock")
			fmt.Fprintf(&buf, "mysqli.default_socket = %q\n", sock)
			fmt.Fprintf(&buf, "pdo_mysql.default_socket = %q\n", sock)
		}
		if isCLI {
			buf.WriteString("sendmail_path = \"/usr/bin/msmtp -C /etc/ultrapanel/relay/msmtprc -t -i --read-envelope-from\"\n")
		}
		if formatted := FormatDirectives(directives); formatted != "" {
			buf.WriteString(formatted)
		}
		return buf.Bytes()
	}

	cliEff := EffectiveCLISettings(a)
	cliMap := cliEff.toDirectiveMap(a.MemoryMB, true)
	webEff := EffectiveWebSettings(a, s)
	webMap := webEff.toDirectiveMap(a.MemoryMB, false)
	return buildINI("CLI (Global + CLI-only)", cliMap, true),
		buildINI("Web FPM (Global + Website)", webMap, false),
		nil
}

func (p Paths) checkUnit(a Account, version string) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if !ValidPHP(version) {
		return invalid("php_version %q", version)
	}
	dirs := []string{p.TenantRoot, p.TenantConfDir, p.TenantRunDir, p.RelayDir, strings.ReplaceAll(p.PHPRoot, "{version}", version)}
	if p.MySQLSocketDir != "" {
		dirs = append(dirs, p.MySQLSocketDir)
	}
	for _, d := range dirs {
		if !validHostPath(d) {
			return invalid("path %q in the agent's settings", d)
		}
	}
	return nil
}

var phpUnitTmpl = template.Must(template.New("php-unit").Parse(managed + `# Root's: the tenant can't change it. Configuration {{.Hash}}
[Unit]
Description=UltraPanel PHP {{.Version}} for account {{.Account}} (t{{.UID}})
# No limit: a few changed settings in a row must not leave it down. It retries ever slower.
StartLimitIntervalSec=0
{{- if .Valkey}}
# Wanted, not required: a site without its object cache is slower, a site without PHP is down.
Wants=` + ValkeyUnit + `.service
After=` + ValkeyUnit + `.service
{{- end}}

[Container]
# One read-only folder for every tenant. An image would be copied into each tenant's home:
# rootless Podman has to change its files' owner.
Rootfs={{.Root}}
ContainerName={{.Unit}}-{{.UID}}
Exec=php-fpm --nodaemonize --fpm-config /etc/ultrapanel/php-fpm.conf
UserNS=keep-id
# The internet, but not this server's own ports, except the one for clearing Vinyl Cache (and mail ports if MailHost is set).
Network=pasta:--no-map-gw,-T,6081:6083{{- if .MailHost}},-T,587:587,-T,465:465,-T,993:993,-T,995:995{{- end}}
{{- if .MailHost}}
AddHost={{.MailHost}}:127.0.0.1
{{- end}}
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
SecurityLabelType=container_t
SecurityLabelLevel={{.Level}}
PidsLimit={{.Pids}}
Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777
Tmpfs=/run/php:rw,noexec,nosuid,nodev,size=1m,mode=1777
# Same path inside and outside, so the script names the web server sends are right.
# The folder above it is made in memory, as the root is read-only.
Tmpfs={{.TenantRoot}}:rw,noexec,nosuid,nodev,size=64k,mode=0755
Volume={{.Home}}:{{.Home}}:rw,nosuid,nodev
Volume={{.Conf}}:/etc/ultrapanel/php-fpm.conf:ro
Volume={{.IniDir}}:{{.TenantRoot}}/.php-ini:ro
Environment=PHPRC={{.TenantRoot}}/.php-ini
Volume={{.RelayDir}}:/etc/ultrapanel/relay:ro
{{- if .MySQLDir}}
Volume={{.MySQLDir}}:{{.MySQLDir}}:ro
{{- end}}
Volume={{.Run}}/php-fpm:/run/php-fpm:rw,noexec,nosuid,nodev
{{- if .Valkey}}
Volume={{.Run}}/valkey:/run/valkey:rw,noexec,nosuid,nodev
{{- end}}
HealthCmd=test -S /run/php-fpm/php{{.Tag}}.sock
HealthInterval=5m
HealthTimeout=10s
HealthRetries=2
HealthOnFailure=kill

[Service]
ExecStartPre=/usr/bin/rm -f {{.Run}}/php-fpm/php{{.Tag}}.sock
Restart=always
RestartSec=2
RestartSteps=6
RestartMaxDelaySec=60
TimeoutStartSec=120
TasksMax={{.Pids}}
{{- if .MemoryMB}}
MemoryHigh={{.HighMB}}M
MemoryMax={{.MemoryMB}}M
MemorySwapMax=0
{{- end}}
{{- if .CPU}}
CPUQuota={{.CPU}}%
{{- end}}
{{- if .IOPS}}
IOReadIOPSMax=/ {{.IOPS}}
IOWriteIOPSMax=/ {{.IOPS}}
{{- if .IOPSExtra}}
IOReadIOPSMax={{.IOPSExtra}} {{.IOPS}}
IOWriteIOPSMax={{.IOPSExtra}} {{.IOPS}}
{{- end}}
{{- end}}

[Install]
WantedBy=default.target
`))

func confHash(conf []byte) string { return fmt.Sprintf("%x", sha256.Sum256(conf))[:16] }

func iopsExtraPath(tenantRoot string) string {
	clean := path.Clean(strings.TrimSpace(tenantRoot))
	if clean == "" || clean == "." || clean == "/" || !validHostPath(clean) {
		return ""
	}
	return clean
}

// RenderPHPUnit renders the rootless container unit for one tenant and PHP version. conf is
// its RenderPHPConf: the unit names its content, so a changed configuration changes the
// unit and the container is started again.
func (p Paths) RenderPHPUnit(a Account, version string, conf []byte) ([]byte, error) {
	a = a.withDefaults()
	if err := p.checkUnit(a, version); err != nil {
		return nil, err
	}
	level, err := MCSLevel(a.UID)
	if err != nil {
		return nil, err
	}
	pids := 2*a.PHPChildren + 32 // each PHP process may start msmtp to send a mail
	if a.TasksMax > 0 && a.TasksMax < pids {
		pids = a.TasksMax
	}
	var b bytes.Buffer
	err = phpUnitTmpl.Execute(&b, map[string]any{
		"Hash": confHash(conf), "Version": version, "Tag": PHPTag(version), "Account": a.ID, "UID": a.UID,
		"Unit": PHPUnit(version), "Root": strings.ReplaceAll(p.PHPRoot, "{version}", version), "Level": level,
		"TenantRoot": p.TenantRoot, "Home": p.Home(a.UID), "Conf": p.PHPConfFile(a.UID, version), "IniDir": p.PHPINIDir(a.UID, version), "RelayDir": p.RelayTenantDir(a.UID),
		"MySQLDir": p.MySQLSocketDir, "Run": p.TenantRun(a.UID), "Valkey": a.ValkeyMB > 0, "MailHost": a.MailHost,
		"Pids": pids, "IOPS": a.IOPSLimit, "IOPSExtra": iopsExtraPath(p.TenantRoot),
		"MemoryMB": a.MemoryMB, "HighMB": a.MemoryMB * 9 / 10, "CPU": (a.CPUMillicores + 9) / 10,
	})
	return b.Bytes(), err
}

// ── Valkey 9.0.9

// valkeyDisabled are commands no site needs and that could reach out of the cache: changing
// settings, loading code, writing files, copying from elsewhere, stopping the server.
var valkeyDisabled = []string{"CONFIG", "DEBUG", "MODULE", "SAVE", "BGSAVE", "BGREWRITEAOF", "SHUTDOWN", "SLAVEOF", "REPLICAOF", "ACL"}

// ValkeyConfFile is the configuration of one tenant's Valkey instance.
func (p Paths) ValkeyConfFile(uid uint32) string { return path.Join(p.TenantConf(uid), "valkey.conf") }

// RenderValkeyConf renders the account's Valkey 9.0.9 configuration. It is a file and not
// a list of arguments because Quadlet drops everything after an empty one (save "").
func (p Paths) RenderValkeyConf(a Account) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.ValkeyMB == 0 {
		return nil, invalid("valkey is off")
	}
	b := fmt.Appendf(nil, `%s# Object/session cache, reached through its socket only: no TCP port, nothing written to disk.
port 0
unixsocket /run/valkey/valkey.sock
unixsocketperm 660
save ""
appendonly no
maxmemory %dmb
maxmemory-policy allkeys-lru
maxclients 256
timeout 300
daemonize no
logfile ""
`, managed, a.ValkeyMB)
	for _, c := range valkeyDisabled {
		b = fmt.Appendf(b, "rename-command %s \"\"\n", c)
	}
	return b, nil
}

var valkeyUnitTmpl = template.Must(template.New("valkey-unit").Parse(managed + `# Root's: the tenant can't change it. Configuration {{.Hash}}
[Unit]
Description=UltraPanel Valkey 9 for account {{.Account}} (t{{.UID}})
# No limit: a few changed settings in a row must not leave it down. It retries ever slower.
StartLimitIntervalSec=0

[Container]
Rootfs={{.Root}}
ContainerName=` + ValkeyUnit + `-{{.UID}}
Exec=valkey-server /etc/ultrapanel/valkey.conf
UserNS=keep-id
Network=none
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
SecurityLabelType=container_t
SecurityLabelLevel={{.Level}}
PidsLimit=32
Volume={{.Conf}}:/etc/ultrapanel/valkey.conf:ro
Volume={{.Run}}/valkey:/run/valkey:rw,noexec,nosuid,nodev
HealthCmd=valkey-cli -s /run/valkey/valkey.sock ping
HealthInterval=5m
HealthTimeout=10s
HealthRetries=2
HealthOnFailure=kill

[Service]
Restart=always
RestartSec=2
RestartSteps=6
RestartMaxDelaySec=60
TimeoutStartSec=60
TasksMax=32
MemoryHigh={{.HighMB}}M
MemoryMax={{.LimitMB}}M
MemorySwapMax=0
CPUQuota=100%
{{- if .IOPS}}
IOReadIOPSMax=/ {{.IOPS}}
IOWriteIOPSMax=/ {{.IOPS}}
{{- if .IOPSExtra}}
IOReadIOPSMax={{.IOPSExtra}} {{.IOPS}}
IOWriteIOPSMax={{.IOPSExtra}} {{.IOPS}}
{{- end}}
{{- end}}

[Install]
WantedBy=default.target
`))

// RenderWebUnit renders the tenant's rootless Nginx or Apache container unit; conf is its RenderWebMainConf.
var webUnitTmpl = template.Must(template.New("web-unit").Parse(managed + `# Root's: the tenant can't change it. Configuration {{.Hash}}
[Unit]
Description=UltraPanel {{.ServerTitle}} web server for account {{.Account}} (t{{.UID}})
StartLimitIntervalSec=0

[Container]
Rootfs={{.Root}}
ContainerName=` + WebUnit + `-{{.UID}}
Exec={{.Exec}}
UserNS=keep-id
Network=pasta:--no-map-gw
PublishPort=127.0.0.1:{{.Port}}:8080
ReadOnly=true
NoNewPrivileges=true
DropCapability=all
SecurityLabelType=container_t
SecurityLabelLevel={{.Level}}
PidsLimit={{.Pids}}
Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777
Tmpfs=/run/httpd:rw,noexec,nosuid,nodev,size=4m,mode=1777
Tmpfs=/var/log/nginx:rw,noexec,nosuid,nodev,size=16m,mode=1777
Tmpfs=/var/log/httpd:rw,noexec,nosuid,nodev,size=16m,mode=1777
Tmpfs={{.TenantRoot}}:rw,noexec,nosuid,nodev,size=64k,mode=0755
Volume={{.Home}}:{{.Home}}:ro,nosuid,nodev
Volume={{.WebDir}}:/etc/ultrapanel/web:ro
Volume={{.Run}}/php-fpm:{{.Run}}/php-fpm:rw,noexec,nosuid,nodev
HealthCmd=curl -fsSo /dev/null http://127.0.0.1:8080` + HealthPath + `
HealthInterval=5m
HealthTimeout=10s
HealthRetries=2
HealthOnFailure=kill

[Service]
Restart=always
RestartSec=2
RestartSteps=6
RestartMaxDelaySec=60
TimeoutStartSec=90
TasksMax={{.Pids}}
{{- if .MemoryMB}}
MemoryHigh={{.HighMB}}M
MemoryMax={{.MemoryMB}}M
MemorySwapMax=0
{{- end}}
{{- if .CPU}}
CPUQuota={{.CPU}}%
{{- end}}
{{- if .IOPS}}
IOReadIOPSMax=/ {{.IOPS}}
IOWriteIOPSMax=/ {{.IOPS}}
{{- if .IOPSExtra}}
IOReadIOPSMax={{.IOPSExtra}} {{.IOPS}}
IOWriteIOPSMax={{.IOPSExtra}} {{.IOPS}}
{{- end}}
{{- end}}

[Install]
WantedBy=default.target
`))

// RenderWebMainConf renders the master nginx.conf or httpd.conf mounted read-only into the
// tenant's rootless up-web container.
func (p Paths) RenderWebMainConf(a Account, server string) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	switch server {
	case Nginx:
		return []byte(managed + nginxContainerConf), nil
	case Apache:
		return []byte(managed + apacheContainerConf), nil
	default:
		return nil, invalid("web_server %q", server)
	}
}

// RenderWebUnit renders the tenant's rootless Nginx or Apache Podman Quadlet container unit.
func (p Paths) RenderWebUnit(a Account, server string, conf []byte) ([]byte, error) {
	a = a.withDefaults()
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if server != Nginx && server != Apache {
		return nil, invalid("web_server %q", server)
	}
	webRoot := strings.ReplaceAll(p.WebRoot, "{server}", server)
	for _, d := range []string{p.TenantRoot, p.TenantConfDir, p.TenantRunDir, webRoot} {
		if !validHostPath(d) {
			return nil, invalid("path %q in the agent's settings", d)
		}
	}
	level, err := MCSLevel(a.UID)
	if err != nil {
		return nil, err
	}
	execCmd := `/usr/sbin/nginx -c /etc/ultrapanel/web/main.conf -g "daemon off;"`
	title := "Nginx"
	if server == Apache {
		execCmd = `/usr/sbin/httpd -DFOREGROUND -f /etc/ultrapanel/web/main.conf`
		title = "Apache (mpm_event)"
	}
	pids := 128
	if a.TasksMax > 0 && a.TasksMax < pids {
		pids = a.TasksMax
	}
	var b bytes.Buffer
	err = webUnitTmpl.Execute(&b, map[string]any{
		"Hash": confHash(conf), "ServerTitle": title, "Account": a.ID, "UID": a.UID,
		"Root": webRoot, "Exec": execCmd, "Port": TenantWebPort(a.UID), "Level": level,
		"TenantRoot": p.TenantRoot, "Home": p.Home(a.UID), "WebDir": p.TenantWebDir(a.UID),
		"Run":  p.TenantRun(a.UID),
		"Pids": pids, "IOPS": a.IOPSLimit, "IOPSExtra": iopsExtraPath(p.TenantRoot),
		"MemoryMB": a.MemoryMB, "HighMB": a.MemoryMB * 9 / 10,
		"CPU": (a.CPUMillicores + 9) / 10,
	})
	return b.Bytes(), err
}

// RenderTenantSlice renders a systemd cgroups v2 drop-in for user-<uid>.slice enforcing
// unified CPU, RAM, PIDs (TasksMax), and Block IOPS caps across all tenant workloads.
func RenderTenantSlice(a Account, extraPaths ...string) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s[Slice]\n", managed)
	if a.CPUMillicores > 0 {
		fmt.Fprintf(&b, "CPUQuota=%d%%\n", (a.CPUMillicores+9)/10)
	}
	if a.MemoryMB > 0 {
		fmt.Fprintf(&b, "MemoryHigh=%dM\nMemoryMax=%dM\nMemorySwapMax=0\n", a.MemoryMB*9/10, a.MemoryMB)
	}
	if a.TasksMax > 0 {
		fmt.Fprintf(&b, "TasksMax=%d\n", a.TasksMax)
	}
	if a.IOPSLimit > 0 {
		fmt.Fprintf(&b, "IOReadIOPSMax=/ %d\nIOWriteIOPSMax=/ %d\n", a.IOPSLimit, a.IOPSLimit)
		seen := map[string]bool{"/": true}
		for _, ep := range extraPaths {
			if p := iopsExtraPath(ep); p != "" && !seen[p] {
				seen[p] = true
				fmt.Fprintf(&b, "IOReadIOPSMax=%s %d\nIOWriteIOPSMax=%s %d\n", p, a.IOPSLimit, p, a.IOPSLimit)
			}
		}
	}
	return []byte(b.String()), nil
}

// RenderValkeyUnit renders the account's Valkey 9 container unit; conf is its RenderValkeyConf.
func (p Paths) RenderValkeyUnit(a Account, conf []byte) ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.ValkeyMB == 0 {
		return nil, invalid("valkey is off")
	}
	for _, d := range []string{p.ValkeyRoot, p.TenantRunDir, p.TenantConfDir} {
		if !validHostPath(d) {
			return nil, invalid("path %q in the agent's settings", d)
		}
	}
	level, err := MCSLevel(a.UID)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = valkeyUnitTmpl.Execute(&b, map[string]any{
		"Account": a.ID, "UID": a.UID, "Root": p.ValkeyRoot, "Level": level, "Run": p.TenantRun(a.UID),
		"Conf": p.ValkeyConfFile(a.UID), "Hash": confHash(conf),
		"IOPS": a.IOPSLimit, "IOPSExtra": iopsExtraPath(p.TenantRoot),
		// Valkey counts its data; its own bookkeeping and fragmentation come on top.
		"HighMB": a.ValkeyMB*5/4 + 32, "LimitMB": a.ValkeyMB*3/2 + 64,
	})
	return b.Bytes(), err
}
