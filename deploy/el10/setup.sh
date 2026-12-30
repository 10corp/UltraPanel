#!/bin/bash
# Sets up an AlmaLinux/Rocky Linux 10 server as an UltraPanel node. Supports both
# interactive installation and ApisCP-style declarative custom installs via CLI flags
# or an allowlisted vars file (/root/ultrapanel-vars.conf or --vars=FILE).
#
#   ./setup.sh                                           interactive wizard (Default DNS enabled)
#   ./setup.sh --vars=/root/ultrapanel-vars.conf         ApisCP-style declarative custom install
#   ./setup.sh --profile=full_stack --acme-tos           full stack + ACME HTTP-01/DNS-01 ready
#   ./setup.sh --write-vars=/root/ultrapanel-vars.conf   write documented vars file template & exit
#   INSTALL_MAIL=yes INSTALL_DNS=yes ./setup.sh          non-interactive override via environment
#
# Expects panel-api, panel-agent, and the files of deploy/el10 alongside this script.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

PHP_SOURCE=${PHP_SOURCE:-}
PHP_VERSIONS=${PHP_VERSIONS:-"7.4 8.0 8.1 8.2 8.3 8.4 8.5 8.6"}
PERCONA_SOURCE=${PERCONA_SOURCE:-}
NGINX_SOURCE=${NGINX_SOURCE:-}
NGINX_CHANNEL=${NGINX_CHANNEL:-stable}
NODEJS_SOURCE=${NODEJS_SOURCE:-}
NODEJS_VERSIONS=${NODEJS_VERSIONS:-"22 24"}
CADDY_SOURCE=${CADDY_SOURCE:-}
PDNS_SOURCE=${PDNS_SOURCE:-}
RSPAMD_SOURCE=${RSPAMD_SOURCE:-}
TENANT_DEV=${TENANT_DEV:-}
TENANT_IMAGE_SIZE=${TENANT_IMAGE_SIZE:-10G}
PHP_ROOT=/var/lib/ultrapanel/php-fpm
WEB_ROOT=/var/lib/ultrapanel/web
VALKEY_ROOT=/var/lib/ultrapanel/valkey
NODEJS_ROOT=/var/lib/ultrapanel/nodejs
# Valkey 9.0.9 OCI image (BSD-3-Clause). Override with VALKEY_IMAGE=docker.io/valkey/valkey@sha256:... in production.
VALKEY_IMAGE=${VALKEY_IMAGE:-docker.io/valkey/valkey:9.0.9-alpine}
VINYL_CACHE_DIR=/var/lib/vinyl-cache
CORAZA_CRS_VERSION=${CORAZA_CRS_VERSION:-v4.11.0}
SERVICES_ENV=/etc/ultrapanel/setup-services.env
LOCKDOWN_SSH=${LOCKDOWN_SSH:-no}
PANEL_PROFILE=${PANEL_PROFILE:-}
PANEL_HOST=${PANEL_HOST:-}
ADMIN_EMAIL=${ADMIN_EMAIL:-}
ULTRAPANEL_NAMESERVERS=${ULTRAPANEL_NAMESERVERS:-}
DNS_DEFAULT_PROVIDER=${DNS_DEFAULT_PROVIDER:-}
DNS_DEFAULT_CREDS_FILE=${DNS_DEFAULT_CREDS_FILE:-}
DNS_DEFAULT_NAME=${DNS_DEFAULT_NAME:-}
ULTRAPANEL_ACME_ACCEPT_TOS=${ULTRAPANEL_ACME_ACCEPT_TOS:-false}
ULTRAPANEL_ACME_DIRECTORY=${ULTRAPANEL_ACME_DIRECTORY:-}
REPO_BASE_URL_EXPLICIT=${REPO_BASE_URL:+yes}
EXCLUSIVE_REPO_EXPLICIT=${EXCLUSIVE_REPO:+yes}
UPDATE_CHANNEL_EXPLICIT=${UPDATE_CHANNEL:+yes}
AUTO_UPDATE_EXPLICIT=${AUTO_UPDATE_POLICY:+yes}
ULTRAPANEL_RELEASE_PUBKEY_EXPLICIT=${ULTRAPANEL_RELEASE_PUBKEY:+yes}
REPO_BASE_URL=${REPO_BASE_URL:-}
EXCLUSIVE_REPO=${EXCLUSIVE_REPO:-no}
REPO_CLIENT_CERT=${REPO_CLIENT_CERT:-}
REPO_CLIENT_KEY=${REPO_CLIENT_KEY:-}
REPO_CA=${REPO_CA:-}
UPDATE_CHANNEL=${UPDATE_CHANNEL:-stable}
AUTO_UPDATE_POLICY=${AUTO_UPDATE_POLICY:-manual}
ULTRAPANEL_RELEASE_PUBKEY=${ULTRAPANEL_RELEASE_PUBKEY:-}

say() { printf '\n== %s\n' "$*"; }
warn() { printf '\nWARNING: %s\n' "$*" >&2; }
die() { echo "setup: $*" >&2; exit 1; }
label() { semanage fcontext -a -t "$1" "$2" 2>/dev/null || semanage fcontext -m -t "$1" "$2"; }

usage() {
  cat <<'USAGE'
UltraPanel Custom Installer (EL10)

Options:
  --vars=FILE                       Load ApisCP-style declarative installer variables from FILE
                                    (auto-loads /root/ultrapanel-vars.conf when present)
  --write-vars[=FILE]               Print or write ultrapanel-vars.conf template and exit
  --profile=NAME                    Preset stack: full_stack | web_only | mail_only | dns_only
  --hostname=FQDN                   Public hostname for PANEL_HOST & UI TLS URL
  --admin-email=EMAIL               Administrator & ACME notification email
  --web-server=ENGINE               Locked origin web server: nginx | apache
  --php-source=SOURCE               PHP runtime source: repo (default, custom signed repo RPMs) | almalinux10 | openpanel
  --php-versions="VERS"             Space-separated PHP-FPM versions (default: "7.4 8.0 ... 8.6")
  --percona-source=SOURCE           Percona PG 19 / MySQL 9.7 source: direct (default) | repo (REPO_BASE_URL)
  --nginx-source=SOURCE             NGINX rootfs source: direct (default, nginx.org) | repo (REPO_BASE_URL)
  --nginx-channel=CHAN              NGINX.org channel when --nginx-source=direct: stable (default) | mainline
  --nodejs-source=SOURCE            Node.js LTS source: direct (default, NodeSource) | repo (REPO_BASE_URL)
  --nodejs-versions="22 24"         Space-separated Node.js LTS major versions ONLY (22 and/or 24)
  --caddy-source=SOURCE             Caddy + Coraza WAF + CRS v4.11.0 source: direct (default, rolling xcaddy) | repo (ultrapanel-caddy RPM)
  --pdns-source=SOURCE              PowerDNS Auth 5.1 source: direct (default, powerdns-auth-51 repo) | repo (REPO_BASE_URL)
  --rspamd-source=SOURCE            Rspamd source: direct (default, rolling rspamd.com repo) | repo (REPO_BASE_URL)
  --nameservers="NS1,NS2"           Comma-separated authoritative nameservers (ULTRAPANEL_NAMESERVERS)
  --dns-default-provider=ID         Optional default external DNS provider (cloudflare, route53, etc.)
  --dns-default-credentials-file=F  Root-only 0600 JSON/KEY=VALUE credentials file for default DNS provider
  --dns-default-name=LABEL          Display name for seeded external default DNS provider
  --acme-tos                        Accept Let's Encrypt TOS for automatic HTTP-01 & DNS-01 SSL
  --low-memory                      Disable ClamAV & Vinyl RAM cache (recommended on <4 GB VPS)
  --no-panel | --no-web | --no-mysql | --no-mail | --no-dns | --no-vinyl | --no-malware
  --with-mail | --with-dns
  --add-service=NAME                Add/enable a service on an existing node: mail | dns | mysql | vinyl | malware
  --tmux, --background              Run detached in a tmux session (ultrapanel-install) logging to /var/log/ultrapanel/install.log
  --set KEY=VALUE                   Override any allowlisted installer variable
  --repo-base-url=URL               Self-hosted HTTPS RPM/DNF mirror base URL (default: https://repo.10corp.com/el10)
  --exclusive-repo                  Install PHP/DB/security packages strictly from REPO_BASE_URL (fail-closed GPG + repo_gpgcheck=1)
  --repo-client-cert=FILE           Optional TLS client certificate for private repo auth
  --repo-client-key=FILE            Optional TLS client private key for private repo auth
  --repo-ca=FILE                    Optional custom CA bundle for repo TLS verification
  --channel=NAME                    Release update channel: stable (default) | beta (CLI staging only)
  --auto-update=POLICY              Scheduled update policy: manual (default) | security | automatic
  --release-pubkey=KEY              Ed25519 public key (base64/hex) verifying channels.json.sig
  --lockdown-ssh                    Disable root SSH login & password auth (requires sudo/wheel key)
  -h, --help                        Show this help and exit
USAGE
}

is_allowed_var() {
  case "$1" in
    PANEL_PROFILE|PANEL_HOST|ADMIN_EMAIL|INSTALL_PANEL|INSTALL_WEB|WEB_SERVER|PHP_SOURCE|PHP_VERSIONS|\
    PERCONA_SOURCE|NGINX_SOURCE|NGINX_CHANNEL|NODEJS_SOURCE|NODEJS_VERSIONS|CADDY_SOURCE|PDNS_SOURCE|RSPAMD_SOURCE|\
    INSTALL_VINYL|INSTALL_MALWARE|INSTALL_MYSQL|INSTALL_MAIL|INSTALL_DNS|ULTRAPANEL_NAMESERVERS|\
    DNS_DEFAULT_PROVIDER|DNS_DEFAULT_CREDS_FILE|DNS_DEFAULT_NAME|ULTRAPANEL_ACME_ACCEPT_TOS|\
    ULTRAPANEL_ACME_DIRECTORY|ULTRAPANEL_PG_WG_CIDR|TENANT_DEV|TENANT_IMAGE_SIZE|LOCKDOWN_SSH|\
    MYSQL_BIND_ADDRESS|DEV_INSECURE_COOKIES|REPO_BASE_URL|EXCLUSIVE_REPO|REPO_CLIENT_CERT|\
    REPO_CLIENT_KEY|REPO_CA|UPDATE_CHANNEL|AUTO_UPDATE_POLICY|ULTRAPANEL_RELEASE_PUBKEY) return 0 ;;
    *) return 1 ;;
  esac
}

set_installer_var() {
  local k=$1 v=$2
  is_allowed_var "$k" || die "unsupported installer variable '$k'"
  case "$v" in
    *$'\n'*|*$'\r'*) die "installer variable '$k' contains disallowed control characters" ;;
  esac
  printf -v "$k" '%s' "$v"
  case "$k" in
    REPO_BASE_URL) REPO_BASE_URL_EXPLICIT=yes ;;
    EXCLUSIVE_REPO) EXCLUSIVE_REPO_EXPLICIT=yes ;;
    UPDATE_CHANNEL) UPDATE_CHANNEL_EXPLICIT=yes ;;
    AUTO_UPDATE_POLICY) AUTO_UPDATE_EXPLICIT=yes ;;
    ULTRAPANEL_RELEASE_PUBKEY) ULTRAPANEL_RELEASE_PUBKEY_EXPLICIT=yes ;;
  esac
}

load_vars_file() {
  local file=$1 line k v
  [ -r "$file" ] && [ -f "$file" ] || die "vars file is not a readable regular file: $file"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    line="${line#export }"
    [[ "$line" == *=* ]] || die "invalid line in $file: $line"
    k="${line%%=*}"
    v="${line#*=}"
    k="${k%"${k##*[![:space:]]}"}"
    v="${v#"${v%%[![:space:]]*}"}"
    # Strip trailing inline comment for unquoted values.
    if [[ "$v" != \'*\' && "$v" != \"*\" ]]; then
      v="${v%%#*}"
      v="${v%"${v##*[![:space:]]}"}"
    fi
    if [[ "$v" == \"*\" && "$v" == *\" && ${#v} -ge 2 ]]; then
      v="${v:1:${#v}-2}"
    elif [[ "$v" == \'*\' && "$v" == *\' && ${#v} -ge 2 ]]; then
      v="${v:1:${#v}-2}"
    fi
    set_installer_var "$k" "$v"
  done < "$file"
}

VARS_FILE=""
CLI_SETS=()
RUN_TMUX=no
TMUX_ARGS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --tmux|--background) RUN_TMUX=yes; shift ;;
    --add-service=*)
      svc="${1#--add-service=}"
      case "$svc" in
        mail)    CLI_SETS+=("INSTALL_MAIL=yes") ;;
        dns)     CLI_SETS+=("INSTALL_DNS=yes") ;;
        mysql)   CLI_SETS+=("INSTALL_MYSQL=yes") ;;
        vinyl)   CLI_SETS+=("INSTALL_VINYL=yes") ;;
        malware) CLI_SETS+=("INSTALL_MALWARE=yes") ;;
        *) die "unknown --add-service value '$svc' (allowed: mail, dns, mysql, vinyl, malware)" ;;
      esac
      TMUX_ARGS+=("$1"); shift ;;
    --write-vars)
      [ -f ultrapanel-vars.conf.example ] || die "ultrapanel-vars.conf.example is missing"
      cat ultrapanel-vars.conf.example; exit 0 ;;
    --write-vars=*)
      [ -f ultrapanel-vars.conf.example ] || die "ultrapanel-vars.conf.example is missing"
      out="${1#--write-vars=}"
      umask 077; cp -f ultrapanel-vars.conf.example "$out"; chmod 0600 "$out"
      echo "Wrote UltraPanel custom installer vars template to $out"; exit 0 ;;
    --vars=*) VARS_FILE="${1#--vars=}"; TMUX_ARGS+=("$1"); shift ;;
    --vars) [ "${2:-}" != "" ] || die "--vars requires a file path"; VARS_FILE="$2"; TMUX_ARGS+=("$1" "$2"); shift 2 ;;
    --profile=*) CLI_SETS+=("PANEL_PROFILE=${1#--profile=}"); TMUX_ARGS+=("$1"); shift ;;
    --hostname=*) CLI_SETS+=("PANEL_HOST=${1#--hostname=}"); TMUX_ARGS+=("$1"); shift ;;
    --admin-email=*) CLI_SETS+=("ADMIN_EMAIL=${1#--admin-email=}"); TMUX_ARGS+=("$1"); shift ;;
    --web-server=*) CLI_SETS+=("WEB_SERVER=${1#--web-server=}"); TMUX_ARGS+=("$1"); shift ;;
    --php-source=*) CLI_SETS+=("PHP_SOURCE=${1#--php-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --php-versions=*) CLI_SETS+=("PHP_VERSIONS=${1#--php-versions=}"); TMUX_ARGS+=("$1"); shift ;;
    --percona-source=*) CLI_SETS+=("PERCONA_SOURCE=${1#--percona-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --nginx-source=*) CLI_SETS+=("NGINX_SOURCE=${1#--nginx-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --nginx-channel=*) CLI_SETS+=("NGINX_CHANNEL=${1#--nginx-channel=}"); TMUX_ARGS+=("$1"); shift ;;
    --nodejs-source=*) CLI_SETS+=("NODEJS_SOURCE=${1#--nodejs-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --nodejs-versions=*) CLI_SETS+=("NODEJS_VERSIONS=${1#--nodejs-versions=}"); TMUX_ARGS+=("$1"); shift ;;
    --caddy-source=*) CLI_SETS+=("CADDY_SOURCE=${1#--caddy-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --pdns-source=*) CLI_SETS+=("PDNS_SOURCE=${1#--pdns-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --rspamd-source=*) CLI_SETS+=("RSPAMD_SOURCE=${1#--rspamd-source=}"); TMUX_ARGS+=("$1"); shift ;;
    --nameservers=*) CLI_SETS+=("ULTRAPANEL_NAMESERVERS=${1#--nameservers=}"); TMUX_ARGS+=("$1"); shift ;;
    --dns-default-provider=*) CLI_SETS+=("DNS_DEFAULT_PROVIDER=${1#--dns-default-provider=}"); TMUX_ARGS+=("$1"); shift ;;
    --dns-default-credentials-file=*) CLI_SETS+=("DNS_DEFAULT_CREDS_FILE=${1#--dns-default-credentials-file=}"); TMUX_ARGS+=("$1"); shift ;;
    --dns-default-name=*) CLI_SETS+=("DNS_DEFAULT_NAME=${1#--dns-default-name=}"); TMUX_ARGS+=("$1"); shift ;;
    --acme-tos) CLI_SETS+=("ULTRAPANEL_ACME_ACCEPT_TOS=true"); TMUX_ARGS+=("$1"); shift ;;
    --low-memory) CLI_SETS+=("INSTALL_MALWARE=no" "INSTALL_VINYL=no"); TMUX_ARGS+=("$1"); shift ;;
    --no-panel) CLI_SETS+=("INSTALL_PANEL=no"); TMUX_ARGS+=("$1"); shift ;;
    --no-web) CLI_SETS+=("INSTALL_WEB=no"); TMUX_ARGS+=("$1"); shift ;;
    --no-mysql) CLI_SETS+=("INSTALL_MYSQL=no"); TMUX_ARGS+=("$1"); shift ;;
    --no-mail) CLI_SETS+=("INSTALL_MAIL=no"); TMUX_ARGS+=("$1"); shift ;;
    --with-mail) CLI_SETS+=("INSTALL_MAIL=yes"); TMUX_ARGS+=("$1"); shift ;;
    --no-dns) CLI_SETS+=("INSTALL_DNS=no"); TMUX_ARGS+=("$1"); shift ;;
    --with-dns) CLI_SETS+=("INSTALL_DNS=yes"); TMUX_ARGS+=("$1"); shift ;;
    --no-vinyl) CLI_SETS+=("INSTALL_VINYL=no"); TMUX_ARGS+=("$1"); shift ;;
    --no-malware) CLI_SETS+=("INSTALL_MALWARE=no"); TMUX_ARGS+=("$1"); shift ;;
    --repo-base-url=*) CLI_SETS+=("REPO_BASE_URL=${1#--repo-base-url=}"); TMUX_ARGS+=("$1"); shift ;;
    --exclusive-repo)  CLI_SETS+=("EXCLUSIVE_REPO=yes"); TMUX_ARGS+=("$1"); shift ;;
    --repo-client-cert=*) CLI_SETS+=("REPO_CLIENT_CERT=${1#--repo-client-cert=}"); TMUX_ARGS+=("$1"); shift ;;
    --repo-client-key=*)  CLI_SETS+=("REPO_CLIENT_KEY=${1#--repo-client-key=}"); TMUX_ARGS+=("$1"); shift ;;
    --repo-ca=*)          CLI_SETS+=("REPO_CA=${1#--repo-ca=}"); TMUX_ARGS+=("$1"); shift ;;
    --channel=*) CLI_SETS+=("UPDATE_CHANNEL=${1#--channel=}"); TMUX_ARGS+=("$1"); shift ;;
    --auto-update=*) CLI_SETS+=("AUTO_UPDATE_POLICY=${1#--auto-update=}"); TMUX_ARGS+=("$1"); shift ;;
    --release-pubkey=*) CLI_SETS+=("ULTRAPANEL_RELEASE_PUBKEY=${1#--release-pubkey=}"); TMUX_ARGS+=("$1"); shift ;;
    --lockdown-ssh) CLI_SETS+=("LOCKDOWN_SSH=yes"); TMUX_ARGS+=("$1"); shift ;;
    --set)
      [ "${2:-}" != "" ] || die "--set requires KEY=VALUE"
      CLI_SETS+=("$2"); TMUX_ARGS+=("$1" "$2"); shift 2 ;;
    --set=*) CLI_SETS+=("${1#--set=}"); TMUX_ARGS+=("$1"); shift ;;
    *) die "unknown option: $1 (run ./setup.sh --help)" ;;
  esac
done

if [ "$RUN_TMUX" = yes ] && [ "${ULTRAPANEL_IN_TMUX:-0}" != 1 ]; then
  [ "$(id -u)" = 0 ] || die "run as root"
  command -v tmux >/dev/null 2>&1 || dnf -y install tmux
  tmux_session="ultrapanel-install"
  if tmux has-session -t "$tmux_session" 2>/dev/null; then
    die "tmux session '$tmux_session' is already running (attach with: tmux attach -t $tmux_session)"
  fi
  install -d -m 0750 /var/log/ultrapanel
  install_log="/var/log/ultrapanel/install.log"
  self_path="$(readlink -f "$0")"
  cmd="ULTRAPANEL_IN_TMUX=1 bash $(printf '%q' "$self_path")"
  for a in "${TMUX_ARGS[@]}"; do
    cmd="${cmd} $(printf '%q' "$a")"
  done
  tmux new-session -d -s "$tmux_session" "set -o pipefail; ${cmd} 2>&1 | tee -a $(printf '%q' "$install_log"); rc=\${PIPESTATUS[0]}; echo \"[ultrapanel-install] finished with exit code \$rc at \$(date -Is)\" | tee -a $(printf '%q' "$install_log"); exit \$rc"
  say "Started UltraPanel installer in background tmux session: ${tmux_session}"
  say "  Attach live:  tmux attach -t ${tmux_session}"
  say "  Follow log:   tail -f ${install_log}"
  exit 0
fi

if [ -n "$VARS_FILE" ]; then
  load_vars_file "$VARS_FILE"
elif [ -r /root/ultrapanel-vars.conf ] && [ -f /root/ultrapanel-vars.conf ]; then
  say "Loading custom installer variables from /root/ultrapanel-vars.conf"
  load_vars_file /root/ultrapanel-vars.conf
fi

for kv in "${CLI_SETS[@]}"; do
  [[ "$kv" == *=* ]] || die "invalid --set value '$kv' (want KEY=VALUE)"
  set_installer_var "${kv%%=*}" "${kv#*=}"
done

if [ -n "${PANEL_PROFILE:-}" ]; then
  case "$PANEL_PROFILE" in
    full_stack)
      INSTALL_PANEL=${INSTALL_PANEL:-yes}; INSTALL_WEB=${INSTALL_WEB:-yes}
      INSTALL_MYSQL=${INSTALL_MYSQL:-yes}; INSTALL_MAIL=${INSTALL_MAIL:-yes}
      INSTALL_DNS=${INSTALL_DNS:-yes} ;;
    web_only)
      INSTALL_PANEL=${INSTALL_PANEL:-yes}; INSTALL_WEB=${INSTALL_WEB:-yes}
      INSTALL_MYSQL=${INSTALL_MYSQL:-yes}; INSTALL_MAIL=${INSTALL_MAIL:-no}
      INSTALL_DNS=${INSTALL_DNS:-no} ;;
    mail_only)
      INSTALL_PANEL=${INSTALL_PANEL:-yes}; INSTALL_WEB=${INSTALL_WEB:-no}
      INSTALL_MYSQL=${INSTALL_MYSQL:-no}; INSTALL_MAIL=${INSTALL_MAIL:-yes}
      INSTALL_DNS=${INSTALL_DNS:-no} ;;
    dns_only)
      INSTALL_PANEL=${INSTALL_PANEL:-yes}; INSTALL_WEB=${INSTALL_WEB:-no}
      INSTALL_MYSQL=${INSTALL_MYSQL:-no}; INSTALL_MAIL=${INSTALL_MAIL:-no}
      INSTALL_DNS=${INSTALL_DNS:-yes} ;;
    *) die "PANEL_PROFILE must be full_stack, web_only, mail_only, or dns_only (got '$PANEL_PROFILE')" ;;
  esac
fi

PHP_SOURCE="${PHP_SOURCE:-repo}"
case "$PHP_SOURCE" in
  repo|almalinux10|openpanel) ;;
  remi) die "Remi PHP is disabled for security; build custom PHP RPMs with scripts/build-php-rpm.sh and use PHP_SOURCE=repo" ;;
  *)    die "PHP_SOURCE must be repo, almalinux10, or openpanel (got '$PHP_SOURCE')" ;;
esac
if [ "$EXCLUSIVE_REPO" = yes ]; then
  if [ "$PHP_SOURCE" != repo ]; then
    die "--exclusive-repo requires PHP_SOURCE=repo (third-party external PHP sources are blocked)"
  fi
  src_default=repo
else
  src_default=direct
fi
PERCONA_SOURCE="${PERCONA_SOURCE:-$src_default}"
NGINX_SOURCE="${NGINX_SOURCE:-$src_default}"
NODEJS_SOURCE="${NODEJS_SOURCE:-$src_default}"
CADDY_SOURCE="${CADDY_SOURCE:-$src_default}"
PDNS_SOURCE="${PDNS_SOURCE:-$src_default}"
RSPAMD_SOURCE="${RSPAMD_SOURCE:-$src_default}"
for src_var in PERCONA_SOURCE NGINX_SOURCE NODEJS_SOURCE CADDY_SOURCE PDNS_SOURCE RSPAMD_SOURCE; do
  src_val="${!src_var}"
  case "$src_val" in
    direct|repo) ;;
    *) die "$src_var must be direct or repo (got '$src_val')" ;;
  esac
done
case "$NGINX_CHANNEL" in
  stable|mainline) ;;
  *) die "NGINX_CHANNEL must be stable or mainline (got '$NGINX_CHANNEL')" ;;
esac
for nv in $NODEJS_VERSIONS; do
  case "$nv" in
    22|24) ;;
    *) die "NODEJS_VERSIONS supports LTS 22 and 24 only (got '$nv')" ;;
  esac
done
if { [ "$EXCLUSIVE_REPO" = yes ] || [ "$PHP_SOURCE" = repo ] || [ "$PERCONA_SOURCE" = repo ] || [ "$NGINX_SOURCE" = repo ] || [ "$NODEJS_SOURCE" = repo ] || [ "$CADDY_SOURCE" = repo ] || [ "$PDNS_SOURCE" = repo ] || [ "$RSPAMD_SOURCE" = repo ]; } && [ -z "$REPO_BASE_URL" ]; then
  REPO_BASE_URL="https://repo.10corp.com/el10"
fi

derive_default_nameservers() {
  local raw domain
  raw="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | sed 's/[[:space:]]//g; s/\.$//')"
  [ -n "$raw" ] || return 0
  # Ignore localhost / localdomain / IP literals cleanly.
  case "$raw" in
    localhost|localhost.*|*.localdomain|*[!a-z0-9.-]*|*[0-9])
      case "$raw" in
        *.*.*.*) [[ "$raw" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && return 0 ;;
      esac ;;
  esac
  if [[ "$raw" == *.*.* ]]; then
    domain="${raw#*.}"
  elif [[ "$raw" == *.* ]]; then
    domain="$raw"
  else
    return 0
  fi
  if [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
    echo "ns1.${domain},ns2.${domain}"
  fi
}

saved_val() {
  [ -r "$SERVICES_ENV" ] || return 0
  awk -F= -v k="$1" '$1==k{print $2; exit}' "$SERVICES_ENV"
}

norm_yn() {
  case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
    y|yes|1|true|on) echo yes ;;
    n|no|0|false|off) echo no ;;
    *) return 1 ;;
  esac
}

ask_yn() {
  local var=$1 prompt=$2 def=$3 cur saved ans
  cur="${!var:-}"
  if [ -z "$cur" ]; then
    saved="$(saved_val "$var" || true)"
    [ -n "$saved" ] && def="$saved"
    if [ -t 0 ]; then
      if [ "$def" = yes ]; then
        read -r -p "$prompt [Y/n]: " ans || true
      else
        read -r -p "$prompt [y/N]: " ans || true
      fi
      ans=${ans:-$def}
    else
      ans=$def
    fi
  else
    ans=$cur
  fi
  ans="$(norm_yn "$ans")" || die "$var must be yes or no (got '$ans')"
  printf -v "$var" '%s' "$ans"
}

say "Checks & Service Selection"
[ "$(id -u)" = 0 ] || die "run this as root"
. /etc/os-release
[[ " $ID ${ID_LIKE:-} " == *" rhel "* && "$VERSION_ID" == 10* ]] || die "this needs EL10, not $PRETTY_NAME"
ARCH="$(uname -m)"
[ "$ARCH" = x86_64 ] || [ "$ARCH" = aarch64 ] || die "this needs x86_64 or aarch64, not $ARCH"
[ "$(getenforce)" = Enforcing ] || die "SELinux must be enforcing: set SELINUX=enforcing in /etc/selinux/config and reboot"

ask_yn INSTALL_PANEL   "Install UltraPanel Control Plane + Percona PostgreSQL 19 (panel-api)" yes
ask_yn INSTALL_WEB     "Install Web Server Stack (Caddy + Coraza WAF + CrowdSec + Rootless Web + PHP-FPM + Valkey)" yes
if [ "$INSTALL_WEB" = yes ]; then
  # Enforce strict mutually-exclusive web server profile per host: nginx OR apache (never both).
  if [ "${INSTALL_NGINX:-}" = yes ] && [ "${INSTALL_APACHE:-}" = yes ]; then
    die "Mutually exclusive rule: a single host may run EITHER Nginx OR Apache (cannot set INSTALL_NGINX=yes and INSTALL_APACHE=yes together)"
  fi
  if [ -z "${WEB_SERVER:-}" ]; then
    if [ "${INSTALL_APACHE:-}" = yes ]; then
      WEB_SERVER=apache
    elif [ "${INSTALL_NGINX:-}" = yes ]; then
      WEB_SERVER=nginx
    else
      WEB_SERVER="$(saved_val WEB_SERVER || true)"
    fi
  fi
  if [ -z "${WEB_SERVER:-}" ] && [ -t 0 ]; then
    read -r -p "  Locked host web server inside rootless tenant containers [nginx/apache] (default: nginx): " WEB_SERVER || true
  fi
  WEB_SERVER="$(printf '%s' "${WEB_SERVER:-nginx}" | tr '[:upper:]' '[:lower:]')"
  [ "$WEB_SERVER" = nginx ] || [ "$WEB_SERVER" = apache ] || die "WEB_SERVER must be nginx or apache (got '$WEB_SERVER')"
  if [ "$WEB_SERVER" = nginx ]; then
    INSTALL_NGINX=yes; INSTALL_APACHE=no
  else
    INSTALL_NGINX=no; INSTALL_APACHE=yes
  fi
  ask_yn INSTALL_VINYL   "  Install Vinyl Cache 9.1 LTS full-page RAM cache (:6081)" yes
  ask_yn INSTALL_MALWARE "  Install Malware Scanner packages (ClamAV / ImunifyAV hooks)" yes
else
  WEB_SERVER=${WEB_SERVER:-nginx}
  INSTALL_NGINX=no
  INSTALL_APACHE=no
  INSTALL_VINYL=${INSTALL_VINYL:-no}
  INSTALL_MALWARE=${INSTALL_MALWARE:-no}
fi
ask_yn INSTALL_MYSQL   "Install Customer Database Engine (Percona Server for MySQL 9.7 LTS)" yes
ask_yn INSTALL_MAIL    "Install Mail Services (Postfix + Dovecot + Rspamd + Valkey + Roundcube)" no
ask_yn INSTALL_DNS     "Install Default Authoritative DNS Service (PowerDNS PostgreSQL + BIND9 cluster)" yes

if [ -z "$ULTRAPANEL_NAMESERVERS" ]; then
  ULTRAPANEL_NAMESERVERS="$(derive_default_nameservers "${PANEL_HOST:-$(hostname -f 2>/dev/null || hostname || true)}")"
fi

DEFAULT_WEB_SERVER="$WEB_SERVER"
LOCKED_WEB_SERVER="$WEB_SERVER"

[ -f panel-agent ] || die "panel-agent is missing"
[ "$INSTALL_PANEL" != yes ] || { [ -f panel-api ] && [ -f ultrapanel-api.service ]; } || die "panel-api or ultrapanel-api.service is missing"
if [ "$INSTALL_WEB" = yes ]; then
  for f in Containerfile Containerfile.openpanel-php Containerfile.php-repo Containerfile.nodejs-repo Containerfile.web-nginx Containerfile.web-apache Containerfile.valkey Caddyfile \
    vinyl-override.conf check-web.sh selinux/ultrapanel_web.te ultrapanel-agent.service; do
    [ -f "$f" ] || die "$f is missing"
  done
else
  [ -f check-web.sh ] && [ -f ultrapanel-agent.service ] || die "check-web.sh or ultrapanel-agent.service is missing"
fi

if [ ! -e /etc/ultrapanel/.setup ]; then
  for u in httpd nginx caddy vinyld vinyl varnish mariadb mysqld postgresql postgresql-19 docker postfix dovecot rspamd named; do
    ! systemctl is-active --quiet "$u" || die "$u is running here; use an empty server"
  done
  [ "$INSTALL_MYSQL" != yes ] || [ ! -e /var/lib/mysql/ibdata1 ] || die "/var/lib/mysql holds databases; use an empty server"
fi
# Ensure panel / ultrapanel system identities exist even on worker-only nodes before locking /etc/ultrapanel.
getent group panel >/dev/null || groupadd --system panel
getent group ultrapanel >/dev/null || groupadd --system ultrapanel
# Mode 0751 (root:ultrapanel, o+x traverse-only without o+r listing) hides secret filenames while
# still letting rootless tenant Podman (t<uid>), Caddy (certs/), and Postfix/Dovecot (mail/) traverse subdirs.
install -d -m 0751 -o root -g ultrapanel /etc/ultrapanel
install -d -m 0755 /var/lib/ultrapanel
(umask 077; touch /etc/ultrapanel/.setup && chmod 0600 /etc/ultrapanel/.setup)
cat > "$SERVICES_ENV" <<SVCEOF
# Recorded by setup.sh so check-web.sh and subsequent runs know which services are enabled.
INSTALL_PANEL=${INSTALL_PANEL}
INSTALL_WEB=${INSTALL_WEB}
WEB_SERVER=${WEB_SERVER}
LOCKED_WEB_SERVER=${LOCKED_WEB_SERVER}
INSTALL_NGINX=${INSTALL_NGINX}
INSTALL_APACHE=${INSTALL_APACHE}
INSTALL_VINYL=${INSTALL_VINYL}
DEFAULT_WEB_SERVER=${DEFAULT_WEB_SERVER}
INSTALL_MYSQL=${INSTALL_MYSQL}
INSTALL_MAIL=${INSTALL_MAIL}
INSTALL_DNS=${INSTALL_DNS}
INSTALL_MALWARE=${INSTALL_MALWARE}
SVCEOF
chmod 0644 "$SERVICES_ENV"

echo "$PRETTY_NAME ($ARCH), $(nproc) CPUs, $(free -m | awk '/^Mem/{print $2}') MB RAM, SELinux $(getenforce)"
echo "Selected: panel=$INSTALL_PANEL web=$INSTALL_WEB (locked_engine=$WEB_SERVER rootless_up_web=yes vinyl=$INSTALL_VINYL) mysql=$INSTALL_MYSQL mail=$INSTALL_MAIL dns=$INSTALL_DNS malware=$INSTALL_MALWARE"

say "Kernel & NUMA Baseline"
cat > /etc/sysctl.d/99-ultrapanel.conf <<'SYSCTL'
vm.swappiness=1
net.core.somaxconn=65535
SYSCTL
sysctl -p /etc/sysctl.d/99-ultrapanel.conf >/dev/null || true
if [ -w /sys/kernel/mm/transparent_hugepage/enabled ]; then
  echo never > /sys/kernel/mm/transparent_hugepage/enabled || true
fi
if [ -w /sys/kernel/mm/transparent_hugepage/defrag ]; then
  echo never > /sys/kernel/mm/transparent_hugepage/defrag || true
fi
command -v cpupower >/dev/null 2>&1 && cpupower frequency-set -g performance >/dev/null 2>&1 || true

repo_curl_args() {
  REPO_CURL_ARGS=(--proto '=https' --tlsv1.2 -fsSL)
  [ -z "$REPO_CLIENT_CERT" ] || REPO_CURL_ARGS+=(--cert "$REPO_CLIENT_CERT")
  [ -z "$REPO_CLIENT_KEY" ] || REPO_CURL_ARGS+=(--key "$REPO_CLIENT_KEY")
  [ -z "$REPO_CA" ] || REPO_CURL_ARGS+=(--cacert "$REPO_CA")
}

configure_ultrapanel_repo() {
  REPO_BASE_URL="${REPO_BASE_URL%/}"
  [ -n "$REPO_BASE_URL" ] || return 0
  case "$REPO_BASE_URL" in
    https://*|http://127.0.0.1:*|http://[::1]:*) ;;
    *) die "REPO_BASE_URL must use https:// (got '$REPO_BASE_URL')" ;;
  esac
  repo_curl_args

  install -d -m 0755 /etc/pki/rpm-gpg
  if command -v curl >/dev/null 2>&1; then
    if curl "${REPO_CURL_ARGS[@]}" -o /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel "${REPO_BASE_URL}/keys/RPM-GPG-KEY-ultrapanel" 2>/dev/null; then
      chmod 0644 /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel
      rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel 2>/dev/null || true
    else
      rm -f /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel
    fi
    idx_tmp="$(mktemp)"
    if curl "${REPO_CURL_ARGS[@]}" -o "$idx_tmp" "${REPO_BASE_URL}/keys/index.txt" 2>/dev/null; then
      while IFS= read -r kname || [ -n "$kname" ]; do
        kname="${kname%$'\r'}"
        case "$kname" in
          RPM-GPG-KEY-ultrapanel) continue ;;
          RPM-GPG-KEY-*)
            printf '%s' "$kname" | grep -Eq '^RPM-GPG-KEY-[A-Za-z0-9._-]+$' || continue
            if curl "${REPO_CURL_ARGS[@]}" -o "/etc/pki/rpm-gpg/${kname}" "${REPO_BASE_URL}/keys/${kname}" 2>/dev/null; then
              chmod 0644 "/etc/pki/rpm-gpg/${kname}"
              rpm --import "/etc/pki/rpm-gpg/${kname}" 2>/dev/null || true
            fi
            ;;
        esac
      done < "$idx_tmp"
    fi
    rm -f "$idx_tmp"
  fi

  local repo_gpgcheck_val=0 gpg_lines=""
  if [ -f /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel ]; then
    repo_gpgcheck_val=1
    gpg_lines="file:///etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel"
    for kf in /etc/pki/rpm-gpg/RPM-GPG-KEY-*; do
      [ -f "$kf" ] || continue
      [ "$kf" != "/etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel" ] || continue
      grep -q "BEGIN PGP PRIVATE KEY" "$kf" 2>/dev/null && continue
      gpg_lines="${gpg_lines}"$'\n'"       file://${kf}"
    done
  elif [ "$EXCLUSIVE_REPO" = yes ]; then
    die "--exclusive-repo requires signed RPM-GPG-KEY-ultrapanel at ${REPO_BASE_URL}/keys/RPM-GPG-KEY-ultrapanel"
  else
    warn "RPM-GPG-KEY-ultrapanel not found locally; setting repo_gpgcheck=0 in ultrapanel.repo"
    gpg_lines="${REPO_BASE_URL}/keys/RPM-GPG-KEY-ultrapanel"
  fi

  cat > /etc/yum.repos.d/ultrapanel.repo <<REPO
[ultrapanel]
name=UltraPanel EL10 (${UPDATE_CHANNEL})
baseurl=${REPO_BASE_URL}/${UPDATE_CHANNEL}/rpms/
enabled=1
priority=1
gpgcheck=1
repo_gpgcheck=${repo_gpgcheck_val}
gpgkey=${gpg_lines}
sslverify=1
metadata_expire=300
REPO
  [ -z "$REPO_CA" ] || printf 'sslcacert=%s\n' "$REPO_CA" >> /etc/yum.repos.d/ultrapanel.repo
  [ -z "$REPO_CLIENT_CERT" ] || printf 'sslclientcert=%s\n' "$REPO_CLIENT_CERT" >> /etc/yum.repos.d/ultrapanel.repo
  [ -z "$REPO_CLIENT_KEY" ] || printf 'sslclientkey=%s\n' "$REPO_CLIENT_KEY" >> /etc/yum.repos.d/ultrapanel.repo
  chmod 0644 /etc/yum.repos.d/ultrapanel.repo

  if [ "$EXCLUSIVE_REPO" = yes ]; then
    for rf in /etc/yum.repos.d/*.repo; do
      [ -e "$rf" ] || continue
      case "$(basename "$rf")" in
        ultrapanel.repo|almalinux*.repo|rocky*.repo) ;;
        percona*.repo)          [ "$PERCONA_SOURCE" = direct ] || sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
        nginx*.repo)            [ "$NGINX_SOURCE" = direct ] || sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
        nodesource*.repo)       [ "$NODEJS_SOURCE" = direct ] || sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
        powerdns-auth-51*.repo) [ "$PDNS_SOURCE" = direct ] || sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
        rspamd*.repo)           [ "$RSPAMD_SOURCE" = direct ] || sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
        *) sed -i 's/^enabled=.*/enabled=0/' "$rf" ;;
      esac
    done
  fi
}

if [ -n "$REPO_BASE_URL" ] || [ "$EXCLUSIVE_REPO" = yes ]; then
  say "Configuring Signed Self-Hosted Repository (${REPO_BASE_URL})"
  configure_ultrapanel_repo
fi

say "Base & Role Packages"
BASE_PKGS=(dnf-plugins-core wget curl tar rsync jq git xfsprogs \
  policycoreutils-python-utils util-linux nftables firewalld acl checkpolicy logrotate numactl iproute restic)
[ "$EXCLUSIVE_REPO" = yes ] || BASE_PKGS+=(epel-release)
[ "$INSTALL_WEB" != yes ] || BASE_PKGS+=(golang podman systemd-container)
[ "$INSTALL_MALWARE" != yes ] || BASE_PKGS+=(clamav clamd)
dnf -y install "${BASE_PKGS[@]}"

# Percona repositories when Control Panel PG 19 or Customer MySQL 9.7 is selected
if [ "$INSTALL_PANEL" = yes ] || [ "$INSTALL_MYSQL" = yes ]; then
  if [ "$PERCONA_SOURCE" = direct ]; then
    rpm -q percona-release >/dev/null || dnf -y install https://repo.percona.com/yum/percona-release-latest.noarch.rpm
    percona-release enable pmm3-client release || percona-release enable pmm2-client release || true
  fi
  if [ "$INSTALL_MYSQL" = yes ]; then
    if [ "$PERCONA_SOURCE" = direct ]; then
      percona-release enable ps-97-lts release
      percona-release enable pxb-97-lts release || true
    fi
    PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-server-server percona-server-client
    PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-xtrabackup-97 mydumper pmm2-client || true
  fi
  if [ "$INSTALL_PANEL" = yes ]; then
    if [ "$PERCONA_SOURCE" = direct ]; then
      percona-release setup -y ppg19
    fi
    PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-postgresql19-server percona-postgresql19-contrib percona-pgbackrest
    PERCONA_TELEMETRY_DISABLE=1 dnf -y install percona-pg_tde19 percona-pgaudit19 percona-pg_stat_monitor19 || true
  fi
  ! systemctl cat percona-telemetry-agent >/dev/null 2>&1 || systemctl disable --now percona-telemetry-agent
fi

if [ "$INSTALL_WEB" = yes ]; then
  # CrowdSec LAPI + nftables bouncer
  if [ "$EXCLUSIVE_REPO" != yes ] && [ ! -e /etc/yum.repos.d/crowdsec_crowdsec.repo ]; then
    curl -fsSL https://packagecloud.io/install/repositories/crowdsec/crowdsec/script.rpm.sh | bash
  fi
  dnf -y install crowdsec crowdsec-firewall-bouncer-nftables

  if [ "$INSTALL_VINYL" = yes ]; then
    # Vinyl Cache 9.1.1 LTS (vinyld / vinyladm)
    command -v vinyld >/dev/null 2>&1 || dnf -y install vinyl-cache || die "vinyl-cache package is required (vinyld 9.1.1 LTS)"
    grep -q '9\.1' <<<"$(vinyld -V 2>&1)" || die "Vinyl Cache 9.1 LTS is required (got: $(vinyld -V 2>&1))"
  fi

  say "Caddy + Coraza WAF + CrowdSec HTTP Bouncer"
  if [ "$CADDY_SOURCE" = repo ]; then
    dnf -y install ultrapanel-caddy ultrapanel-coraza-crs
    if ! caddy list-modules 2>/dev/null | grep -q 'http.handlers.coraza_waf' || ! caddy list-modules 2>/dev/null | grep -q 'http.handlers.crowdsec'; then
      die "ultrapanel-caddy RPM from ${REPO_BASE_URL} must include http.handlers.coraza_waf and http.handlers.crowdsec"
    fi
    [ -s /etc/caddy/coraza/crs-setup.conf ] || die "ultrapanel-coraza-crs RPM must provide /etc/caddy/coraza/crs-setup.conf"
  else
    if ! caddy list-modules 2>/dev/null | grep -q 'http.handlers.coraza_waf' || ! caddy list-modules 2>/dev/null | grep -q 'http.handlers.crowdsec'; then
      command -v xcaddy >/dev/null 2>&1 || GOBIN=/usr/local/bin go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
      xcaddy build --output /usr/bin/caddy \
        --with github.com/corazawaf/coraza-caddy/v2 \
        --with github.com/hslatman/caddy-crowdsec-bouncer
      chmod 0755 /usr/bin/caddy
    fi
  fi
  getent group caddy >/dev/null || groupadd --system caddy
  getent passwd caddy >/dev/null || useradd --system --gid caddy --home-dir /var/lib/caddy --shell /sbin/nologin caddy
  install -d -m 0750 -o root -g caddy /etc/caddy /etc/caddy/conf.d /etc/caddy/coraza /etc/caddy/ultrapanel /etc/caddy/ultrapanel/sites
  install -d -m 0750 -o caddy -g caddy /var/lib/caddy /var/log/caddy
  install -d -m 0755 /usr/share/coraza-crs/rules
  if [ "$CADDY_SOURCE" = direct ] && [ ! -s /etc/caddy/coraza/crs-setup.conf ]; then
    crs_tmp="$(mktemp -d)"
    curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/${CORAZA_CRS_VERSION}.tar.gz" | tar -xz -C "$crs_tmp" --strip-components=1
    cp -a "$crs_tmp/crs-setup.conf.example" /etc/caddy/coraza/crs-setup.conf
    cp -a "$crs_tmp/rules/"*.conf "$crs_tmp/rules/"*.data /usr/share/coraza-crs/rules/
    rm -rf "$crs_tmp"
  fi
  cat > /etc/systemd/system/caddy.service <<'UNIT'
[Unit]
Description=Caddy Edge Proxy (Coraza WAF + CrowdSec)
After=network-online.target crowdsec.service vinyl.service
Wants=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
EnvironmentFile=-/etc/caddy/caddy.env
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/etc/caddy /var/lib/caddy /var/log/caddy

[Install]
WantedBy=multi-user.target
UNIT

  say "Tenant volume (XFS with project quotas)"
  if ! mountpoint -q /srv/tenants; then
    if [ -n "$TENANT_DEV" ]; then
      [ -b "$TENANT_DEV" ] || die "$TENANT_DEV is not a disk"
      [ -z "$(wipefs -n "$TENANT_DEV")" ] && [ "$(lsblk -no NAME "$TENANT_DEV" | wc -l)" = 1 ] ||
        die "$TENANT_DEV isn't empty; nothing was changed on it"
      mkfs.xfs "$TENANT_DEV"
      src="UUID=$(blkid -s UUID -o value "$TENANT_DEV")" opts=prjquota,nodev,nosuid
    else
      src=/var/lib/ultrapanel/tenants.img opts=loop,prjquota,nodev,nosuid
      [ -e "$src" ] || { truncate -s "$TENANT_IMAGE_SIZE" "$src.new"; mkfs.xfs -q "$src.new"; mv "$src.new" "$src"; }
    fi
    install -d -m 0711 /srv/tenants
    grep -q ' /srv/tenants ' /etc/fstab || echo "$src /srv/tenants xfs $opts 0 0" >> /etc/fstab
    systemctl daemon-reload
    mount /srv/tenants
    chmod 0711 /srv/tenants && chown root:root /srv/tenants
  fi
  [ "$(xfs_quota -x -c 'state -p' /srv/tenants | grep -c 'Enforcement: ON')" -ge 1 ] || die "project quotas are off on /srv/tenants"
fi

if [ "$INSTALL_MYSQL" = yes ]; then
  say "Percona Server for MySQL 9.7.4-4 LTS (Customer Databases)"
  if [ ! -d /var/lib/mysql/mysql ]; then
    [ -e /etc/my.cnf.before-ultrapanel ] || cp -a /etc/my.cnf /etc/my.cnf.before-ultrapanel 2>/dev/null || true
    total_mem_gb="$(free -g | awk '/^Mem/{print $2}')"
    numa_nodes="$(numactl --hardware 2>/dev/null | awk '/^available:/{print $2}' || echo 1)"
    buf_pool="512M"
    if [ "$numa_nodes" -ge 2 ] && [ "$total_mem_gb" -ge 192 ]; then
      buf_pool="96G"
    elif [ "$total_mem_gb" -ge 16 ]; then
      buf_pool="$((total_mem_gb / 4))G"
    fi
    cat > /etc/my.cnf <<CNF
[mysqld]
datadir=/var/lib/mysql
socket=/run/mysqld/mysqld.sock
pid-file=/var/lib/mysql/mysqld.pid
log-error=/var/log/mysqld.log
bind-address=${MYSQL_BIND_ADDRESS:-127.0.0.1}
mysqlx=OFF
local_infile=0
authentication_policy=caching_sha2_password,,
log_bin_trust_function_creators=ON
innodb_buffer_pool_size=${buf_pool}
innodb_flush_method=O_DIRECT

[client]
socket=/run/mysqld/mysqld.sock
CNF
    install -o mysql -g mysql -m 0640 /dev/null /var/log/mysqld.log
    install -d -m 0750 -o mysql -g mysql /etc/percona-server-keyring
    (
      umask 077
      cat > /etc/percona-server-keyring/component_keyring_encrypted_file.cnf <<KEYCFG
{"path": "/etc/percona-server-keyring/keyring.dat", "read_only": false, "password": "$(head -c 24 /dev/urandom | base64)"}
KEYCFG
    )
    chmod 0600 /etc/percona-server-keyring/component_keyring_encrypted_file.cnf
    chown mysql:mysql /etc/percona-server-keyring/component_keyring_encrypted_file.cnf
    mysqld --initialize-insecure --user=mysql
    restorecon -R /var/lib/mysql /var/log/mysqld.log /etc/percona-server-keyring
  fi
  if [ "$(numactl --hardware 2>/dev/null | awk '/^available:/{print $2}' || echo 1)" -ge 2 ]; then
    install -d -m 0755 /etc/systemd/system/mysqld.service.d
    cat > /etc/systemd/system/mysqld.service.d/numa.conf <<'NUMA'
[Service]
ExecStart=
ExecStart=/usr/bin/numactl --cpunodebind=0 --membind=0 /usr/sbin/mysqld $MYSQLD_OPTS
NUMA
  fi
  echo 'd /run/mysqld 0750 mysql mysql -' > /etc/tmpfiles.d/ultrapanel-mysql.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/ultrapanel-mysql.conf
  systemctl daemon-reload
  systemctl enable --now mysqld
  [ -n "$(mysql -u root -Ne "SELECT 1 FROM information_schema.plugins WHERE plugin_name = 'auth_socket'")" ] ||
    mysql -u root -e "INSTALL PLUGIN auth_socket SONAME 'auth_socket.so'"
  mysql -u root <<'SQL'
ALTER USER root@localhost IDENTIFIED WITH auth_socket;
CREATE USER IF NOT EXISTS ultrapanel_agent@localhost IDENTIFIED WITH auth_socket AS 'root';
GRANT ALL ON *.* TO ultrapanel_agent@localhost WITH GRANT OPTION;
INSTALL COMPONENT 'file://component_percona_keyring_encrypted_file';
INSTALL COMPONENT 'file://component_audit_log_filter';
SET GLOBAL audit_log_filter.format = 'JSONL';
SQL
  echo 'd /run/mysqld 0755 mysql mysql -' > /etc/tmpfiles.d/ultrapanel-mysql.conf
  chmod 0755 /run/mysqld
fi

if [ "$INSTALL_PANEL" = yes ]; then
  say "Percona Distribution for PostgreSQL 19.0.1 (Control Panel ONLY, Unix-Socket Isolated)"
  getent group panel >/dev/null || groupadd --system panel
  getent group ultrapanel >/dev/null || groupadd --system ultrapanel
  id ultrapanel >/dev/null 2>&1 || useradd --system -g ultrapanel -G panel --home-dir /var/lib/ultrapanel-api --shell /sbin/nologin ultrapanel
  usermod -aG panel ultrapanel

  echo 'd /run/panel-pg 0750 postgres panel -' > /etc/tmpfiles.d/panel-pg.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/panel-pg.conf

  PGDATA=/var/lib/pgsql/19/data
  if [ ! -e "${PGDATA}/PG_VERSION" ]; then
    /usr/pgsql-19/bin/postgresql-19-setup initdb
  fi
  pg_listen=""
  if [ -n "${ULTRAPANEL_PG_WG_CIDR:-}" ]; then
    [[ "$ULTRAPANEL_PG_WG_CIDR" =~ ^[0-9a-fA-F:.]+/[0-9]{1,3}$ ]] || die "invalid ULTRAPANEL_PG_WG_CIDR: $ULTRAPANEL_PG_WG_CIDR"
    [ -z "${ULTRAPANEL_PG_LISTEN:-}" ] || pg_listen="$ULTRAPANEL_PG_LISTEN"
  fi
  cat > "${PGDATA}/conf.d/ultrapanel.conf" <<PGCNF
listen_addresses = '${pg_listen}'
unix_socket_directories = '/run/panel-pg'
unix_socket_group = 'panel'
unix_socket_permissions = 0770
password_encryption = 'scram-sha-256'
ssl_min_protocol_version = 'TLSv1.2'
log_connections = on
log_disconnections = on
shared_preload_libraries = 'pg_stat_monitor'
PGCNF
  preload="pg_stat_monitor"
  [ ! -f /usr/pgsql-19/lib/pg_tde.so ] || preload="pg_tde,${preload}"
  if [ -f /usr/pgsql-19/lib/pgaudit.so ]; then
    preload="${preload},pgaudit"
    echo "pgaudit.log = 'ddl,role'" >> "${PGDATA}/conf.d/ultrapanel.conf"
  fi
  sed -i "s/^shared_preload_libraries = .*/shared_preload_libraries = '${preload}'/" "${PGDATA}/conf.d/ultrapanel.conf"
  grep -q 'conf.d' "${PGDATA}/postgresql.conf" || echo "include_dir = 'conf.d'" >> "${PGDATA}/postgresql.conf"

  cat > "${PGDATA}/pg_hba.conf" <<'HBA'
# Local Unix socket access only by default (listen_addresses = ''): postgres peer, split panel roles scram-sha-256.
local   all             postgres                                peer
local   ultrapanel      panel_migrator                          scram-sha-256
local   ultrapanel      panel_app                               scram-sha-256
local   ultrapanel      panel_readonly                          scram-sha-256
# Multi-node WireGuard DB access (set ULTRAPANEL_PG_WG_CIDR + ULTRAPANEL_PG_LISTEN + ssl=on + 0600 server.key):
# hostssl ultrapanel    panel_migrator  10.200.0.0/24           scram-sha-256
# hostssl ultrapanel    panel_app       10.200.0.0/24           scram-sha-256
# hostssl ultrapanel    panel_readonly  10.200.0.0/24           scram-sha-256
HBA
  if [ -n "${ULTRAPANEL_PG_WG_CIDR:-}" ]; then
    printf 'hostssl ultrapanel      panel_migrator  %-23s scram-sha-256\n' "$ULTRAPANEL_PG_WG_CIDR" >> "${PGDATA}/pg_hba.conf"
    printf 'hostssl ultrapanel      panel_app       %-23s scram-sha-256\n' "$ULTRAPANEL_PG_WG_CIDR" >> "${PGDATA}/pg_hba.conf"
    printf 'hostssl ultrapanel      panel_readonly  %-23s scram-sha-256\n' "$ULTRAPANEL_PG_WG_CIDR" >> "${PGDATA}/pg_hba.conf"
  fi
  cat >> "${PGDATA}/pg_hba.conf" <<'HBA_DENY'
# Fail-closed catch-all deny rules (must remain last):
local   all             all                                     reject
host    all             all             0.0.0.0/0               reject
host    all             all             ::/0                    reject
HBA_DENY
  chown postgres:postgres "${PGDATA}/conf.d/ultrapanel.conf" "${PGDATA}/pg_hba.conf"
  chmod 0640 "${PGDATA}/conf.d/ultrapanel.conf" "${PGDATA}/pg_hba.conf"
  restorecon -R "${PGDATA}" /run/panel-pg
  systemctl enable --now postgresql-19
  systemctl reload postgresql-19 || true

  pg() { runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d postgres -tAc "$1"; }
  pg_gen_pass() {
    local f="$1"
    if [ ! -s "$f" ]; then
      ( umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$f" )
    fi
    chown root:root "$f"
    chmod 0600 "$f"
    cat "$f"
  }
  PG_MIGRATOR_PASS="$(pg_gen_pass /etc/ultrapanel/.pgpass.migrator.gen)"
  PG_APP_PASS="$(pg_gen_pass /etc/ultrapanel/.pgpass.app.gen)"
  PG_READONLY_PASS="$(pg_gen_pass /etc/ultrapanel/.pgpass.readonly.gen)"

  ensure_pg_role() {
    local role="$1" pass="$2" flags="$3"
    if [ -z "$(pg "SELECT 1 FROM pg_roles WHERE rolname = '${role}'")" ]; then
      printf "BEGIN;\nDO \$\$ BEGIN IF EXISTS (SELECT 1 FROM pg_settings WHERE name = 'pgaudit.log') THEN EXECUTE 'SET LOCAL pgaudit.log = ''none'''; END IF; END \$\$;\nCREATE ROLE %s LOGIN %s PASSWORD '%s';\nCOMMIT;\n" \
        "$role" "$flags" "${pass//\'/\'\'}" |
        runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d postgres
    else
      printf "BEGIN;\nDO \$\$ BEGIN IF EXISTS (SELECT 1 FROM pg_settings WHERE name = 'pgaudit.log') THEN EXECUTE 'SET LOCAL pgaudit.log = ''none'''; END IF; END \$\$;\nALTER ROLE %s WITH LOGIN %s PASSWORD '%s';\nCOMMIT;\n" \
        "$role" "$flags" "${pass//\'/\'\'}" |
        runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d postgres
    fi
  }
  ensure_pg_role panel_migrator "$PG_MIGRATOR_PASS" "NOSUPERUSER NOCREATEDB NOCREATEROLE"
  ensure_pg_role panel_app "$PG_APP_PASS" "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
  ensure_pg_role panel_readonly "$PG_READONLY_PASS" "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"

  if [ -z "$(pg "SELECT 1 FROM pg_database WHERE datname = 'ultrapanel'")" ]; then
    pg "CREATE DATABASE ultrapanel OWNER panel_migrator"
  else
    runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d postgres -c "ALTER DATABASE ultrapanel OWNER TO panel_migrator;"
  fi
  runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d ultrapanel <<'SQL'
REVOKE ALL ON DATABASE ultrapanel FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO panel_migrator;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ultrapanel') THEN
    EXECUTE 'REASSIGN OWNED BY ultrapanel TO panel_migrator';
    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ultrapanel';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ultrapanel';
    EXECUTE 'REVOKE ALL ON SCHEMA public FROM ultrapanel';
    EXECUTE 'REVOKE ALL ON DATABASE ultrapanel FROM ultrapanel';
    EXECUTE 'ALTER ROLE ultrapanel NOLOGIN';
  END IF;
END $$;
SQL
  runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d ultrapanel -c "CREATE EXTENSION IF NOT EXISTS pg_stat_monitor;" || true
  [ ! -f /usr/pgsql-19/lib/pg_tde.so ] || runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d ultrapanel -c "CREATE EXTENSION IF NOT EXISTS pg_tde;" || true
  [ ! -f /usr/pgsql-19/lib/pgaudit.so ] || runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d ultrapanel -c "CREATE EXTENSION IF NOT EXISTS pgaudit;" || true
fi

if [ "$INSTALL_WEB" = yes ]; then
  say "PHP-FPM & Valkey 9.0.9 Rootless Container Images"
  export_image() {
    local c
    rm -rf "$2.new"; install -d -m 0755 "$2.new"
    c="$(podman create "$1" true)"
    podman export "$c" | tar -xp --numeric-owner -C "$2.new"
    podman rm "$c" >/dev/null
    rm -rf "$2.new"/run/*
    mv "$2.new" "$2"
  }
  PODMAN_REPO_VOLS=()
  if [ -f /etc/yum.repos.d/ultrapanel.repo ]; then
    PODMAN_REPO_VOLS=(-v /etc/yum.repos.d/ultrapanel.repo:/etc/yum.repos.d/ultrapanel.repo:ro -v /etc/pki/rpm-gpg:/etc/pki/rpm-gpg:ro)
  fi
  try_pull_repo_image() {
    local tar_name=$1 local_tag=$2 dest_dir=$3
    [ "$EXCLUSIVE_REPO" = yes ] && [ -n "$REPO_BASE_URL" ] || return 1
    repo_curl_args
    local img_tmp loaded
    img_tmp="$(mktemp -d)"
    if curl "${REPO_CURL_ARGS[@]}" -o "${img_tmp}/${tar_name}" "${REPO_BASE_URL}/${UPDATE_CHANNEL}/images/${tar_name}" 2>/dev/null && \
       curl "${REPO_CURL_ARGS[@]}" -o "${img_tmp}/${tar_name}.sha512" "${REPO_BASE_URL}/${UPDATE_CHANNEL}/images/${tar_name}.sha512" 2>/dev/null && \
       (cd "$img_tmp" && sha512sum -c "${tar_name}.sha512" >/dev/null); then
      loaded="$(podman load -i "${img_tmp}/${tar_name}" | awk '/Loaded image/{print $NF}' | tail -n 1)"
      if [ -n "$loaded" ]; then
        [ "$loaded" = "$local_tag" ] || podman tag "$loaded" "$local_tag"
        export_image "$local_tag" "$dest_dir"
        rm -rf "$img_tmp"
        return 0
      fi
    fi
    rm -rf "$img_tmp"
    return 1
  }
  install -d -m 0755 "$WEB_ROOT" "$PHP_ROOT" "$VALKEY_ROOT" "$NODEJS_ROOT"
  # Build ONLY the host-locked web server rootfs container image (nginx OR apache).
  if [ ! -e "$WEB_ROOT/$WEB_SERVER" ]; then
    if ! try_pull_repo_image "localhost_ultrapanel_web-${WEB_SERVER}_latest.tar.gz" "localhost/ultrapanel/web-$WEB_SERVER:latest" "$WEB_ROOT/$WEB_SERVER"; then
      if [ "$WEB_SERVER" = "nginx" ]; then
        nginx_ex="no"; [ "$NGINX_SOURCE" = repo ] && nginx_ex="yes"
        podman build "${PODMAN_REPO_VOLS[@]}" \
          --build-arg NGINX_SOURCE="$NGINX_SOURCE" \
          --build-arg NGINX_CHANNEL="$NGINX_CHANNEL" \
          --build-arg EXCLUSIVE_REPO="$nginx_ex" \
          -t "localhost/ultrapanel/web-nginx:latest" -f Containerfile.web-nginx .
      else
        podman build "${PODMAN_REPO_VOLS[@]}" -t "localhost/ultrapanel/web-$WEB_SERVER:latest" -f "Containerfile.web-$WEB_SERVER" .
      fi
      export_image "localhost/ultrapanel/web-$WEB_SERVER:latest" "$WEB_ROOT/$WEB_SERVER"
    fi
  fi
  for v in $PHP_VERSIONS; do
    [ ! -e "$PHP_ROOT/$v" ] || continue
    tag="${v//./}"
    if try_pull_repo_image "localhost_ultrapanel_php-fpm_${v}.tar.gz" "localhost/ultrapanel/php-fpm:$v" "$PHP_ROOT/$v"; then
      continue
    fi
    if [ "$PHP_SOURCE" = "repo" ]; then
      podman build "${PODMAN_REPO_VOLS[@]}" --build-arg TAG="$tag" --build-arg EXCLUSIVE_REPO=yes -t "localhost/ultrapanel/php-fpm:$v" -f Containerfile.php-repo .
    elif [ "$PHP_SOURCE" = "openpanel" ]; then
      podman build --build-arg VERSION="$v" -t "localhost/ultrapanel/php-fpm:$v" -f Containerfile.openpanel-php .
    elif [ "$PHP_SOURCE" = "almalinux10" ] && [ "$v" = "8.4" ]; then
      podman build "${PODMAN_REPO_VOLS[@]}" --build-arg TAG="$tag" -t "localhost/ultrapanel/php-fpm:$v" -f Containerfile .
    else
      die "PHP version $v is not available from PHP_SOURCE='$PHP_SOURCE' (build custom PHP RPMs via scripts/build-php-rpm.sh and set PHP_SOURCE=repo)"
    fi
    export_image "localhost/ultrapanel/php-fpm:$v" "$PHP_ROOT/$v"
  done
  for nv in $NODEJS_VERSIONS; do
    [ ! -e "$NODEJS_ROOT/$nv" ] || continue
    if try_pull_repo_image "localhost_ultrapanel_nodejs_${nv}.tar.gz" "localhost/ultrapanel/nodejs:$nv" "$NODEJS_ROOT/$nv"; then
      continue
    fi
    node_ex="no"; [ "$NODEJS_SOURCE" = repo ] && node_ex="yes"
    podman build "${PODMAN_REPO_VOLS[@]}" \
      --build-arg NODE_MAJOR="$nv" \
      --build-arg NODEJS_SOURCE="$NODEJS_SOURCE" \
      --build-arg EXCLUSIVE_REPO="$node_ex" \
      -t "localhost/ultrapanel/nodejs:$nv" -f Containerfile.nodejs-repo .
    export_image "localhost/ultrapanel/nodejs:$nv" "$NODEJS_ROOT/$nv"
  done

  say "Isolated Chrooted SFTP & Malware Quarantine Vault"
  getent group up-sftp >/dev/null || groupadd --system up-sftp
  install -d -m 0711 -o root -g root /srv/tenants
  install -d -m 0755 -o root -g root /etc/ultrapanel/sftp /etc/ultrapanel/sftp/keys /run/ultrapanel /run/ultrapanel/pma
  install -d -m 0700 -o root -g root /var/lib/ultrapanel/quarantine /var/lib/ultrapanel/tmp /var/backups/webconfig
  install -d -m 0755 -o root -g root /etc/ultrapanel/yara /var/lib/clamav-extra
  if [ -f yara/webshells.yar ]; then
    install -m 0644 -o root -g root yara/webshells.yar /etc/ultrapanel/yara/webshells.yar
  fi
  if [ "$INSTALL_MALWARE" = yes ]; then
    dnf -y install yara || say "yara package not found in enabled repos; install EPEL or YARA manually for hybrid scanning"
  fi
  restorecon -R /var/backups/webconfig /var/lib/ultrapanel/tmp /etc/ultrapanel/tenants /etc/ultrapanel/yara /var/lib/clamav-extra 2>/dev/null || true
  install -d -m 0755 /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/50-ultrapanel-sftp.conf <<'SFTPCONF'
Match Group up-sftp
    ChrootDirectory /srv/tenants
    ForceCommand internal-sftp -d /%u
    AuthorizedKeysFile /etc/ultrapanel/sftp/keys/%u
    PasswordAuthentication no
    PermitTTY no
    AllowTcpForwarding no
    AllowAgentForwarding no
    PermitTunnel no
    X11Forwarding no
SFTPCONF
  sshd -t
  systemctl reload sshd || systemctl restart sshd || true
  restorecon -R /etc/ultrapanel/sftp /etc/ssh/sshd_config.d/50-ultrapanel-sftp.conf /var/lib/ultrapanel/quarantine || true

  valkey_tag="$(printf '%s' "$VALKEY_IMAGE" | tr '/:@' '___' | cut -c1-24)"
  if [ ! -e "$VALKEY_ROOT/$valkey_tag" ]; then
    if ! try_pull_repo_image "localhost_ultrapanel_valkey_${valkey_tag}.tar.gz" "localhost/ultrapanel/valkey:$valkey_tag" "$VALKEY_ROOT/$valkey_tag"; then
      podman build --build-arg IMAGE="$VALKEY_IMAGE" -t "localhost/ultrapanel/valkey:$valkey_tag" -f Containerfile.valkey .
      export_image "localhost/ultrapanel/valkey:$valkey_tag" "$VALKEY_ROOT/$valkey_tag"
    fi
  fi
  ln -sfn "$valkey_tag" "$VALKEY_ROOT/current"

  say "SELinux Labels & Policy"
  label httpd_exec_t '/usr/bin/caddy'
  label httpd_config_t '/etc/caddy(/.*)?'
  label httpd_log_t '/var/log/caddy(/.*)?'
  label httpd_log_t '/var/log/ultrapanel/web(/.*)?'
  label container_file_t '/srv/tenants(/.*)?'
  label container_file_t '/run/tenants(/.*)?'
  label container_file_t '/etc/ultrapanel/relay(/.*)?'
  label container_ro_file_t '/etc/ultrapanel/tenants(/.*)?'
  label container_ro_file_t "$WEB_ROOT(/.*)?"
  label container_ro_file_t "$PHP_ROOT(/.*)?"
  label container_ro_file_t "$VALKEY_ROOT(/.*)?"
  label container_ro_file_t "$NODEJS_ROOT(/.*)?"
  install -d -m 0711 -o root -g root /etc/ultrapanel/relay /etc/ultrapanel/tenants
  install -d -m 0755 /var/log/ultrapanel /run/tenants
  install -d -m 0750 /var/log/ultrapanel/web
  restorecon -R /usr/bin/caddy /etc/caddy /var/log/caddy /srv/tenants /run/tenants /etc/ultrapanel /var/log/ultrapanel "$WEB_ROOT" "$PHP_ROOT" "$VALKEY_ROOT" "$NODEJS_ROOT"

  m="$(mktemp -d)"
  checkmodule -M -m -o "$m/ultrapanel_web.mod" selinux/ultrapanel_web.te
  semodule_package -o "$m/ultrapanel_web.pp" -m "$m/ultrapanel_web.mod"
  semodule -i "$m/ultrapanel_web.pp"
  rm -rf "$m"

  port() { semanage port -a -t "$1" -p tcp "$2" 2>/dev/null || semanage port -m -t "$1" -p tcp "$2"; }
  port ultrapanel_origin_port_t 10000-29999
  port ultrapanel_cache_port_t 6081
  port ultrapanel_cache_port_t 6082
  port ultrapanel_cache_port_t 6083
  for p in 2082 2083 2086 2087 2095 2096 8090; do
    port ultrapanel_panel_port_t "$p"
  done
  [ "$(getenforce)" = Enforcing ] || die "SELinux isn't enforcing any more"
fi

say "UltraPanel Control Plane & Agent"
install -d -m 0755 /usr/local/share/ultrapanel/el10
install -m 0644 Containerfile Containerfile.openpanel-php Containerfile.php-repo Containerfile.nodejs-repo Containerfile.web-nginx Containerfile.web-apache Containerfile.valkey /usr/local/share/ultrapanel/el10/
! systemctl is-active -q ultrapanel-agent || systemctl stop ultrapanel-agent
[ "$INSTALL_PANEL" != yes ] || ! systemctl is-active -q ultrapanel-api || systemctl stop ultrapanel-api

REL_VER="$(./panel-agent version 2>/dev/null | tr -d '[:space:]' || true)"
case "$REL_VER" in
  "" | *[!A-Za-z0-9._-]* | .* ) REL_VER="0.2.0-dev" ;;
esac
case "$UPDATE_CHANNEL" in
  stable|beta) ;;
  *) die "UPDATE_CHANNEL must be stable or beta (got '$UPDATE_CHANNEL')" ;;
esac
case "$AUTO_UPDATE_POLICY" in
  manual|security|automatic) ;;
  *) die "AUTO_UPDATE_POLICY must be manual, security, or automatic (got '$AUTO_UPDATE_POLICY')" ;;
esac
OPT_ROOT=/opt/ultrapanel
REL_DIR="${OPT_ROOT}/releases/${REL_VER}"
install -d -m 0755 -o root -g root "$OPT_ROOT" "${OPT_ROOT}/releases" "$REL_DIR" "${REL_DIR}/bin" "${REL_DIR}/deploy/el10"
install -d -m 0750 -o root -g ultrapanel /var/log/ultrapanel

install_release_bin() {
  local src="$1" name="${2:-$1}"
  [ -f "$src" ] || return 0
  install -m 0755 -o root -g root "$src" "${REL_DIR}/bin/${name}"
}
cp -a . "${REL_DIR}/deploy/el10/" 2>/dev/null || true
link_sbin() {
  local name="$1" tmp
  [ -x "${OPT_ROOT}/current/bin/${name}" ] || return 0
  tmp="$(mktemp -u "/usr/sbin/.${name}.tmp-XXXXXX")"
  ln -s "${OPT_ROOT}/current/bin/${name}" "$tmp"
  mv -Tf "$tmp" "/usr/sbin/${name}"
  restorecon "/usr/sbin/${name}" || true
}

label bin_t '/opt/ultrapanel/releases/[^/]+/bin(/.*)?'
install_release_bin panel-agent
install_release_bin ultracli
if [ "$INSTALL_PANEL" = yes ]; then
  install_release_bin panel-api
  install_release_bin pkgacct
  install_release_bin restorepkg
fi

cur_tmp="$(mktemp -u "${OPT_ROOT}/.current.tmp-XXXXXX")"
ln -s "releases/${REL_VER}" "$cur_tmp"
mv -Tf "$cur_tmp" "${OPT_ROOT}/current"
restorecon -RF "$OPT_ROOT"

link_sbin panel-agent
link_sbin ultracli
if [ "$INSTALL_PANEL" = yes ]; then
  link_sbin panel-api
  link_sbin pkgacct
  link_sbin restorepkg
fi

install -m 0755 check-web.sh /usr/sbin/ultrapanel-check-web
install -m 0644 ultrapanel-agent.service /etc/systemd/system/
if [ -f ultrapanel-upcp.service ] && [ -f ultrapanel-upcp.timer ]; then
  install -m 0644 ultrapanel-upcp.service ultrapanel-upcp.timer /etc/systemd/system/
  restorecon /etc/systemd/system/ultrapanel-upcp.service /etc/systemd/system/ultrapanel-upcp.timer
fi
if [ "$INSTALL_PANEL" = yes ]; then
  install -m 0644 ultrapanel-api.service /etc/systemd/system/
  restorecon /etc/systemd/system/ultrapanel-api.service
  (
    umask 077
    cat > /etc/ultrapanel/migrator.env <<ENV
ULTRAPANEL_MIGRATOR_DSN='host=/run/panel-pg user=panel_migrator password=${PG_MIGRATOR_PASS} dbname=ultrapanel'
ENV
    cat > /etc/ultrapanel/readonly.env <<ENV
ULTRAPANEL_READONLY_DSN='host=/run/panel-pg user=panel_readonly password=${PG_READONLY_PASS} dbname=ultrapanel'
ENV
  )
  chown root:root /etc/ultrapanel/migrator.env /etc/ultrapanel/readonly.env
  chmod 0600 /etc/ultrapanel/migrator.env /etc/ultrapanel/readonly.env

  upsert_env() {
    local file=$1 key=$2 val=$3
    [ -n "$val" ] || return 0
    if grep -q "^${key}=" "$file" 2>/dev/null; then
      awk -v k="$key" -v v="$val" 'index($0, k "=") == 1 { print k "=" v; next } { print }' "$file" > "${file}.tmp" && mv -f "${file}.tmp" "$file"
    else
      printf '%s=%s\n' "$key" "$val" >> "$file"
    fi
  }
  APP_PG_DSN="host=/run/panel-pg user=panel_app password=${PG_APP_PASS} dbname=ultrapanel"
  if [ ! -e /etc/ultrapanel/api.env ]; then
    (
      umask 077
      cat > /etc/ultrapanel/api.env <<ENV
ULTRAPANEL_API_LISTEN=127.0.0.1:8090
ULTRAPANEL_PG_DSN='${APP_PG_DSN}'
ULTRAPANEL_AUTO_MIGRATE=false
ULTRAPANEL_CA_DIR=/var/lib/ultrapanel-api/ca
ULTRAPANEL_KEK_FILE=/var/lib/ultrapanel-api/kek
ULTRAPANEL_API_STATE_DIR=/var/lib/ultrapanel-api
ULTRAPANEL_UI_URL=https://${PANEL_HOST:-$(hostname -f 2>/dev/null || echo localhost)}:2087
ULTRAPANEL_COOKIE_SECURE=${DEV_INSECURE_COOKIES:+false}
ULTRAPANEL_DEFAULT_WEB_SERVER=${DEFAULT_WEB_SERVER}
ULTRAPANEL_LOCKED_WEB_SERVER=${LOCKED_WEB_SERVER}
ENV
      sed -i 's/^ULTRAPANEL_COOKIE_SECURE=$/ULTRAPANEL_COOKIE_SECURE=true/' /etc/ultrapanel/api.env
    )
  else
    (
      umask 077
      awk -v dsn="ULTRAPANEL_PG_DSN='${APP_PG_DSN}'" '
        /^ULTRAPANEL_PG_DSN=/ { print dsn; seen_dsn=1; next }
        /^ULTRAPANEL_AUTO_MIGRATE=/ { print "ULTRAPANEL_AUTO_MIGRATE=false"; seen_mig=1; next }
        { print }
        END {
          if (!seen_dsn) print dsn
          if (!seen_mig) print "ULTRAPANEL_AUTO_MIGRATE=false"
        }
      ' /etc/ultrapanel/api.env > /etc/ultrapanel/api.env.tmp && mv -f /etc/ultrapanel/api.env.tmp /etc/ultrapanel/api.env
    )
    grep -q '^ULTRAPANEL_API_STATE_DIR=' /etc/ultrapanel/api.env || echo "ULTRAPANEL_API_STATE_DIR=/var/lib/ultrapanel-api" >> /etc/ultrapanel/api.env
    grep -q '^ULTRAPANEL_DEFAULT_WEB_SERVER=' /etc/ultrapanel/api.env || echo "ULTRAPANEL_DEFAULT_WEB_SERVER=${DEFAULT_WEB_SERVER}" >> /etc/ultrapanel/api.env
    grep -q '^ULTRAPANEL_LOCKED_WEB_SERVER=' /etc/ultrapanel/api.env || echo "ULTRAPANEL_LOCKED_WEB_SERVER=${LOCKED_WEB_SERVER}" >> /etc/ultrapanel/api.env
  fi
  (
    umask 077
    [ -z "$ULTRAPANEL_NAMESERVERS" ] || grep -q '^ULTRAPANEL_NAMESERVERS=' /etc/ultrapanel/api.env || printf 'ULTRAPANEL_NAMESERVERS=%s\n' "$ULTRAPANEL_NAMESERVERS" >> /etc/ultrapanel/api.env
    [ -z "$ADMIN_EMAIL" ] || upsert_env /etc/ultrapanel/api.env ULTRAPANEL_ACME_EMAIL "$ADMIN_EMAIL"
    [ -z "$ULTRAPANEL_ACME_DIRECTORY" ] || upsert_env /etc/ultrapanel/api.env ULTRAPANEL_ACME_DIRECTORY "$ULTRAPANEL_ACME_DIRECTORY"
    [ "$ULTRAPANEL_ACME_ACCEPT_TOS" != true ] || upsert_env /etc/ultrapanel/api.env ULTRAPANEL_ACME_ACCEPT_TOS true
  )
  chown root:ultrapanel /etc/ultrapanel/api.env
  chmod 0640 /etc/ultrapanel/api.env
  restorecon /etc/ultrapanel/migrator.env /etc/ultrapanel/readonly.env /etc/ultrapanel/api.env

  [ -x /usr/sbin/ultracli ] || die "/usr/sbin/ultracli missing; cannot apply panel_migrator database migrations"
  /usr/sbin/ultracli migrate -env /etc/ultrapanel/migrator.env
  if [ -n "$PANEL_PROFILE" ]; then
    /usr/sbin/ultracli server-profile set -env /etc/ultrapanel/migrator.env -profile "$PANEL_PROFILE" >/dev/null
  fi
  runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d ultrapanel <<'SQL'
REVOKE ALL ON DATABASE ultrapanel FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE ultrapanel TO panel_app, panel_readonly;
GRANT USAGE ON SCHEMA public TO panel_app, panel_readonly;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO panel_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO panel_app;
REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM panel_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO panel_readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE panel_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO panel_app;
ALTER DEFAULT PRIVILEGES FOR ROLE panel_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO panel_app;
ALTER DEFAULT PRIVILEGES FOR ROLE panel_migrator IN SCHEMA public
  GRANT SELECT ON TABLES TO panel_readonly;
SQL
fi
restorecon /usr/sbin/ultrapanel-check-web /etc/systemd/system/ultrapanel-agent.service

install -d -m 0700 -o root -g root /etc/ultrapanel/agent
if [ -e /etc/ultrapanel/agent/node.key ]; then
  chown root:root /etc/ultrapanel/agent/node.key
  chmod 0600 /etc/ultrapanel/agent/node.key
fi
if [ ! -e /etc/ultrapanel/agent.env ]; then
  agent_listen=":7443"
  [ "$INSTALL_PANEL" != yes ] || agent_listen="unix:///run/ultrapanel-agent/agent.sock"
  (
    umask 077
    cat > /etc/ultrapanel/agent.env <<ENV
ULTRAPANEL_AGENT_LISTEN=${agent_listen}
ULTRAPANEL_MYSQL_SOCKET=/run/mysqld/mysqld.sock
ULTRAPANEL_WEB_SERVER=${WEB_SERVER}
ULTRAPANEL_WEB_ROOT=${WEB_ROOT}/{server}
ULTRAPANEL_VALKEY_ROOT=${VALKEY_ROOT}/current
# Real ACME certificates: uncomment to accept Let's Encrypt subscriber agreement.
#ULTRAPANEL_ACME_ACCEPT_TOS=true
ENV
    if [ "$ULTRAPANEL_ACME_ACCEPT_TOS" = true ]; then
      sed -i 's/^#ULTRAPANEL_ACME_ACCEPT_TOS=true$/ULTRAPANEL_ACME_ACCEPT_TOS=true/' /etc/ultrapanel/agent.env
      [ -z "$ADMIN_EMAIL" ] || printf 'ULTRAPANEL_ACME_EMAIL=%s\n' "$ADMIN_EMAIL" >> /etc/ultrapanel/agent.env
    fi
  )
fi
chown root:root /etc/ultrapanel/agent.env
chmod 0600 /etc/ultrapanel/agent.env

if [ -f /etc/ultrapanel/update-channel.env ]; then
  existing_ch="" existing_auto="" existing_base="" existing_excl="" existing_pub="" existing_res=""
  while IFS='=' read -r ek ev; do
    case "$ek" in
      \#*|"") continue ;;
      ULTRAPANEL_UPDATE_CHANNEL) existing_ch="$ev" ;;
      ULTRAPANEL_AUTO_UPDATE) existing_auto="$ev" ;;
      ULTRAPANEL_REPO_BASE_URL) existing_base="$ev" ;;
      ULTRAPANEL_EXCLUSIVE_REPO) existing_excl="$ev" ;;
      ULTRAPANEL_RELEASE_PUBKEY) existing_pub="$ev" ;;
      ULTRAPANEL_LAST_UPDATE_RESULT) existing_res="$ev" ;;
    esac
  done < /etc/ultrapanel/update-channel.env
  [ "${UPDATE_CHANNEL_EXPLICIT:-}" = yes ] || [ -z "$existing_ch" ] || UPDATE_CHANNEL="$existing_ch"
  [ "${AUTO_UPDATE_EXPLICIT:-}" = yes ] || [ -z "$existing_auto" ] || AUTO_UPDATE_POLICY="$existing_auto"
  [ "${REPO_BASE_URL_EXPLICIT:-}" = yes ] || [ -z "$existing_base" ] || REPO_BASE_URL="$existing_base"
  [ "${EXCLUSIVE_REPO_EXPLICIT:-}" = yes ] || [ -z "$existing_excl" ] || EXCLUSIVE_REPO="$existing_excl"
  [ "${ULTRAPANEL_RELEASE_PUBKEY_EXPLICIT:-}" = yes ] || [ -z "$existing_pub" ] || ULTRAPANEL_RELEASE_PUBKEY="$existing_pub"
else
  existing_res=""
fi
REPO_BASE_URL="${REPO_BASE_URL%/}"
if [ -n "$REPO_BASE_URL" ]; then
  case "$REPO_BASE_URL" in
    https://*|http://127.0.0.1:*|http://[::1]:*) ;;
    *) die "REPO_BASE_URL must use https:// (got '$REPO_BASE_URL')" ;;
  esac
fi
if [ ! -e /etc/ultrapanel/update-channel.env ] || [ "${REPO_BASE_URL_EXPLICIT:-}" = yes ] || [ "${EXCLUSIVE_REPO_EXPLICIT:-}" = yes ] || [ "${UPDATE_CHANNEL_EXPLICIT:-}" = yes ] || [ "${AUTO_UPDATE_EXPLICIT:-}" = yes ] || [ "${ULTRAPANEL_RELEASE_PUBKEY_EXPLICIT:-}" = yes ]; then
  (
    umask 027
    cat > /etc/ultrapanel/update-channel.env <<CHENV
# Managed by UltraPanel installer / ultracli update channel.
ULTRAPANEL_UPDATE_CHANNEL=${UPDATE_CHANNEL}
ULTRAPANEL_AUTO_UPDATE=${AUTO_UPDATE_POLICY}
ULTRAPANEL_REPO_BASE_URL=${REPO_BASE_URL:-https://repo.10corp.com/el10}
ULTRAPANEL_EXCLUSIVE_REPO=${EXCLUSIVE_REPO}
CHENV
    [ -z "$ULTRAPANEL_RELEASE_PUBKEY" ] || printf 'ULTRAPANEL_RELEASE_PUBKEY=%s\n' "$ULTRAPANEL_RELEASE_PUBKEY" >> /etc/ultrapanel/update-channel.env
    [ -z "${existing_res:-}" ] || printf 'ULTRAPANEL_LAST_UPDATE_RESULT=%s\n' "$existing_res" >> /etc/ultrapanel/update-channel.env
  )
  chown root:ultrapanel /etc/ultrapanel/update-channel.env
  chmod 0640 /etc/ultrapanel/update-channel.env
fi
[ -z "$REPO_BASE_URL" ] || configure_ultrapanel_repo
if [ ! -e /var/lib/ultrapanel/update-state.json ]; then
  printf '{"version":"%s","updated_at":"%s"}\n' "$REL_VER" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /var/lib/ultrapanel/update-state.json
  chmod 0600 /var/lib/ultrapanel/update-state.json
fi

install -d -m 0755 -o root -g root /etc/systemd/system/user@.service.d
cat > /etc/systemd/system/user@.service.d/delegate.conf <<'DELEGATE'
# Allow rootless Podman Quadlets under user@<uid>.service to enforce all cgroups v2 controllers.
[Service]
Delegate=cpu cpuset io memory pids
DELEGATE
chmod 0644 /etc/systemd/system/user@.service.d/delegate.conf
restorecon -R /etc/systemd/system/user@.service.d 2>/dev/null || true

systemctl daemon-reload
systemctl enable ultrapanel-agent
if systemctl cat ultrapanel-upcp.timer >/dev/null 2>&1; then
  if [ "$AUTO_UPDATE_POLICY" = manual ]; then
    systemctl disable --now ultrapanel-upcp.timer >/dev/null 2>&1 || true
  else
    systemctl enable --now ultrapanel-upcp.timer
  fi
fi
if [ "$INSTALL_PANEL" = yes ]; then
  systemctl enable ultrapanel-api
  systemctl restart ultrapanel-api
fi

own() {
  [ ! -e "$2" ] || [ -e "$2.before-ultrapanel" ] || cp -a "$2" "$2.before-ultrapanel"
  install -m 0644 "$1" "$2"; restorecon "$2"
}

if [ "$INSTALL_WEB" = yes ]; then
  say "Web Stack (Caddy + Coraza WAF + CrowdSec + Rootless ${WEB_SERVER} + Vinyl Cache)"
  own Caddyfile /etc/caddy/Caddyfile
  if [ "$INSTALL_PANEL" = yes ]; then
    cat > /etc/caddy/conf.d/panel.caddy <<'PANELCADDY'
# Client Panel (HTTP 2082 -> HTTPS 2083)
:2082 {
	redir https://{host}:2083{uri} 301
}

:2083 {
	tls internal
	@root path /
	redir @root /my 302
	reverse_proxy 127.0.0.1:8090 {
		header_up X-Real-IP {remote_host}
		header_up X-Forwarded-For {remote_host}
		header_up X-Forwarded-Proto {scheme}
	}
}

# Admin & Reseller Panel (HTTP 2086 -> HTTPS 2087)
:2086 {
	redir https://{host}:2087{uri} 301
}

:2087 {
	tls internal
	reverse_proxy 127.0.0.1:8090 {
		header_up X-Real-IP {remote_host}
		header_up X-Forwarded-For {remote_host}
		header_up X-Forwarded-Proto {scheme}
	}
}
PANELCADDY
    chmod 0644 /etc/caddy/conf.d/panel.caddy
  else
    rm -f /etc/caddy/conf.d/panel.caddy
  fi
  if [ "$INSTALL_MAIL" = yes ]; then
    cat > /etc/caddy/conf.d/webmail.caddy <<'WEBMAILCADDY'
# Webmail / Roundcube (HTTP 2095 -> HTTPS 2096)
:2095 {
	redir https://{host}:2096{uri} 301
}

:2096 {
	tls internal
	root * /usr/share/roundcubemail
	php_fastcgi unix//run/php-fpm/www.sock
	file_server
}
WEBMAILCADDY
    chmod 0644 /etc/caddy/conf.d/webmail.caddy
  else
    rm -f /etc/caddy/conf.d/webmail.caddy
  fi

  if [ "$INSTALL_VINYL" = yes ]; then
    install -d -m 0755 "$VINYL_CACHE_DIR"
    grep -q " $VINYL_CACHE_DIR " /etc/fstab || echo "tmpfs $VINYL_CACHE_DIR tmpfs defaults,noatime,size=256M 0 0" >> /etc/fstab
    systemctl daemon-reload
    mountpoint -q "$VINYL_CACHE_DIR" || mount "$VINYL_CACHE_DIR"
    install -D -m 0644 vinyl-override.conf /etc/systemd/system/vinyl.service.d/ultrapanel.conf
    install -d -m 0755 /etc/vinyl
    [ -e /etc/ultrapanel/vinyl.env ] ||
      awk '/^MemTotal/{m=int($2/1024/8); if(m<256)m=256; if(m>24576)m=24576; print "VINYL_MEMORY=" m "m"}' /proc/meminfo > /etc/ultrapanel/vinyl.env
    [ -s /etc/vinyl/secret ] || (umask 077; head -c 32 /dev/urandom | base64 > /etc/vinyl/secret)
    chmod 0600 /etc/vinyl/secret
  fi

  systemctl enable --now crowdsec
  if [ ! -s /etc/caddy/caddy.env ]; then
    cscli bouncers delete caddy-bouncer >/dev/null 2>&1 || true
    bouncer_key="$(cscli bouncers add caddy-bouncer -o raw)"
    umask 077
    echo "CROWDSEC_BOUNCER_KEY=${bouncer_key}" > /etc/caddy/caddy.env
    chown root:caddy /etc/caddy/caddy.env
    chmod 0640 /etc/caddy/caddy.env
  fi
  systemctl enable --now crowdsec-firewall-bouncer

  panel-agent init-web
  chown -R root:caddy /etc/caddy/ultrapanel
  restorecon -R /etc/caddy /etc/ultrapanel /var/lib/ultrapanel/suspended
  [ "$INSTALL_VINYL" != yes ] || restorecon -R /etc/vinyl /etc/systemd/system/vinyl.service.d
  systemctl daemon-reload

  [ "$INSTALL_VINYL" != yes ] || vinyld -C -f /etc/vinyl/default.vcl >/dev/null 2>&1 || vinyld -C -f /etc/vinyl/default.vcl
  caddy validate --config /etc/caddy/Caddyfile

  [ "$INSTALL_VINYL" != yes ] || { systemctl enable vinyl; systemctl restart vinyl; }
  systemctl enable caddy
  systemctl reload-or-restart caddy
fi

if [ "$INSTALL_MAIL" = yes ]; then
  say "Mail Stack (Postfix + Dovecot + Pigeonhole Sieve + Rspamd + Valkey + Roundcube)"
  if [ "$RSPAMD_SOURCE" = direct ] && ! rpm -q rspamd >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 https://rspamd.com/rpm-stable/centos-10/rspamd.repo -o /etc/yum.repos.d/rspamd.repo
    grep -q '^gpgcheck=1' /etc/yum.repos.d/rspamd.repo || sed -i 's/^gpgcheck=.*/gpgcheck=1/' /etc/yum.repos.d/rspamd.repo
    grep -q '^gpgcheck=1' /etc/yum.repos.d/rspamd.repo || die "rspamd.repo must enforce gpgcheck=1"
  elif [ "$RSPAMD_SOURCE" = repo ] && [ -e /etc/yum.repos.d/rspamd.repo ]; then
    sed -i 's/^enabled=.*/enabled=0/' /etc/yum.repos.d/rspamd.repo
  fi
  MEM_MB="$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
  MAIL_PKGS=(postfix postfix-pcre dovecot dovecot-pigeonhole rspamd valkey)
  ENABLE_CLAMAV=no
  if [ "${INSTALL_CLAMAV:-auto}" = yes ] || { [ "${INSTALL_CLAMAV:-auto}" = auto ] && [ "$MEM_MB" -ge 4096 ]; }; then
    MAIL_PKGS+=(clamav clamd clamav-update)
    ENABLE_CLAMAV=yes
  else
    say "Skipping ClamAV daemon (${MEM_MB} MB RAM < 4096 MB; set INSTALL_CLAMAV=yes to force)"
  fi
  dnf -y install "${MAIL_PKGS[@]}"
  dnf -y install roundcubemail php-fpm php-pdo php-intl php-mbstring || true

  getent group vmail >/dev/null || groupadd --system vmail
  getent passwd vmail >/dev/null || useradd --system --gid vmail --home-dir /var/vmail --shell /sbin/nologin vmail
  install -d -m 0750 -o vmail -g vmail /var/vmail
  getent group roundcube >/dev/null || groupadd --system roundcube
  getent passwd roundcube >/dev/null || useradd --system --gid roundcube --home-dir /var/lib/roundcube --shell /sbin/nologin roundcube
  install -d -m 0750 -o roundcube -g roundcube /var/lib/snappymail
  install -d -m 0755 /etc/dovecot/sieve /usr/libexec/ultrapanel-sieve
  usermod -aG valkey _rspamd 2>/dev/null || true
  usermod -aG clamscan _rspamd 2>/dev/null || true

  postconf -e \
    'virtual_mailbox_domains = lmdb:/etc/ultrapanel/mail/domains' \
    'virtual_mailbox_maps = lmdb:/etc/ultrapanel/mail/mailboxes' \
    'virtual_alias_maps = lmdb:/etc/ultrapanel/mail/aliases' \
    'virtual_transport = lmtp:unix:private/dovecot-lmtp' \
    'smtpd_sasl_type = dovecot' \
    'smtpd_sasl_path = private/auth' \
    'smtpd_sender_login_maps = lmdb:/etc/ultrapanel/mail/senders' \
    'smtpd_milters = inet:127.0.0.1:11332' \
    'non_smtpd_milters = $smtpd_milters' \
    'milter_default_action = tempfail' \
    'milter_protocol = 6' \
    'milter_mail_macros = i {mail_addr} {client_addr} {client_name} {auth_authen}' \
    'header_checks = pcre:/etc/postfix/ultrapanel_inbound_headers.pcre' \
    'smtp_header_checks = pcre:/etc/postfix/ultrapanel_egress_headers.pcre' \
    'smtp_tls_security_level = may' \
    'smtp_tls_loglevel = 1' \
    'smtp_tls_CAfile = /etc/pki/tls/certs/ca-bundle.crt'
  # Always remove port 25 (smtp/inet) and 26 (26/inet) listeners.
  postconf -MX smtp/inet || true
  postconf -MX 26/inet || true
  postconf -M outbound_cleanup/unix="outbound_cleanup unix n - n - 0 cleanup -o header_checks=pcre:/etc/postfix/ultrapanel_outbound_headers.pcre"
  postconf -M pickup/unix="pickup unix n - n 60 1 pickup -o cleanup_service_name=outbound_cleanup"
  postconf -M submission/inet="submission inet n - n - - smtpd -o syslog_name=postfix/submission -o cleanup_service_name=outbound_cleanup -o smtpd_tls_security_level=encrypt -o smtpd_sasl_auth_enable=yes -o smtpd_sender_restrictions=reject_sender_login_mismatch,permit_sasl_authenticated,reject"
  postconf -M submissions/inet="submissions inet n - n - - smtpd -o syslog_name=postfix/submissions -o cleanup_service_name=outbound_cleanup -o smtpd_tls_wrappermode=yes -o smtpd_sasl_auth_enable=yes -o smtpd_sender_restrictions=reject_sender_login_mismatch,permit_sasl_authenticated,reject"

  cat > /etc/dovecot/conf.d/99-ultrapanel.conf <<'DOVECOT'
protocols = imap pop3 lmtp sieve
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
service pop3-login {
  inet_listener pop3 {
    port = 110
  }
  inet_listener pop3s {
    port = 995
    ssl = yes
  }
}
mail_location = maildir:/var/vmail/%d/%n
mail_plugins = $mail_plugins quota
protocol lmtp {
  mail_plugins = $mail_plugins quota sieve
}
passdb {
  driver = passwd-file
  args = scheme=ARGON2ID /etc/ultrapanel/mail/masters
  master = yes
  result_success = continue
}
passdb {
  driver = passwd-file
  args = scheme=ARGON2ID username_format=%u /etc/ultrapanel/mail/passwd
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/ultrapanel/mail/passwd
  default_fields = uid=vmail gid=vmail home=/var/vmail/%d/%n
}
plugin {
  quota = maildir:User quota
  sieve = file:/var/vmail/%d/%n/sieve;active=/var/vmail/%d/%n/.dovecot.sieve
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    user = postfix
    group = postfix
    mode = 0600
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    user = postfix
    group = postfix
    mode = 0660
  }
}
ssl = required
ssl_min_protocol = TLSv1.2
ssl_prefer_server_ciphers = yes
DOVECOT

  install -d -m 0755 /var/lib/ultrapanel/agent /run/ultrapanel/webmail
  panel-agent init-mail
  restorecon -R /etc/ultrapanel/mail /var/vmail /var/lib/rspamd /etc/dovecot /etc/postfix /usr/libexec/ultrapanel-sieve /var/lib/snappymail || true
  systemctl enable --now valkey rspamd dovecot postfix
  if [ "$ENABLE_CLAMAV" = yes ]; then
    ! systemctl cat clamav-freshclam >/dev/null 2>&1 || systemctl enable --now clamav-freshclam || true
    ! systemctl cat clamd@scan >/dev/null 2>&1 || systemctl enable --now clamd@scan || true
  fi
  ! systemctl cat php-fpm >/dev/null 2>&1 || systemctl enable --now php-fpm
fi

if [ "$INSTALL_DNS" = yes ]; then
  say "Authoritative DNS Service (PowerDNS 5.1 PostgreSQL gpgsql + REST API)"
  if [ "$PDNS_SOURCE" = direct ]; then
    rpm --import https://repo.powerdns.com/FD380FBB-pub.asc
    curl -fsSL --proto '=https' --tlsv1.2 https://repo.powerdns.com/repo-files/el-auth-51.repo -o /etc/yum.repos.d/powerdns-auth-51.repo
    grep -q '^gpgcheck=1' /etc/yum.repos.d/powerdns-auth-51.repo || sed -i 's/^gpgcheck=.*/gpgcheck=1/' /etc/yum.repos.d/powerdns-auth-51.repo
    grep -q '^gpgcheck=1' /etc/yum.repos.d/powerdns-auth-51.repo || die "powerdns-auth-51.repo must enforce gpgcheck=1"
    chmod 0644 /etc/yum.repos.d/powerdns-auth-51.repo
  elif [ -e /etc/yum.repos.d/powerdns-auth-51.repo ]; then
    sed -i 's/^enabled=.*/enabled=0/' /etc/yum.repos.d/powerdns-auth-51.repo
  fi
  dnf -y install 'pdns >= 5.1' 'pdns-backend-postgresql >= 5.1' bind-utils
  rpm -q --qf '%{VERSION}\n' pdns | grep -qE '^5\.1\.' ||
    die "PowerDNS Auth 5.1 from powerdns-auth-51 / ${REPO_BASE_URL} is required (avoid default OS DNS packages)"

  install -d -m 0750 -o root -g pdns /etc/pdns
  PDNS_API_KEY_FILE=/etc/ultrapanel/.pdns.api_key
  PDNS_PG_PASS_FILE=/etc/ultrapanel/.pdns.pgpass
  if [ ! -s "$PDNS_API_KEY_FILE" ]; then
    umask 077
    head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$PDNS_API_KEY_FILE"
  fi
  if [ ! -s "$PDNS_PG_PASS_FILE" ]; then
    umask 077
    head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$PDNS_PG_PASS_FILE"
  fi
  PDNS_API_KEY="$(cat "$PDNS_API_KEY_FILE")"
  PDNS_PG_PASS="$(cat "$PDNS_PG_PASS_FILE")"

  if [ -S /run/panel-pg/.s.PGSQL.5432 ]; then
    runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname = 'pdns'" | grep -q 1 ||
      printf "BEGIN;\nDO \$\$ BEGIN IF EXISTS (SELECT 1 FROM pg_settings WHERE name = 'pgaudit.log') THEN EXECUTE 'SET LOCAL pgaudit.log = ''none'''; END IF; END \$\$;\nCREATE ROLE pdns LOGIN PASSWORD '%s';\nCOMMIT;\n" "${PDNS_PG_PASS//\'/\'\'}" |
        runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -v ON_ERROR_STOP=1 -d postgres
    runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'pdns'" | grep -q 1 ||
      runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d postgres -c "CREATE DATABASE pdns OWNER pdns"
    pdns_schema="/usr/share/doc/pdns-backend-postgresql/schema.pgsql.sql"
    [ -f "$pdns_schema" ] || pdns_schema="$(rpm -ql pdns-backend-postgresql 2>/dev/null | grep 'schema\.pgsql\.sql$' | head -n1 || true)"
    if [ -n "$pdns_schema" ] && [ -f "$pdns_schema" ]; then
      runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d pdns -tAc "SELECT to_regclass('public.domains')" | grep -q domains ||
        runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d pdns -f "$pdns_schema"
      runuser -u postgres -- /usr/pgsql-19/bin/psql -h /run/panel-pg -X -d pdns -c "ALTER TABLE domains OWNER TO pdns; ALTER TABLE records OWNER TO pdns; ALTER TABLE supermasters OWNER TO pdns; ALTER TABLE comments OWNER TO pdns; ALTER TABLE domainmetadata OWNER TO pdns; ALTER TABLE cryptokeys OWNER TO pdns; ALTER TABLE tsigkeys OWNER TO pdns;" || true
    fi
    if ! grep -qE '^local[[:space:]]+pdns[[:space:]]+pdns[[:space:]]+' "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf"; then
      awk '
        !done && /^local[[:space:]]+all[[:space:]]+all[[:space:]]+reject/ {
          print "local   pdns            pdns                                    scram-sha-256"
          done = 1
        }
        { print }
        END {
          if (!done) print "local   pdns            pdns                                    scram-sha-256"
        }
      ' "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf" > "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf.tmp" &&
        chown postgres:postgres "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf.tmp" &&
        chmod 0640 "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf.tmp" &&
        mv -f "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf.tmp" "${PGDATA:-/var/lib/pgsql/19/data}/pg_hba.conf"
    fi
    usermod -aG panel pdns 2>/dev/null || true
    systemctl reload postgresql-19 || true
  fi

  cat > /etc/pdns/pdns.conf <<PDNSCNF
# Managed by UltraPanel setup. Isolated pdns database & role; REST API localhost-only.
launch=gpgsql
gpgsql-host=/run/panel-pg
gpgsql-dbname=pdns
gpgsql-user=pdns
gpgsql-password=${PDNS_PG_PASS}
gpgsql-dnssec=yes

primary=yes
default-ttl=3600
local-address=0.0.0.0, ::
local-port=53
api=yes
api-key=${PDNS_API_KEY}
webserver=yes
webserver-address=127.0.0.1
webserver-port=8089
webserver-allow-from=127.0.0.1/32
PDNSCNF
  chown root:pdns /etc/pdns/pdns.conf
  chmod 0640 /etc/pdns/pdns.conf
  restorecon -R /etc/pdns || true
  systemctl enable --now pdns
fi

if [ -e /etc/ultrapanel/agent/node.key ]; then
  systemctl restart ultrapanel-agent
  if [ "$INSTALL_WEB" = yes ]; then
    echo "Converging sites..."
    pid="$(systemctl show -P MainPID ultrapanel-agent)"
    for i in $(seq 300); do
      ! journalctl _PID="$pid" -o cat --no-pager | grep -q '"msg":"[^"]*web stack' || break
      sleep 1
    done
  fi
fi

say "SSH Daemon Hardening (Lockout-Safe)"
install -d -m 0755 /etc/ssh/sshd_config.d
has_admin_ssh_key=no
for grp in wheel sudo; do
  members="$(getent group "$grp" 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n' || true)"
  for u in $members; do
    [ -n "$u" ] && [ "$u" != "root" ] || continue
    uhome="$(getent passwd "$u" 2>/dev/null | cut -d: -f6 || true)"
    if [ -n "$uhome" ] && [ -s "$uhome/.ssh/authorized_keys" ] && grep -qE '^[[:space:]]*[^#[:space:]]' "$uhome/.ssh/authorized_keys"; then
      has_admin_ssh_key=yes
      break 2
    fi
  done
done

SSH_HARDEN_CONF=/etc/ssh/sshd_config.d/40-ultrapanel-ssh.conf
if [ "$has_admin_ssh_key" = yes ] || [ "$LOCKDOWN_SSH" = yes ]; then
  cat > "$SSH_HARDEN_CONF" <<'SSHLOCK'
# Managed by UltraPanel setup.sh (non-root admin SSH key active or --lockdown-ssh)
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
SSHLOCK
  chmod 0644 "$SSH_HARDEN_CONF"
  restorecon "$SSH_HARDEN_CONF" || true
  sshd -t
  systemctl reload sshd || systemctl restart sshd || true
  say "SSH hardened: PermitRootLogin=no, PasswordAuthentication=no"
elif [ -s /root/.ssh/authorized_keys ] && grep -qE '^[[:space:]]*[^#[:space:]]' /root/.ssh/authorized_keys; then
  cat > "$SSH_HARDEN_CONF" <<'SSHLOCK'
# Managed by UltraPanel setup.sh (root SSH key active; create a named wheel/sudo admin user and re-run with --lockdown-ssh)
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
SSHLOCK
  chmod 0644 "$SSH_HARDEN_CONF"
  restorecon "$SSH_HARDEN_CONF" || true
  sshd -t
  systemctl reload sshd || systemctl restart sshd || true
  say "WARNING: root SSH key active without a named wheel/sudo admin user; set PermitRootLogin=prohibit-password and PasswordAuthentication=no. Create a named admin user and re-run with --lockdown-ssh."
else
  say "SECURITY WARNING: no active SSH authorized_keys found for any wheel/sudo user or root; leaving SSH password authentication unchanged to avoid lockout."
fi

say "Firewall"
[ "$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' ')" = "22 " ] || die "sshd isn't on port 22; open its port before enabling firewall"
systemctl enable --now firewalld
# Ensure SMTP ports 25 and 26 are never permitted in firewalld.
firewall-cmd -q --permanent --remove-service=smtp >/dev/null 2>&1 || true
firewall-cmd -q --permanent --remove-port=25/tcp >/dev/null 2>&1 || true
firewall-cmd -q --permanent --remove-port=26/tcp >/dev/null 2>&1 || true
# SSH / SFTP (22/tcp)
firewall-cmd -q --permanent --add-service=ssh
if [ "$INSTALL_PANEL" = yes ]; then
  # Client Panel (2082 HTTP / 2083 HTTPS) and Admin Panel (2086 HTTP / 2087 HTTPS)
  for p in 2082/tcp 2083/tcp 2086/tcp 2087/tcp; do
    firewall-cmd -q --permanent --add-port="$p"
  done
fi
if [ "$INSTALL_WEB" = yes ]; then
  # Standard Web HTTP (80/tcp), HTTPS (443/tcp), HTTP/3 (443/udp)
  firewall-cmd -q --permanent --add-service={http,https}
  firewall-cmd -q --permanent --add-port=443/udp
fi
if [ "$INSTALL_MAIL" = yes ]; then
  # Webmail (2095 HTTP / 2096 HTTPS), IMAP (143/993), POP3 (110/995), SMTP (465/587)
  for p in 2095/tcp 2096/tcp 143/tcp 993/tcp 110/tcp 995/tcp 465/tcp 587/tcp; do
    firewall-cmd -q --permanent --add-port="$p"
  done
fi
if [ "$INSTALL_DNS" = yes ]; then
  # Authoritative DNS (53 TCP & UDP)
  firewall-cmd -q --permanent --add-port=53/tcp
  firewall-cmd -q --permanent --add-port=53/udp
fi
if [ "$INSTALL_MYSQL" = yes ] && [ "${MYSQL_BIND_ADDRESS:-127.0.0.1}" != "127.0.0.1" ] && [ "${MYSQL_BIND_ADDRESS:-127.0.0.1}" != "::1" ]; then
  # MySQL (3306/tcp) — opened only when explicitly bound beyond loopback.
  firewall-cmd -q --permanent --add-port=3306/tcp
fi
firewall-cmd -q --reload

# Always enforce inbound and outbound drop on legacy SMTP ports 25 and 26 in nftables.
install -d -m 0755 /etc/nftables
cat > /etc/nftables/ultrapanel.nft <<'NFT'
# Managed by UltraPanel setup/firewall controller.
table inet ultrapanel
flush table inet ultrapanel
table inet ultrapanel {
  chain input {
    type filter hook input priority filter - 10; policy accept;
    iif "lo" accept
    ct state established,related accept
    tcp dport { 25, 26 } drop comment "Always block SMTP ports 25 and 26"
  }
  chain output {
    type filter hook output priority filter - 10; policy accept;
    tcp dport { 25, 26 } drop comment "Always block SMTP ports 25 and 26"
  }
}
NFT
chmod 0600 /etc/nftables/ultrapanel.nft
nft -c -f /etc/nftables/ultrapanel.nft
nft -f /etc/nftables/ultrapanel.nft
if [ -f /etc/sysconfig/nftables.conf ] && ! grep -q '/etc/nftables/ultrapanel.nft' /etc/sysconfig/nftables.conf; then
  echo 'include "/etc/nftables/ultrapanel.nft"' >> /etc/sysconfig/nftables.conf
fi
! systemctl cat nftables >/dev/null 2>&1 || systemctl enable --now nftables || true

roles=()
[ "$INSTALL_WEB" != yes ] || roles+=(web)
[ "$INSTALL_MYSQL" != yes ] || roles+=(db)
[ "$INSTALL_MAIL" != yes ] || roles+=(mail)
[ "$INSTALL_DNS" != yes ] || roles+=(dns)
roles_csv="$(IFS=,; echo "${roles[*]}")"

say "Done"
if [ "$INSTALL_PANEL" = yes ]; then
  for i in $(seq 20); do curl -fsS http://127.0.0.1:8090/readyz && break; sleep 1; done; echo
  if [ -n "${DNS_DEFAULT_PROVIDER:-}" ] && [ "$DNS_DEFAULT_PROVIDER" != powerdns-local ]; then
    [ -e /var/lib/ultrapanel-api/kek ] || die "master KEK /var/lib/ultrapanel-api/kek not initialized yet by panel-api"
    dns_cli_args=(-env /etc/ultrapanel/migrator.env -kek /var/lib/ultrapanel-api/kek -provider "$DNS_DEFAULT_PROVIDER" -default)
    [ -z "${DNS_DEFAULT_NAME:-}" ] || dns_cli_args+=(-name "$DNS_DEFAULT_NAME")
    [ -z "${DNS_DEFAULT_CREDS_FILE:-}" ] || dns_cli_args+=(-creds-file "$DNS_DEFAULT_CREDS_FILE")
    /usr/sbin/ultracli dns-provider create "${dns_cli_args[@]}" >/dev/null
    say "Seeded default external DNS provider: ${DNS_DEFAULT_PROVIDER} (Built-in PowerDNS remains active as local/fallback)"
  fi
fi
ultrapanel-check-web || echo "Something is wrong with the installed stack: see above and docs/04-runbooks.md."
cat <<NEXT
Active Summary:
  Profile:     ${PANEL_PROFILE:-full_stack (interactive)}
  Default DNS: $([ "$INSTALL_DNS" = yes ] && echo "Built-in PowerDNS PostgreSQL gpgsql + REST API (Active Default)" || echo "External/Remote")$([ -n "$ULTRAPANEL_NAMESERVERS" ] && echo " | NS: $ULTRAPANEL_NAMESERVERS")
  Multi-DNS:   Cloudflare, Route 53, DigitalOcean, Hetzner, Linode, Vultr, RFC 2136, External PowerDNS ready under /dns/providers

Next:
  1. Create an administrator (on Control Panel node):
       set -a; . /etc/ultrapanel/api.env; set +a
       runuser -u ultrapanel -- /opt/ultrapanel/current/bin/panel-api create-admin -username admin -email ${ADMIN_EMAIL:-you@example.com}
  2. Open Admin Panel: https://${PANEL_HOST:-<server>}:2087 (or SSH tunnel: ssh -L 8090:127.0.0.1:8090 root@<server>)
     Client Panel: https://${PANEL_HOST:-<server>}:2083  |  Webmail (if enabled): https://${PANEL_HOST:-<server>}:2096
  3. Add node with roles (${roles_csv:-web,db}) and endpoint unix:///run/ultrapanel-agent/agent.sock (single-node) or <hostname>:7443 (worker), then enroll:
       /opt/ultrapanel/current/bin/panel-agent enroll -insecure-http -master http://127.0.0.1:8090 -token <join token>
       systemctl start ultrapanel-agent
NEXT
