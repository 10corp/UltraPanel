#!/bin/bash
# Checks the installed UltraPanel stack on this server without modifying state.
# Installed by setup.sh as /usr/sbin/ultrapanel-check-web. Exits 1 if any check fails.
bad=0
ok() { printf 'ok    %s\n' "$1"; }
no() { printf 'WRONG %s\n' "$1"; [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/      /'; bad=1; }
try() { local what=$1 out; shift; if out="$(timeout 20 "$@" 2>&1 </dev/null)"; then ok "$what"; else no "$what" "$(tail -n 8 <<<"$out")"; fi; }
answers() {
  local code; code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$2/__ultrapanel_healthz")"
  if [ "$code" = 204 ]; then ok "$1 answers"; else no "$1 answers on 127.0.0.1:$2" "HTTP $code"; fi
}
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }

INSTALL_PANEL=${INSTALL_PANEL:-yes}
INSTALL_WEB=${INSTALL_WEB:-yes}
WEB_SERVER=${WEB_SERVER:-nginx}
INSTALL_VINYL=${INSTALL_VINYL:-yes}
INSTALL_MYSQL=${INSTALL_MYSQL:-yes}
INSTALL_MAIL=${INSTALL_MAIL:-no}
INSTALL_DNS=${INSTALL_DNS:-no}
[ ! -r /etc/ultrapanel/setup-services.env ] || . /etc/ultrapanel/setup-services.env

[ "$(getenforce)" = Enforcing ] && ok "SELinux is enforcing" || no "SELinux is enforcing" "$(getenforce)"

if [ "$INSTALL_PANEL" = yes ]; then
  for u in postgresql-19 ultrapanel-api; do
    systemctl is-active -q "$u" && ok "$u runs" || no "$u runs" "$(systemctl status "$u" --no-pager -n 5 2>&1)"
  done
fi

if [ "$INSTALL_MYSQL" = yes ]; then
  systemctl is-active -q mysqld && ok "mysqld runs" || no "mysqld runs" "$(systemctl status mysqld --no-pager -n 5 2>&1)"
fi

if [ "$INSTALL_WEB" = yes ]; then
  grep -qx ultrapanel_web <<<"$(semodule -l)" && ok "SELinux module ultrapanel_web" || no "SELinux module ultrapanel_web" "not loaded"
  for u in caddy crowdsec crowdsec-firewall-bouncer; do
    systemctl is-active -q "$u" && ok "$u runs" || no "$u runs" "$(systemctl status "$u" --no-pager -n 5 2>&1)"
  done
  [ "$INSTALL_VINYL" != yes ] || { systemctl is-active -q vinyl && ok "vinyl runs" || no "vinyl runs" "$(systemctl status vinyl --no-pager -n 5 2>&1)"; }
  try "Caddy configuration (caddy validate)" caddy validate --config /etc/caddy/Caddyfile
  answers "edge Caddy" 80
  [ -d "/var/lib/ultrapanel/web/$WEB_SERVER" ] && ok "locked web container rootfs ($WEB_SERVER)" || no "locked web container rootfs ($WEB_SERVER)" "missing /var/lib/ultrapanel/web/$WEB_SERVER"
  other_web="apache"; [ "$WEB_SERVER" = apache ] && other_web="nginx"
  [ ! -d "/var/lib/ultrapanel/web/$other_web" ] && ok "mutually exclusive web profile (no $other_web rootfs)" || no "mutually exclusive web profile" "unexpected /var/lib/ultrapanel/web/$other_web"
  for host_u in nginx httpd; do
    ! systemctl is-active -q "$host_u" && ok "host $host_u disabled (per-tenant container only)" || no "host $host_u must not run" "active"
  done
  if [ "$INSTALL_VINYL" = yes ]; then
    try "Vinyl Cache configuration" vinyld -C -f /etc/vinyl/default.vcl
    try "Vinyl Cache control (vinyladm ping)" vinyladm ping
    code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:6081/__ultrapanel_healthz)"
    [ "$code" != 000 ] && ok "Vinyl Cache answers" || no "Vinyl Cache answers on 127.0.0.1:6081"
  fi
  if getent group up-sftp >/dev/null && [ -r /etc/ssh/sshd_config.d/50-ultrapanel-sftp.conf ]; then
    try "OpenSSH SFTP chroot configuration (sshd -t)" sshd -t
  else
    no "Isolated SFTP configuration" "missing up-sftp group or 50-ultrapanel-sftp.conf"
  fi
fi

if [ "$INSTALL_MAIL" = yes ]; then
  for u in postfix dovecot rspamd valkey; do
    systemctl is-active -q "$u" && ok "$u runs" || no "$u runs" "$(systemctl status "$u" --no-pager -n 5 2>&1)"
  done
  try "Postfix configuration (postfix check)" postfix check
  doveconf -n 2>/dev/null | grep -q 'sieve' && ok "Dovecot Pigeonhole Sieve enabled" || no "Dovecot Pigeonhole Sieve enabled" "sieve missing in doveconf -n"
  smtp_blocked_listen="$(ss -Hltn | awk '{print $4}' | grep -E ':(25|26)$' || true)"
  [ -z "$smtp_blocked_listen" ] && ok "SMTP ports 25/26 disabled in Postfix" || no "SMTP ports 25/26 must not listen" "$smtp_blocked_listen"
fi

if command -v nft >/dev/null 2>&1; then
  nft list table inet ultrapanel 2>/dev/null | grep -qE 'tcp dport \{ 25, 26 \} drop' &&
    ok "nftables blocks SMTP 25 and 26" || no "nftables blocks SMTP 25 and 26" "missing drop rule in inet ultrapanel"
fi

if [ "$INSTALL_DNS" = yes ]; then
  systemctl is-active -q pdns && ok "pdns runs" || no "pdns runs" "$(systemctl status pdns --no-pager -n 5 2>&1)"
  try "PowerDNS 5.1 control (pdns_control rping)" pdns_control rping
  rpm -q --qf '%{VERSION}\n' pdns 2>/dev/null | grep -qE '^5\.1\.' && ok "PowerDNS 5.1 installed (not default OS DNS)" ||
    no "PowerDNS 5.1 installed" "got: $(rpm -q --qf '%{VERSION}' pdns 2>/dev/null || echo missing)"
fi

open="$(ss -Hltn | awk '{print $4}' | grep -E ':(2019|6081|6082|6083|7422|8080|8090|1[0-9]{4}|2[0-9]{4})$' | grep -vE '^(127\.0\.0\.1|\[::1\]):' || true)"
[ -z "$open" ] && ok "internal ports are on loopback only" || no "internal ports are on loopback only" "$open"

# Tenant rootless Podman Quadlets (up-web, PHP-FPM, Valkey 9).
for d in /etc/containers/systemd/users/*/; do
  [ -d "$d" ] || continue
  uid="$(basename "$d")"
  user="$(id -un "$uid" 2>/dev/null)" || { no "account $uid" "no such user"; continue; }
  for q in "$d"up-*.container; do
    [ -e "$q" ] || continue
    c="$(sed -n 's/^ContainerName=//p' "$q")"
    state="$(cd / && runuser -u "$user" -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" podman inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$c" 2>&1 </dev/null)"
    case "$state" in "running healthy" | "running starting") ok "$c runs" ;; *) no "$c runs" "$state" ;; esac
    case "$c" in
      up-valkey*)
        s=valkey/valkey.sock
        rc=0; curl -s -m 5 -o /dev/null --unix-socket "/run/tenants/$user/$s" http://x/ || rc=$?
        if [ $rc = 7 ] || [ $rc = 28 ]; then no "$c answers on its socket" "curl: $rc"; else ok "$c answers on its socket"; fi
        ;;
      up-web*)
        port="$((10000 + (uid - 100000) % 20000))"
        answers "$c ($WEB_SERVER)" "$port"
        ;;
      *)
        s="php-fpm/$(sed -n 's/^up-php-fpm-\([0-9]*\)-.*/php\1/p' <<<"$c").sock"
        rc=0; curl -s -m 5 -o /dev/null --unix-socket "/run/tenants/$user/$s" http://x/ || rc=$?
        if [ $rc = 7 ] || [ $rc = 28 ]; then no "$c answers on its socket" "curl: $rc"; else ok "$c answers on its socket"; fi
        ;;
    esac
  done
done
exit $bad
