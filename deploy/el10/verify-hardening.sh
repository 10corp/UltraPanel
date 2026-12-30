#!/bin/bash
# Read-only post-install security & isolation smoke test for UltraPanel EL10 nodes.
# Prints PASS / FAIL / SKIP per check and exits non-zero if any check fails.
#
# Usage:
#   ./verify-hardening.sh                 # read-only verification
#   ./verify-hardening.sh --allow-restart # also restarts ultrapanel-api to verify UDS survival
set -euo pipefail

ALLOW_RESTART=no
while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-restart) ALLOW_RESTART=yes; shift ;;
    -h|--help)
      echo "Usage: $0 [--allow-restart]"
      exit 0
      ;;
    *)
      echo "verify-hardening: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "verify-hardening: must run as root" >&2; exit 2; }

SERVICES_ENV=/etc/ultrapanel/setup-services.env
read_svc_var() {
  local key="$1" def="$2" val=""
  if [ -r "$SERVICES_ENV" ]; then
    val="$(awk -F= -v k="$key" '$1==k {print $2; exit}' "$SERVICES_ENV" || true)"
  fi
  printf '%s' "${val:-$def}"
}

INSTALL_PANEL="$(read_svc_var INSTALL_PANEL yes)"
INSTALL_WEB="$(read_svc_var INSTALL_WEB yes)"

failures=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() {
  printf 'FAIL  %s\n' "$1"
  [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/      /'
  failures=1
}
skip() { printf 'SKIP  %s\n' "$1"; }

check_stat() {
  local label="$1" path="$2" want="$3" type_flag="${4:--e}" got=""
  if [ "$type_flag" = "-d" ] && [ ! -d "$path" ]; then
    fail "$label" "directory missing: $path"
    return
  elif [ "$type_flag" = "-S" ] && [ ! -S "$path" ]; then
    fail "$label" "unix socket missing: $path"
    return
  elif [ "$type_flag" = "-L" ] && [ ! -L "$path" ]; then
    fail "$label" "symlink missing: $path"
    return
  elif [ ! -e "$path" ]; then
    fail "$label" "path missing: $path"
    return
  fi
  got="$(stat -c '%a %U:%G' "$path" 2>&1 || true)"
  if [ "$got" = "$want" ]; then
    pass "$label ($path: $got)"
  else
    fail "$label" "$path has '$got', want '$want'"
  fi
}

check_ultrapanel_denied() {
  local f="$1" out=""
  if [ ! -e "$f" ]; then
    fail "ultrapanel denied reading $f" "file missing"
    return
  fi
  if out="$(cd / && runuser -u ultrapanel -- head -c 1 "$f" </dev/null 2>&1)"; then
    fail "ultrapanel denied reading $f" "read succeeded unexpectedly"
  elif grep -qi "permission denied" <<<"$out"; then
    pass "ultrapanel user denied reading $f"
  else
    fail "ultrapanel denied reading $f" "$out"
  fi
}

echo "== 1. PostgreSQL Isolation"
if [ "$INSTALL_PANEL" = yes ]; then
  pg_tcp="$(ss -Hltn | awk '{print $4}' | grep -E ':5432$' || true)"
  if [ -z "$pg_tcp" ]; then
    pass "PostgreSQL has no TCP :5432 listener"
  else
    fail "PostgreSQL must not listen on TCP :5432 on single-node" "$pg_tcp"
  fi
  check_stat "PostgreSQL socket directory mode/owner" /run/panel-pg "750 postgres:panel" -d
  if [ -S /run/panel-pg/.s.PGSQL.5432 ]; then
    pass "PostgreSQL UDS socket exists (/run/panel-pg/.s.PGSQL.5432)"
  else
    fail "PostgreSQL UDS socket missing" "/run/panel-pg/.s.PGSQL.5432"
  fi
else
  skip "PostgreSQL isolation checks (INSTALL_PANEL=${INSTALL_PANEL})"
fi

echo "== 2. Secret Permissions & Tenant Isolation Directories"
check_stat "/etc/ultrapanel directory mode/owner" /etc/ultrapanel "751 root:ultrapanel" -d
if [ "$INSTALL_WEB" = yes ] || [ -d /etc/ultrapanel/tenants ] || [ -d /etc/ultrapanel/relay ]; then
  check_stat "/etc/ultrapanel/tenants directory mode/owner" /etc/ultrapanel/tenants "711 root:root" -d
  check_stat "/etc/ultrapanel/relay directory mode/owner" /etc/ultrapanel/relay "711 root:root" -d
else
  skip "/etc/ultrapanel/{tenants,relay} (INSTALL_WEB=${INSTALL_WEB})"
fi

check_stat "/etc/ultrapanel/agent.env mode/owner" /etc/ultrapanel/agent.env "600 root:root"
check_stat "/etc/ultrapanel/agent/node.key mode/owner" /etc/ultrapanel/agent/node.key "600 root:root"
if [ "$INSTALL_PANEL" = yes ]; then
  check_stat "/etc/ultrapanel/api.env mode/owner" /etc/ultrapanel/api.env "640 root:ultrapanel"
  check_stat "/etc/ultrapanel/migrator.env mode/owner" /etc/ultrapanel/migrator.env "600 root:root"
  check_stat "/etc/ultrapanel/readonly.env mode/owner" /etc/ultrapanel/readonly.env "600 root:root"
  check_ultrapanel_denied /etc/ultrapanel/migrator.env
  check_ultrapanel_denied /etc/ultrapanel/readonly.env
  check_ultrapanel_denied /etc/ultrapanel/agent.env
  check_ultrapanel_denied /etc/ultrapanel/agent/node.key
else
  skip "ultrapanel user secret read denial checks (INSTALL_PANEL=${INSTALL_PANEL})"
fi

echo "== 3. Single-Node UDS Agent & Restart Isolation"
if systemctl is-active -q ultrapanel-agent.service; then
  pass "ultrapanel-agent.service is active"
else
  fail "ultrapanel-agent.service is active" "$(systemctl status ultrapanel-agent.service --no-pager -n 5 2>&1 || true)"
fi

if [ "$INSTALL_PANEL" = yes ]; then
  if systemctl is-active -q ultrapanel-api.service; then
    pass "ultrapanel-api.service is active"
  else
    fail "ultrapanel-api.service is active" "$(systemctl status ultrapanel-api.service --no-pager -n 5 2>&1 || true)"
  fi

  check_stat "/run/ultrapanel-agent directory mode/owner" /run/ultrapanel-agent "750 root:ultrapanel" -d
  check_stat "/run/ultrapanel-agent/agent.sock mode/owner" /run/ultrapanel-agent/agent.sock "660 root:ultrapanel" -S

  if ss -Hxlp 2>/dev/null | grep -q '/run/ultrapanel-agent/agent.sock'; then
    pass "panel-agent listening on /run/ultrapanel-agent/agent.sock"
  else
    fail "panel-agent listener missing on /run/ultrapanel-agent/agent.sock"
  fi

  agent_tcp="$(ss -Hltn | awk '{print $4}' | grep -E ':7443$' || true)"
  if [ -z "$agent_tcp" ]; then
    pass "Single-node agent has no TCP :7443 listener"
  else
    fail "Single-node agent must not expose TCP :7443" "$agent_tcp"
  fi

  if [ "$ALLOW_RESTART" = yes ]; then
    sock_before="$(stat -c '%i' /run/ultrapanel-agent/agent.sock 2>/dev/null || true)"
    agent_pid_before="$(systemctl show -P MainPID ultrapanel-agent.service 2>/dev/null || true)"
    if systemctl restart ultrapanel-api.service; then
      sock_after="$(stat -c '%i' /run/ultrapanel-agent/agent.sock 2>/dev/null || true)"
      agent_pid_after="$(systemctl show -P MainPID ultrapanel-agent.service 2>/dev/null || true)"
      if [ -S /run/ultrapanel-agent/agent.sock ] &&
         [ -n "$sock_before" ] && [ "$sock_before" = "$sock_after" ] &&
         [ "$agent_pid_before" = "$agent_pid_after" ] &&
         systemctl is-active -q ultrapanel-api.service &&
         systemctl is-active -q ultrapanel-agent.service; then
        pass "agent.sock survived ultrapanel-api.service restart (inode unchanged: $sock_after)"
      else
        fail "agent.sock survival across ultrapanel-api.service restart" "before=${sock_before} (pid ${agent_pid_before}), after=${sock_after} (pid ${agent_pid_after})"
      fi
    else
      fail "systemctl restart ultrapanel-api.service failed"
    fi
  else
    skip "API restart UDS wipe-race check (read-only mode; pass --allow-restart to test)"
  fi
else
  skip "Single-node UDS agent checks (INSTALL_PANEL=${INSTALL_PANEL})"
fi

echo "== 4. SELinux Enforcing & /opt/ultrapanel Release Contexts"
enforcing="$(getenforce 2>/dev/null || echo unknown)"
if [ "$enforcing" = Enforcing ]; then
  pass "SELinux mode is Enforcing"
else
  fail "SELinux mode is Enforcing" "got: $enforcing"
fi

if [ -L /opt/ultrapanel/current ] && [ -d /opt/ultrapanel/current/bin ]; then
  rel_target="$(readlink /opt/ultrapanel/current || true)"
  pass "/opt/ultrapanel/current symlink present (-> $rel_target)"
  bin_count=0
  for bin in /opt/ultrapanel/current/bin/*; do
    [ -e "$bin" ] || continue
    bin_count=$((bin_count + 1))
    ctx="$(stat -c '%C' "$bin" 2>/dev/null || echo unknown)"
    mode_owner="$(stat -c '%a %U:%G' "$bin" 2>/dev/null || echo unknown)"
    if [[ "$ctx" == *":bin_t:"* ]] && [ "$mode_owner" = "755 root:root" ]; then
      pass "$bin context/mode ($ctx, $mode_owner)"
    else
      fail "$bin context/mode" "ctx=$ctx mode_owner=$mode_owner (want *:bin_t:* and 755 root:root)"
    fi
  done
  if [ "$bin_count" -eq 0 ]; then
    fail "/opt/ultrapanel/current/bin contains binaries" "no files found"
  fi
else
  fail "/opt/ultrapanel/current symlink and bin directory exist"
fi

if command -v ausearch >/dev/null 2>&1; then
  avc_out=""
  avc_rc=0
  if avc_out="$(ausearch -m avc,user_avc -ts recent 2>&1)"; then
    avc_rc=0
  else
    avc_rc=$?
  fi
  if [ "$avc_rc" -eq 1 ]; then
    pass "No recent SELinux AVC denials (ausearch -m avc,user_avc -ts recent)"
  elif [ "$avc_rc" -eq 0 ]; then
    up_avc="$(grep -iE 'ultrapanel|panel-api|panel-agent|ultracli|panel-pg|agent\.sock' <<<"$avc_out" || true)"
    if [ -z "$up_avc" ]; then
      pass "No recent UltraPanel SELinux AVC denials (unrelated system AVC entries ignored)"
    else
      fail "Recent UltraPanel SELinux AVC denials detected" "$(head -n 10 <<<"$up_avc")"
    fi
  else
    fail "ausearch -m avc,user_avc -ts recent failed (exit $avc_rc)" "$avc_out"
  fi
else
  fail "ausearch command available" "audit package missing"
fi

echo "== 5. SSH Config & Systemd Unit Exposure"
if sshd_out="$(sshd -t 2>&1)"; then
  sshd_summary="$(sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication) ' | tr '\n' ' ' | sed 's/ $//')"
  pass "sshd -t valid (${sshd_summary:-ok})"
else
  fail "sshd -t validation failed" "$sshd_out"
fi

units=(ultrapanel-agent.service)
[ "$INSTALL_PANEL" != yes ] || units=(ultrapanel-api.service ultrapanel-agent.service)
for u in "${units[@]}"; do
  if sec_out="$(systemd-analyze security "$u" 2>&1)"; then
    score="$(grep 'Overall exposure level' <<<"$sec_out" | head -n 1 | xargs || true)"
    pass "systemd-analyze security $u: ${score:-completed}"
  else
    fail "systemd-analyze security $u failed" "$sec_out"
  fi
done

echo "== 6. cgroups v2 Governance & Rootless Controller Delegation"
if [ -r /sys/fs/cgroup/cgroup.controllers ]; then
  root_ctrls="$(tr '\n' ' ' < /sys/fs/cgroup/cgroup.controllers)"
  missing_root=""
  for c in cpu memory pids io; do
    grep -qw "$c" <<<"$root_ctrls" || missing_root="${missing_root} $c"
  done
  if [ -z "$missing_root" ]; then
    pass "Unified cgroups v2 controllers present ($root_ctrls)"
  else
    fail "Unified cgroups v2 controllers missing:${missing_root}" "got: $root_ctrls"
  fi
else
  fail "Unified cgroups v2 hierarchy (/sys/fs/cgroup/cgroup.controllers)" "missing"
fi

delegate_file=/etc/systemd/system/user@.service.d/delegate.conf
check_stat "systemd user@.service delegation drop-in" "$delegate_file" "644 root:root"
if [ -r "$delegate_file" ]; then
  delegate_line="$(grep -E '^Delegate=' "$delegate_file" | head -n 1 || true)"
  missing_del=""
  for c in cpu cpuset io memory pids; do
    grep -qw "$c" <<<"$delegate_line" || missing_del="${missing_del} $c"
  done
  if [ -z "$missing_del" ]; then
    pass "user@.service delegates cgroups v2 controllers ($delegate_line)"
  else
    fail "user@.service Delegate= missing:${missing_del}" "got: ${delegate_line:-none}"
  fi
fi

tenant_quadlet_dirs=0
for qdir in /etc/containers/systemd/users/*/; do
  [ -d "$qdir" ] || continue
  uid="$(basename "$qdir")"
  case "$uid" in ''|*[!0-9]*) continue ;; esac
  tenant_quadlet_dirs=$((tenant_quadlet_dirs + 1))

  slice_cg="/sys/fs/cgroup/user.slice/user-${uid}.slice"
  if [ -r "${slice_cg}/cgroup.controllers" ]; then
    s_ctrls="$(cat "${slice_cg}/cgroup.controllers")"
    missing_slice=""
    for c in cpu memory pids io; do
      grep -qw "$c" <<<"$s_ctrls" || missing_slice="${missing_slice} $c"
    done
    if [ -z "$missing_slice" ]; then
      pass "user-${uid}.slice cgroups v2 controllers enabled ($s_ctrls)"
    else
      fail "user-${uid}.slice missing controllers:${missing_slice}" "got: $s_ctrls"
    fi
  fi

  if [ -r "${slice_cg}/cgroup.subtree_control" ]; then
    sub_ctrls="$(cat "${slice_cg}/cgroup.subtree_control")"
    if grep -qw pids <<<"$sub_ctrls" && grep -qw memory <<<"$sub_ctrls" && grep -qw io <<<"$sub_ctrls" && grep -qw cpu <<<"$sub_ctrls"; then
      pass "user-${uid}.slice subtree delegates cpu/io/memory/pids ($sub_ctrls)"
    else
      fail "user-${uid}.slice subtree missing delegated controllers" "got: $sub_ctrls (restart user@${uid}.service after daemon-reload)"
    fi
  fi

  swap_max="$(systemctl show -P MemorySwapMax "user-${uid}.slice" 2>/dev/null || true)"
  mem_max="$(systemctl show -P MemoryMax "user-${uid}.slice" 2>/dev/null || true)"
  tasks_max="$(systemctl show -P TasksMax "user-${uid}.slice" 2>/dev/null || true)"
  cpu_q="$(systemctl show -P CPUQuotaPerSecUSec "user-${uid}.slice" 2>/dev/null || true)"
  io_r="$(systemctl show -P IOReadIOPSMax "user-${uid}.slice" 2>/dev/null | tr '\n' ' ' || true)"
  pass "user-${uid}.slice limits (CPUQuota=${cpu_q:-unset}, MemoryMax=${mem_max:-unset}, MemorySwapMax=${swap_max:-unset}, TasksMax=${tasks_max:-unset}, IOReadIOPSMax=${io_r:-unset})"

  for qf in "${qdir}"up-*.container; do
    [ -e "$qf" ] || continue
    qbase="$(basename "$qf")"
    if grep -qE '^MemorySwapMax=0$' "$qf" && grep -qE '^PidsLimit=[0-9]+$' "$qf"; then
      pass "Quadlet $uid/$qbase enforces MemorySwapMax=0 and PidsLimit"
    else
      fail "Quadlet $uid/$qbase missing MemorySwapMax=0 or PidsLimit" "$qf"
    fi
  done
done
if [ "$tenant_quadlet_dirs" -eq 0 ]; then
  skip "Per-tenant cgroups v2 slice & Quadlet checks (no provisioned tenants yet)"
fi

if [ "$failures" -ne 0 ]; then
  echo "HARDENING VERIFICATION FAILED"
  exit 1
fi
echo "ALL HARDENING CHECKS PASSED"
