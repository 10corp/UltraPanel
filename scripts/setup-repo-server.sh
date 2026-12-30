#!/bin/bash
# Prepares an AlmaLinux / Rocky Linux 10 repository host for https://repo.10corp.com/el10
# with Red Hat-grade SHA-512 RPM digests, GPG package + repodata signing, Ed25519
# manifest signing, SELinux httpd_sys_content_t confinement, and Nginx TLS edge.
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="${REPO_ROOT:-/srv/repo/el10}"
REPO_BASE_URL="${REPO_BASE_URL:-https://repo.10corp.com/el10}"
BUILDS_DIR="${BUILDS_DIR:-/srv/builds}"
CUSTOM_RPMS_DIR="${CUSTOM_RPMS_DIR:-/srv/custom-rpms}"
KEY_STATE_DIR="${KEY_STATE_DIR:-/etc/ultrapanel-repo/keys}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
ED25519_PRIVKEY_FILE="${ED25519_PRIVKEY_FILE:-${KEY_STATE_DIR}/release-ed25519.key}"
REPO_SYNC_USER="${REPO_SYNC_USER:-repo-sync}"
ULTRACLI_BIN="${ULTRACLI_BIN:-/usr/sbin/ultracli}"
INSTALL_NGINX_VHOST="${INSTALL_NGINX_VHOST:-yes}"

[ "$(id -u)" = 0 ] || { echo "setup-repo-server: run as root" >&2; exit 1; }

if [ -f /etc/os-release ]; then
  . /etc/os-release
  [[ " $ID ${ID_LIKE:-} " == *" rhel "* ]] || { echo "setup-repo-server: expected RHEL/EL10 host (got $PRETTY_NAME)" >&2; exit 1; }
fi

echo "== 1. Installing repository toolchain (createrepo_c, rpm-sign, gnupg2, jq, nginx)"
dnf -y install createrepo_c rpm-sign rpm-build gnupg2 jq nginx policycoreutils-python-utils firewalld

echo "== 2. Configuring system-wide SHA-512 RPM digest macros (Red Hat RHEL 10 baseline)"
cat > /etc/rpm/macros.10corp-sha512 <<'MACROS'
%_source_filedigest_algorithm 8
%_binary_filedigest_algorithm 8
MACROS
chmod 0644 /etc/rpm/macros.10corp-sha512

echo "== 3. Creating isolated repository directory layout under ${REPO_ROOT}"
getent group "$REPO_SYNC_USER" >/dev/null || groupadd --system "$REPO_SYNC_USER"
id "$REPO_SYNC_USER" >/dev/null 2>&1 || useradd --system -g "$REPO_SYNC_USER" --home-dir /var/lib/repo-sync --shell /sbin/nologin "$REPO_SYNC_USER"

install -d -m 0755 -o "$REPO_SYNC_USER" -g "$REPO_SYNC_USER" \
  "$REPO_ROOT" "${REPO_ROOT}/keys" \
  "${REPO_ROOT}/beta/rpms" "${REPO_ROOT}/beta/images" \
  "${REPO_ROOT}/stable/rpms" "${REPO_ROOT}/stable/images" \
  "${BUILDS_DIR}/beta" "${BUILDS_DIR}/stable" "$CUSTOM_RPMS_DIR"
install -d -m 0700 -o root -g root "$KEY_STATE_DIR" "/etc/ultrapanel-repo/pki"
install -d -m 0755 /var/www/acme-challenge

if [ -f "${ROOT_DIR}/deploy/el10/install.sh" ]; then
  install -m 0644 -o "$REPO_SYNC_USER" -g "$REPO_SYNC_USER" "${ROOT_DIR}/deploy/el10/install.sh" "${REPO_ROOT}/install.sh"
  (
    cd "$REPO_ROOT"
    sha512sum install.sh > install.sh.sha512
  )
fi

if [ ! -f "$ED25519_PRIVKEY_FILE" ]; then
  if [ -x "$ULTRACLI_BIN" ]; then
    echo "== 4. Generating Ed25519 manifest signing keypair under ${KEY_STATE_DIR}"
    "$ULTRACLI_BIN" update sign-channels -gen-key "${KEY_STATE_DIR}/release-ed25519"
    mv -f "${KEY_STATE_DIR}/release-ed25519.key" "$ED25519_PRIVKEY_FILE" || true
    chmod 0600 "$ED25519_PRIVKEY_FILE"
    [ ! -f "${KEY_STATE_DIR}/release-ed25519.pub" ] || chmod 0644 "${KEY_STATE_DIR}/release-ed25519.pub"
  else
    echo "WARNING: ultracli not installed at ${ULTRACLI_BIN}; generate Ed25519 key later with: ultracli update sign-channels -gen-key ${KEY_STATE_DIR}/release-ed25519"
  fi
fi

if [ -n "$GPG_KEY_ID" ]; then
  echo "== 5. Exporting GPG public key (${GPG_KEY_ID}) and signing install.sh"
  # Warn if the selected GPG key is older SHA-1/DSA or < 3072-bit RSA (incompatible with strict EL10 crypto policies).
  if gpg --list-keys --with-colons "$GPG_KEY_ID" 2>/dev/null | awk -F: '$1=="pub"{if(($3+0)<3072 && $4!=22){exit 1}}'; then
    gpg --batch --yes --export --armor "$GPG_KEY_ID" > "${REPO_ROOT}/keys/RPM-GPG-KEY-ultrapanel"
    chmod 0644 "${REPO_ROOT}/keys/RPM-GPG-KEY-ultrapanel"
    [ ! -f "${REPO_ROOT}/install.sh" ] || gpg --batch --yes --detach-sign --armor --digest-algo SHA512 -u "$GPG_KEY_ID" "${REPO_ROOT}/install.sh"
  else
    echo "WARNING: GPG key ${GPG_KEY_ID} looks weaker than RSA-3072/Ed25519; generate a strong key with gpg --quick-generate-key" >&2
  fi
fi

echo "== 6. Applying SELinux httpd_sys_content_t labels to /srv/repo"
if command -v semanage >/dev/null 2>&1; then
  semanage fcontext -a -t httpd_sys_content_t '/srv/repo(/.*)?' 2>/dev/null || \
    semanage fcontext -m -t httpd_sys_content_t '/srv/repo(/.*)?'
  restorecon -RF /srv/repo /var/www/acme-challenge || true
fi

echo "== 6b. Staging disabled-by-default upstream mirror repo configs for sync-mirror.sh (nginx stable, NodeSource 22/24 LTS, PowerDNS 5.1, Rspamd)"
cat > /etc/yum.repos.d/ultrapanel-upstream-mirrors.repo <<'MIRRORS'
[nginx-stable]
name=nginx stable repo
baseurl=https://nginx.org/packages/centos/$releasever/$basearch/
gpgcheck=1
enabled=0
gpgkey=https://nginx.org/keys/nginx_signing.key
module_hotfixes=true

[nodesource-nodejs-22]
name=Node.js 22 LTS Packages for Enterprise Linux - $basearch
baseurl=https://rpm.nodesource.com/pub_22.x/nodistro/nodejs/$basearch
gpgcheck=1
enabled=0
gpgkey=https://rpm.nodesource.com/gpgkey/ns-operations-public.key
module_hotfixes=1

[nodesource-nodejs-24]
name=Node.js 24 LTS Packages for Enterprise Linux - $basearch
baseurl=https://rpm.nodesource.com/pub_24.x/nodistro/nodejs/$basearch
gpgcheck=1
enabled=0
gpgkey=https://rpm.nodesource.com/gpgkey/ns-operations-public.key
module_hotfixes=1
MIRRORS
chmod 0644 /etc/yum.repos.d/ultrapanel-upstream-mirrors.repo
if curl --proto '=https' --tlsv1.2 -fsSL https://repo.powerdns.com/repo-files/el-auth-51.repo -o /etc/yum.repos.d/powerdns-auth-51.repo 2>/dev/null; then
  sed -i 's/^enabled=.*/enabled=0/' /etc/yum.repos.d/powerdns-auth-51.repo
  chmod 0644 /etc/yum.repos.d/powerdns-auth-51.repo
fi
if curl --proto '=https' --tlsv1.2 -fsSL https://rspamd.com/rpm-stable/centos-10/rspamd.repo -o /etc/yum.repos.d/rspamd.repo 2>/dev/null; then
  sed -i 's/^enabled=.*/enabled=0/' /etc/yum.repos.d/rspamd.repo
  chmod 0644 /etc/yum.repos.d/rspamd.repo
fi
rpm --import https://nginx.org/keys/nginx_signing.key 2>/dev/null || true
rpm --import https://rpm.nodesource.com/gpgkey/ns-operations-public.key 2>/dev/null || true
rpm --import https://repo.powerdns.com/FD380FBB-pub.asc 2>/dev/null || true

if [ "$INSTALL_NGINX_VHOST" = "yes" ] && [ -f "${ROOT_DIR}/deploy/repo/nginx-repo.10corp.com.conf" ]; then
  echo "== 7. Staging hardened Nginx vhost config at /etc/nginx/conf.d/repo.10corp.com.conf"
  install -m 0644 "${ROOT_DIR}/deploy/repo/nginx-repo.10corp.com.conf" /etc/nginx/conf.d/repo.10corp.com.conf
  echo "   Place TLS certificates at /etc/letsencrypt/live/repo.10corp.com/{fullchain,privkey}.pem then run: nginx -t && systemctl enable --now nginx"
fi

if systemctl is-active -q firewalld 2>/dev/null; then
  firewall-cmd --permanent --add-service=http
  firewall-cmd --permanent --add-service=https
  firewall-cmd --reload
fi

echo ""
echo "Repository host skeleton ready at ${REPO_ROOT} (${REPO_BASE_URL})."
echo "Next steps:"
echo "  1. Create RPM GPG signing key (RSA-4096 or Ed25519, never SHA-1) if not done yet."
echo "  2. Run: GPG_KEY_ID=<KEYID> SIGN_ALL_RPMS=yes REPO_BASE_URL=${REPO_BASE_URL} bash ${ROOT_DIR}/scripts/sync-mirror.sh beta"
echo "  3. After staging check, run: GPG_KEY_ID=<KEYID> REPO_BASE_URL=${REPO_BASE_URL} bash ${ROOT_DIR}/scripts/promote-stable.sh"
