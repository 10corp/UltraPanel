#!/bin/bash
# Builds static Go UltraPanel binaries and packages them + deploy/el10 into an EL10 RPM
# installing under /opt/ultrapanel/releases/<version>/ with atomic current symlink & .sha512.
set -euo pipefail
SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
. "${SCRIPT_DIR}/repo-lib.sh"
cd "${SCRIPT_DIR}/.."

VERSION="${VERSION:-0.3.0-beta.1}"
RELEASE="${RELEASE:-1}"
CHANNEL="${CHANNEL:-beta}"
ARCH="${ARCH:-$(uname -m)}"
OUT_DIR="${OUT_DIR:-dist/rpms/${CHANNEL}}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
GPG_PASS_FILE="${GPG_PASS_FILE:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version=*) VERSION="${1#--version=}"; shift ;;
    --release=*) RELEASE="${1#--release=}"; shift ;;
    --channel=*) CHANNEL="${1#--channel=}"; shift ;;
    --arch=*) ARCH="${1#--arch=}"; shift ;;
    --out-dir=*) OUT_DIR="${1#--out-dir=}"; shift ;;
    --gpg-key=*) GPG_KEY_ID="${1#--gpg-key=}"; shift ;;
    --gpg-pass-file=*) GPG_PASS_FILE="${1#--gpg-pass-file=}"; shift ;;
    *) echo "build-rpm: unknown flag $1" >&2; exit 1 ;;
  esac
done

case "$ARCH" in
  x86_64|amd64) RPM_ARCH="x86_64"; GOARCH="amd64" ;;
  aarch64|arm64) RPM_ARCH="aarch64"; GOARCH="arm64" ;;
  *) echo "build-rpm: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

# RPM ~ sort ensures 0.3.0~beta.1 < 0.3.0 cleanly inside DNF EVR comparison.
RPM_VER="${VERSION//-/\~}"
WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

mkdir -p "${WORK}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

echo "== Building static Go binaries (version=${VERSION} arch=${GOARCH})"
BIN_STAGE="${WORK}/SOURCES/ultrapanel-${RPM_VER}/bin"
DEPLOY_STAGE="${WORK}/SOURCES/ultrapanel-${RPM_VER}/deploy/el10"
mkdir -p "$BIN_STAGE" "$DEPLOY_STAGE"

LDFLAGS="-s -w -X github.com/10corp/ultrapanel/internal/version.Version=${VERSION}"
GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o "$BIN_STAGE/" ./cmd/...
cp -a deploy/el10/. "$DEPLOY_STAGE/"

tar -C "${WORK}/SOURCES" -czf "${WORK}/SOURCES/ultrapanel-${RPM_VER}.tar.gz" "ultrapanel-${RPM_VER}"

cat > "${WORK}/SPECS/ultrapanel.spec" <<SPEC
%define up_ver ${VERSION}
%global debug_package %{nil}

Name:           ultrapanel
Version:        ${RPM_VER}
Release:        ${RELEASE}.el10
Summary:        UltraPanel Control Plane, Agent Broker, CLI, and EL10 Deployment Stack
License:        Proprietary
URL:            https://github.com/10corp/ultrapanel
Source0:        ultrapanel-${RPM_VER}.tar.gz

Requires:       policycoreutils-python-utils
BuildArch:      ${RPM_ARCH}

%description
UltraPanel rootless multi-tenant EL10 hosting control panel, split-privilege host broker
(panel-agent), control plane (panel-api), CLI (ultracli), and migration utilities.

%prep
%setup -q -n ultrapanel-${RPM_VER}

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}/opt/ultrapanel/releases/%{up_ver}/bin
install -d -m 0755 %{buildroot}/opt/ultrapanel/releases/%{up_ver}/deploy/el10
install -d -m 0755 %{buildroot}/etc/systemd/system
install -d -m 0755 %{buildroot}/usr/sbin

for b in panel-api panel-agent ultracli pkgacct restorepkg; do
  install -m 0755 "bin/\${b}" "%{buildroot}/opt/ultrapanel/releases/%{up_ver}/bin/\${b}"
done
cp -a deploy/el10/. "%{buildroot}/opt/ultrapanel/releases/%{up_ver}/deploy/el10/"
install -m 0644 deploy/el10/ultrapanel-api.service %{buildroot}/etc/systemd/system/ultrapanel-api.service
install -m 0644 deploy/el10/ultrapanel-agent.service %{buildroot}/etc/systemd/system/ultrapanel-agent.service
install -m 0644 deploy/el10/ultrapanel-upcp.service %{buildroot}/etc/systemd/system/ultrapanel-upcp.service
install -m 0644 deploy/el10/ultrapanel-upcp.timer %{buildroot}/etc/systemd/system/ultrapanel-upcp.timer
install -m 0755 deploy/el10/check-web.sh %{buildroot}/usr/sbin/ultrapanel-check-web

%post
set -e
if command -v semanage >/dev/null 2>&1; then
  semanage fcontext -a -t bin_t '/opt/ultrapanel/releases/[^/]+/bin(/.*)?' 2>/dev/null || \
    semanage fcontext -m -t bin_t '/opt/ultrapanel/releases/[^/]+/bin(/.*)?' || true
fi
tmp_cur="\$(mktemp -u /opt/ultrapanel/.current.tmp-XXXXXX)"
ln -s "releases/%{up_ver}" "\$tmp_cur"
mv -Tf "\$tmp_cur" /opt/ultrapanel/current
if command -v restorecon >/dev/null 2>&1; then
  restorecon -RF /opt/ultrapanel /etc/systemd/system/ultrapanel-*.service /etc/systemd/system/ultrapanel-*.timer /usr/sbin/ultrapanel-check-web || true
fi
for b in panel-api panel-agent ultracli pkgacct restorepkg; do
  if [ -x "/opt/ultrapanel/current/bin/\${b}" ]; then
    tmp_s="\$(mktemp -u "/usr/sbin/.\${b}.tmp-XXXXXX")"
    ln -s "/opt/ultrapanel/current/bin/\${b}" "\$tmp_s"
    mv -Tf "\$tmp_s" "/usr/sbin/\${b}"
    command -v restorecon >/dev/null 2>&1 && restorecon "/usr/sbin/\${b}" || true
  fi
done
systemctl daemon-reload >/dev/null 2>&1 || true
if [ "\${1:-0}" -ge 2 ] && [ -r /etc/ultrapanel/migrator.env ] && [ -s /etc/ultrapanel/migrator.env ] && [ -x /usr/sbin/ultracli ]; then
  if ! systemctl cat postgresql-19 >/dev/null 2>&1 || systemctl is-active -q postgresql-19; then
    /usr/sbin/ultracli migrate -env /etc/ultrapanel/migrator.env >/dev/null 2>&1 || true
  fi
fi

%files
%defattr(-,root,root,-)
/opt/ultrapanel/releases/%{up_ver}
/etc/systemd/system/ultrapanel-api.service
/etc/systemd/system/ultrapanel-agent.service
/etc/systemd/system/ultrapanel-upcp.service
/etc/systemd/system/ultrapanel-upcp.timer
/usr/sbin/ultrapanel-check-web
SPEC

command -v rpmbuild >/dev/null 2>&1 || {
  echo "build-rpm: rpmbuild not installed (install rpm-build on EL10 to emit .rpm); spec staged at ${WORK}/SPECS/ultrapanel.spec" >&2
  exit 1
}

rpmbuild --define "_topdir ${WORK}" \
  --define "_source_filedigest_algorithm 8" \
  --define "_binary_filedigest_algorithm 8" \
  -bb "${WORK}/SPECS/ultrapanel.spec"
RPM_OUT="$(find "${WORK}/RPMS" -type f -name '*.rpm' | head -n 1)"
[ -n "$RPM_OUT" ] || { echo "build-rpm: no RPM produced" >&2; exit 1; }

DEST_RPM="${OUT_DIR}/$(basename "$RPM_OUT")"
cp -f "$RPM_OUT" "$DEST_RPM"
if [ -n "$GPG_KEY_ID" ]; then
  sign_rpm_file "$DEST_RPM" "$GPG_KEY_ID"
fi
(
  cd "$OUT_DIR"
  sha512sum "$(basename "$DEST_RPM")" > "$(basename "$DEST_RPM").sha512"
)
echo "Built verified RPM: ${DEST_RPM} (+ .sha512)"
