#!/bin/bash
# Builds rolling latest Caddy + Coraza WAF v2 + CrowdSec HTTP bouncer via xcaddy and
# packages OWASP Coraza CRS as signed SHA-512 EL10 RPMs (`ultrapanel-caddy`,
# `ultrapanel-coraza-crs`) for https://repo.10corp.com/el10.
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
. "${SCRIPT_DIR}/repo-lib.sh"

CADDY_VERSION="${CADDY_VERSION:-latest}"
CORAZA_VERSION="${CORAZA_VERSION:-latest}"
CROWDSEC_VERSION="${CROWDSEC_VERSION:-latest}"
CRS_VERSION="${CRS_VERSION:-v4.11.0}"
CRS_SHA256="${CRS_SHA256:-}"
RELEASE="${RELEASE:-1}"
ARCH="${ARCH:-$(uname -m)}"
OUT_DIR="${OUT_DIR:-/srv/custom-rpms}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
GPG_PASS_FILE="${GPG_PASS_FILE:-}"
INSTALL_DEPS="${INSTALL_DEPS:-yes}"

usage() {
  cat <<'USAGE'
UltraPanel Rolling Caddy + Coraza WAF + CRS RPM Builder (EL10)

Usage:
  scripts/build-caddy-rpm.sh [options]

Options:
  --caddy-version=VER     Caddy module version/tag or 'latest' (default: latest)
  --coraza-version=VER    coraza-caddy/v2 version/tag or 'latest' (default: latest)
  --crowdsec-version=VER  caddy-crowdsec-bouncer version/tag or 'latest' (default: latest)
  --crs-version=TAG       OWASP Coraza CRS tag (default: v4.11.0)
  --crs-sha256=HEX        Optional expected SHA-256 checksum of CRS archive
  --release=N             RPM release before .el10 (default: 1)
  --arch=x86_64|aarch64   Target RPM arch (default: host arch)
  --out-dir=DIR           Output directory (default: /srv/custom-rpms)
  --gpg-key=KEYID         Sign output RPMs with rpmsign using KEYID
  --gpg-pass-file=FILE    GPG passphrase file (or systemd LoadCredential=gpg_pass)
  --no-install-deps       Skip installing rpm-build/golang via dnf
  -h, --help              Show help and exit
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --caddy-version=*)    CADDY_VERSION="${1#--caddy-version=}"; shift ;;
    --coraza-version=*)   CORAZA_VERSION="${1#--coraza-version=}"; shift ;;
    --crowdsec-version=*) CROWDSEC_VERSION="${1#--crowdsec-version=}"; shift ;;
    --crs-version=*)      CRS_VERSION="${1#--crs-version=}"; shift ;;
    --crs-sha256=*)       CRS_SHA256="${1#--crs-sha256=}"; shift ;;
    --release=*)          RELEASE="${1#--release=}"; shift ;;
    --arch=*)             ARCH="${1#--arch=}"; shift ;;
    --out-dir=*)          OUT_DIR="${1#--out-dir=}"; shift ;;
    --gpg-key=*)          GPG_KEY_ID="${1#--gpg-key=}"; shift ;;
    --gpg-pass-file=*)    GPG_PASS_FILE="${1#--gpg-pass-file=}"; shift ;;
    --no-install-deps)    INSTALL_DEPS=no; shift ;;
    -h|--help)            usage; exit 0 ;;
    *) echo "build-caddy-rpm: unknown flag $1" >&2; exit 1 ;;
  esac
done

case "$ARCH" in
  x86_64|amd64)   RPM_ARCH="x86_64"; GOARCH="amd64" ;;
  aarch64|arm64)  RPM_ARCH="aarch64"; GOARCH="arm64" ;;
  *) echo "build-caddy-rpm: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

if [ "$INSTALL_DEPS" = yes ] && command -v dnf >/dev/null 2>&1; then
  [ "$(id -u)" = 0 ] || { echo "build-caddy-rpm: run as root or pass --no-install-deps" >&2; exit 1; }
  dnf -y install rpm-build rpm-sign golang git curl tar gzip
fi

WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
mkdir -p "${WORK}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,bin,crs} "$OUT_DIR"

echo "== Installing xcaddy and building Caddy (${CADDY_VERSION}) + Coraza WAF + CrowdSec Bouncer (GOARCH=${GOARCH})"
export GOBIN="${WORK}/bin"
export PATH="${GOBIN}:${PATH}"
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

CORAZA_MOD="github.com/corazawaf/coraza-caddy/v2"
[ "$CORAZA_VERSION" = "latest" ] || CORAZA_MOD="${CORAZA_MOD}@${CORAZA_VERSION}"
CROWDSEC_MOD="github.com/hslatman/caddy-crowdsec-bouncer"
[ "$CROWDSEC_VERSION" = "latest" ] || CROWDSEC_MOD="${CROWDSEC_MOD}@${CROWDSEC_VERSION}"

XCADDY_ARGS=(build)
[ "$CADDY_VERSION" = "latest" ] || XCADDY_ARGS+=("$CADDY_VERSION")
XCADDY_ARGS+=(--output "${WORK}/bin/caddy" --with "$CORAZA_MOD" --with "$CROWDSEC_MOD")

GOOS=linux GOARCH="$GOARCH" CGO_ENABLED=0 "${WORK}/bin/xcaddy" "${XCADDY_ARGS[@]}"
chmod 0755 "${WORK}/bin/caddy"

CADDY_RAW_VER="$( "${WORK}/bin/caddy" version 2>/dev/null | awk '{print $1}' | sed 's/^v//' || true )"
if [ -n "$CADDY_RAW_VER" ]; then
  CADDY_RPM_VER="$(printf '%s' "$CADDY_RAW_VER" | tr -cd '0-9A-Za-z.~_')"
else
  CADDY_RPM_VER="2.0.0"
fi
CADDY_RPM_VER="${CADDY_RPM_VER//-/\~}"
[ -n "$CADDY_RPM_VER" ] || CADDY_RPM_VER="2.0.0"

CRS_VER_CLEAN="${CRS_VERSION#v}"
CRS_RPM_VER="${CRS_VER_CLEAN//-/\~}"
CRS_TAR="${WORK}/SOURCES/coraza-crs-${CRS_VERSION}.tar.gz"
curl --proto '=https' --tlsv1.2 -fsSL \
  "https://github.com/coreruleset/coreruleset/archive/refs/tags/${CRS_VERSION}.tar.gz" -o "$CRS_TAR"
if [ -n "$CRS_SHA256" ]; then
  printf '%s  %s\n' "$CRS_SHA256" "$CRS_TAR" | sha256sum -c - >/dev/null
fi
tar -xzf "$CRS_TAR" -C "${WORK}/crs" --strip-components=1
[ -f "${WORK}/crs/crs-setup.conf.example" ] || { echo "build-caddy-rpm: missing crs-setup.conf.example in CRS ${CRS_VERSION}" >&2; exit 1; }

tar -C "${WORK}/bin" -czf "${WORK}/SOURCES/ultrapanel-caddy-${CADDY_RPM_VER}.tar.gz" caddy
tar -C "${WORK}/crs" -czf "${WORK}/SOURCES/ultrapanel-coraza-crs-${CRS_RPM_VER}.tar.gz" .

cat > "${WORK}/SPECS/ultrapanel-caddy.spec" <<SPEC
%global debug_package %{nil}
%define _source_filedigest_algorithm 8
%define _binary_filedigest_algorithm 8
%define _topdir ${WORK}

Name:           ultrapanel-caddy
Version:        ${CADDY_RPM_VER}
Release:        ${RELEASE}.el10
Summary:        UltraPanel Rolling Caddy Edge with Coraza WAF and CrowdSec HTTP Bouncer
License:        Apache-2.0
URL:            https://repo.10corp.com/el10
Source0:        ultrapanel-caddy-${CADDY_RPM_VER}.tar.gz
Provides:       caddy = %{version}-%{release}
BuildArch:      ${RPM_ARCH}

%description
Rolling-latest Caddy HTTP edge compiled cleanly via xcaddy with Coraza WAF v2 and
CrowdSec HTTP bouncer modules for UltraPanel EL10 nodes.

%prep
mkdir -p "%{_builddir}/caddy-bin"
tar -xf "%{SOURCE0}" -C "%{_builddir}/caddy-bin"

%install
rm -rf %{buildroot}
install -D -m 0755 "%{_builddir}/caddy-bin/caddy" %{buildroot}/usr/bin/caddy

%files
%attr(0755,root,root) /usr/bin/caddy
SPEC

cat > "${WORK}/SPECS/ultrapanel-coraza-crs.spec" <<SPEC
%global debug_package %{nil}
%define _source_filedigest_algorithm 8
%define _binary_filedigest_algorithm 8
%define _topdir ${WORK}

Name:           ultrapanel-coraza-crs
Version:        ${CRS_RPM_VER}
Release:        ${RELEASE}.el10
Summary:        OWASP Core Rule Set for UltraPanel Coraza WAF
License:        Apache-2.0
URL:            https://repo.10corp.com/el10
Source0:        ultrapanel-coraza-crs-${CRS_RPM_VER}.tar.gz
BuildArch:      noarch

%description
OWASP Core Rule Set (${CRS_VERSION}) packaged for UltraPanel's Caddy + Coraza WAF edge.

%prep
rm -rf "%{_builddir}/crs-src"
mkdir -p "%{_builddir}/crs-src"
tar -xf "%{SOURCE0}" -C "%{_builddir}/crs-src"

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}/etc/caddy/coraza %{buildroot}/usr/share/coraza-crs/rules
install -m 0644 "%{_builddir}/crs-src/crs-setup.conf.example" %{buildroot}/etc/caddy/coraza/crs-setup.conf
cp -a "%{_builddir}/crs-src/rules/"*.conf "%{_builddir}/crs-src/rules/"*.data %{buildroot}/usr/share/coraza-crs/rules/

%files
%config(noreplace) /etc/caddy/coraza/crs-setup.conf
/usr/share/coraza-crs/rules
SPEC

for spec in "${WORK}/SPECS/ultrapanel-caddy.spec" "${WORK}/SPECS/ultrapanel-coraza-crs.spec"; do
  rpmbuild --define "_topdir ${WORK}" \
    --define "_source_filedigest_algorithm 8" \
    --define "_binary_filedigest_algorithm 8" \
    -bb "$spec"
done

while IFS= read -r -d '' built; do
  dest="${OUT_DIR}/$(basename "$built")"
  cp -f "$built" "$dest"
  sign_rpm_file "$dest" "$GPG_KEY_ID"
  (
    cd "$OUT_DIR"
    sha512sum "$(basename "$dest")" > "$(basename "$dest").sha512"
  )
  echo "Built: ${dest}"
done < <(find "${WORK}/RPMS" -type f -name '*.rpm' -print0)
