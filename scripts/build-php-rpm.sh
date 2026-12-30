#!/bin/bash
# Builds custom hardened PHP-FPM + CLI RPMs (7.4 - 8.6+) from official or patched PHP source
# tarballs without any Remi or third-party binary RPM dependency, packaged cleanly under
# /opt/ultrapanel/php/<XY>/ for https://repo.10corp.com/el10.
#
# Examples:
#   GPG_KEY_ID=<KEYID> sudo bash scripts/build-php-rpm.sh --all --out-dir=/srv/custom-rpms
#   GPG_KEY_ID=<KEYID> sudo bash scripts/build-php-rpm.sh --version=8.4 --out-dir=/srv/custom-rpms
#   sudo bash scripts/build-php-rpm.sh --version=7.4 --full-version=7.4.33 --tarball=/srv/php-sources/php-7.4.33-sec.tar.xz --sha256=<HEX>
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
. "${SCRIPT_DIR}/repo-lib.sh"

VERSIONS=""
SINGLE_VERSION=""
FULL_VERSION_OVERRIDE=""
TARBALL_OVERRIDE=""
SHA256_OVERRIDE=""
SHA512_OVERRIDE=""
PATCHES_DIR="${PATCHES_DIR:-/srv/php-patches}"
SOURCES_DIR="${SOURCES_DIR:-/var/cache/ultrapanel-php-src}"
OUT_DIR="${OUT_DIR:-/srv/custom-rpms}"
RELEASE="${RELEASE:-1}"
ARCH="${ARCH:-$(uname -m)}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
GPG_PASS_FILE="${GPG_PASS_FILE:-}"
PHP_GPG_KEYRING="${PHP_GPG_KEYRING:-}"
REQUIRE_PHP_GPG="${REQUIRE_PHP_GPG:-no}"
OPENSSL11_VER="${OPENSSL11_VER:-1.1.1w}"
OPENSSL11_TARBALL="${OPENSSL11_TARBALL:-}"
OPENSSL11_SHA256="${OPENSSL11_SHA256:-}"
REDIS_74_VER="${REDIS_74_VER:-5.3.7}"
REDIS_8X_VER="${REDIS_8X_VER:-6.1.0}"
APCU_VER="${APCU_VER:-5.1.24}"
INSTALL_DEPS="${INSTALL_DEPS:-yes}"
_WORK_DIRS=()
cleanup_work_dirs() {
  local d
  for d in "${_WORK_DIRS[@]:-}"; do
    [ -z "$d" ] || rm -rf "$d"
  done
}
trap cleanup_work_dirs EXIT

usage() {
  cat <<'USAGE'
UltraPanel Custom Hardened PHP RPM Builder (Zero-Remi, EL10)

Usage:
  scripts/build-php-rpm.sh [options]

Options:
  --all                         Build default PHP matrix (7.4 8.0 8.1 8.2 8.3 8.4 8.5 8.6)
  --version=X.Y                 Build one PHP minor branch (e.g. 7.4, 8.4, 8.6, 8.7)
  --versions="7.4 8.4 ..."      Build space-separated PHP branches
  --full-version=X.Y.Z          Exact upstream/patched version (default per branch; required for 8.7+)
  --tarball=FILE                Local PHP source archive (.tar.xz or .tar.gz) for custom security-patched builds
  --sha256=HEX                  Expected SHA-256 checksum for --tarball / downloaded PHP source
  --sha512=HEX                  Expected SHA-512 checksum for --tarball / downloaded PHP source
  --php-gpg-keyring=FILE        Optional GPG keyring verifying php.net .asc signatures
  --require-php-gpg             Fail if official .asc signature cannot be verified
  --patches-dir=DIR             Optional directory with <X.Y>/*.patch applied cleanly before configure
  --sources-dir=DIR             Cached PHP/PECL/OpenSSL source tarball directory (default: /var/cache/ultrapanel-php-src)
  --out-dir=DIR                 Output RPM directory (default: /srv/custom-rpms)
  --release=N                   RPM release number before .el10 (default: 1)
  --arch=x86_64|aarch64         Target RPM architecture (default: host arch)
  --gpg-key=KEYID               Sign output RPMs with rpmsign using KEYID
  --gpg-pass-file=FILE          GPG passphrase file (or systemd LoadCredential=gpg_pass)
  --openssl11-tarball=FILE      Optional local OpenSSL 1.1.1w tarball (used isolated inside prefix for PHP 7.4/8.0)
  --openssl11-sha256=HEX        Expected SHA-256 for OpenSSL 1.1.1w tarball
  --no-install-deps             Skip running dnf builddep installation
  -h, --help                    Show help and exit
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --all)                  VERSIONS="7.4 8.0 8.1 8.2 8.3 8.4 8.5 8.6"; shift ;;
    --version=*)            SINGLE_VERSION="${1#--version=}"; shift ;;
    --versions=*)           VERSIONS="${1#--versions=}"; shift ;;
    --full-version=*)       FULL_VERSION_OVERRIDE="${1#--full-version=}"; shift ;;
    --tarball=*)            TARBALL_OVERRIDE="${1#--tarball=}"; shift ;;
    --sha256=*)             SHA256_OVERRIDE="${1#--sha256=}"; shift ;;
    --sha512=*)             SHA512_OVERRIDE="${1#--sha512=}"; shift ;;
    --php-gpg-keyring=*)    PHP_GPG_KEYRING="${1#--php-gpg-keyring=}"; shift ;;
    --require-php-gpg)      REQUIRE_PHP_GPG=yes; shift ;;
    --patches-dir=*)        PATCHES_DIR="${1#--patches-dir=}"; shift ;;
    --sources-dir=*)        SOURCES_DIR="${1#--sources-dir=}"; shift ;;
    --out-dir=*)            OUT_DIR="${1#--out-dir=}"; shift ;;
    --release=*)            RELEASE="${1#--release=}"; shift ;;
    --arch=*)               ARCH="${1#--arch=}"; shift ;;
    --gpg-key=*)            GPG_KEY_ID="${1#--gpg-key=}"; shift ;;
    --gpg-pass-file=*)      GPG_PASS_FILE="${1#--gpg-pass-file=}"; shift ;;
    --openssl11-tarball=*)  OPENSSL11_TARBALL="${1#--openssl11-tarball=}"; shift ;;
    --openssl11-sha256=*)   OPENSSL11_SHA256="${1#--openssl11-sha256=}"; shift ;;
    --no-install-deps)      INSTALL_DEPS=no; shift ;;
    -h|--help)              usage; exit 0 ;;
    *) echo "build-php-rpm: unknown flag $1" >&2; exit 1 ;;
  esac
done

if [ -n "$SINGLE_VERSION" ]; then
  VERSIONS="$SINGLE_VERSION"
elif [ -z "$VERSIONS" ]; then
  VERSIONS="8.4"
fi

case "$ARCH" in
  x86_64|amd64)   RPM_ARCH="x86_64"; OPENSSL_TARGET="linux-x86_64" ;;
  aarch64|arm64)  RPM_ARCH="aarch64"; OPENSSL_TARGET="linux-aarch64" ;;
  *) echo "build-php-rpm: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

[ "$(id -u)" = 0 ] || [ "$INSTALL_DEPS" = no ] || {
  echo "build-php-rpm: run as root or pass --no-install-deps when builddeps are preinstalled" >&2
  exit 1
}

if [ "$INSTALL_DEPS" = yes ] && command -v dnf >/dev/null 2>&1; then
  dnf -y install rpm-build rpm-sign gcc gcc-c++ make autoconf automake bison re2c pkgconf-pkg-config \
    tar xz bzip2 gzip curl ca-certificates perl-core perl-FindBin \
    libxml2-devel openssl-devel sqlite-devel libcurl-devel oniguruma-devel libzip-devel \
    libicu-devel libsodium-devel libjpeg-turbo-devel libwebp-devel freetype-devel libpng-devel \
    libxslt-devel libedit-devel gettext-devel zlib-devel
fi

mkdir -p "$SOURCES_DIR" "$OUT_DIR"

default_full_version() {
  case "$1" in
    7.4) echo "7.4.33" ;;
    8.0) echo "8.0.30" ;;
    8.1) echo "8.1.32" ;;
    8.2) echo "8.2.28" ;;
    8.3) echo "8.3.19" ;;
    8.4) echo "8.4.5" ;;
    8.5) echo "8.5.0" ;;
    8.6) echo "8.6.0" ;;
    *)   return 1 ;;
  esac
}

verify_checksum() {
  local file=$1 sha256=${2:-} sha512=${3:-}
  if [ -n "$sha512" ]; then
    printf '%s  %s\n' "$sha512" "$file" | sha512sum -c - >/dev/null
  fi
  if [ -n "$sha256" ]; then
    printf '%s  %s\n' "$sha256" "$file" | sha256sum -c - >/dev/null
  fi
}

fetch_if_missing() {
  local url=$1 dest=$2
  [ -s "$dest" ] && return 0
  curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "${dest}.part"
  mv -f "${dest}.part" "$dest"
}

prepare_openssl11() {
  local out_tar=$1
  if [ -n "$OPENSSL11_TARBALL" ]; then
    [ -f "$OPENSSL11_TARBALL" ] || { echo "build-php-rpm: missing --openssl11-tarball=$OPENSSL11_TARBALL" >&2; exit 1; }
    cp -f "$OPENSSL11_TARBALL" "$out_tar"
  else
    fetch_if_missing "https://www.openssl.org/source/openssl-${OPENSSL11_VER}.tar.gz" "$out_tar"
    if [ -z "$OPENSSL11_SHA256" ]; then
      local sha_url="https://www.openssl.org/source/openssl-${OPENSSL11_VER}.tar.gz.sha256"
      OPENSSL11_SHA256="$(curl --proto '=https' --tlsv1.2 -fsSL "$sha_url" | awk '{print $1}')"
    fi
  fi
  if [ -n "$OPENSSL11_SHA256" ]; then
    verify_checksum "$out_tar" "$OPENSSL11_SHA256" ""
  fi
}

build_one_php() {
  local branch=$1
  [[ "$branch" =~ ^(7\.4|[89]\.[0-9]{1,2})$ ]] || {
    echo "build-php-rpm: invalid PHP branch '$branch' (expected e.g. 7.4 or 8.4)" >&2
    exit 1
  }
  local major="${branch%%.*}" minor="${branch##*.}" tag="${branch//./}"
  local full_ver="$FULL_VERSION_OVERRIDE"
  if [ -z "$full_ver" ]; then
    full_ver="$(default_full_version "$branch" || true)"
    [ -n "$full_ver" ] || {
      echo "build-php-rpm: pass --full-version=X.Y.Z for PHP branch '$branch'" >&2
      exit 1
    }
  fi

  local pecl_redis_ver="$REDIS_8X_VER"
  [ "$tag" -lt 80 ] && pecl_redis_ver="$REDIS_74_VER"

  local prefix="/opt/ultrapanel/php/${tag}"
  local php_tar="${SOURCES_DIR}/php-${full_ver}.tar.xz"
  local php_tar_name="php-${full_ver}.tar.xz"
  if [ -n "$TARBALL_OVERRIDE" ]; then
    [ -f "$TARBALL_OVERRIDE" ] || { echo "build-php-rpm: missing --tarball=$TARBALL_OVERRIDE" >&2; exit 1; }
    php_tar_name="$(basename "$TARBALL_OVERRIDE")"
    php_tar="${SOURCES_DIR}/${php_tar_name}"
    cp -f "$TARBALL_OVERRIDE" "$php_tar"
  else
    fetch_if_missing "https://www.php.net/distributions/php-${full_ver}.tar.xz" "$php_tar"
    if [ "$REQUIRE_PHP_GPG" = yes ] || [ -n "$PHP_GPG_KEYRING" ]; then
      fetch_if_missing "https://www.php.net/distributions/php-${full_ver}.tar.xz.asc" "${php_tar}.asc"
      if [ -n "$PHP_GPG_KEYRING" ]; then
        gpgv --keyring "$PHP_GPG_KEYRING" "${php_tar}.asc" "$php_tar"
      else
        gpg --verify "${php_tar}.asc" "$php_tar"
      fi
    fi
  fi
  verify_checksum "$php_tar" "$SHA256_OVERRIDE" "$SHA512_OVERRIDE"

  local redis_tar="${SOURCES_DIR}/redis-${pecl_redis_ver}.tgz"
  local apcu_tar="${SOURCES_DIR}/apcu-${APCU_VER}.tgz"
  fetch_if_missing "https://pecl.php.net/get/redis-${pecl_redis_ver}.tgz" "$redis_tar"
  fetch_if_missing "https://pecl.php.net/get/apcu-${APCU_VER}.tgz" "$apcu_tar"

  local work
  work="$(mktemp -d)"
  _WORK_DIRS+=("$work")
  trap "rm -rf '$work'" RETURN
  mkdir -p "${work}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

  cp -f "$php_tar" "${work}/SOURCES/${php_tar_name}"
  cp -f "$redis_tar" "${work}/SOURCES/redis-${pecl_redis_ver}.tgz"
  cp -f "$apcu_tar" "${work}/SOURCES/apcu-${APCU_VER}.tgz"

  local use_openssl11="no" openssl_src=""
  if [ "$major" -eq 7 ] || { [ "$major" -eq 8 ] && [ "$minor" -lt 1 ]; }; then
    use_openssl11="yes"
    openssl_src="${SOURCES_DIR}/openssl-${OPENSSL11_VER}.tar.gz"
    prepare_openssl11 "$openssl_src"
    cp -f "$openssl_src" "${work}/SOURCES/openssl-${OPENSSL11_VER}.tar.gz"
  fi

  local opcache_flag="--enable-opcache" opcache_builtin="no"
  if [ "$major" -gt 8 ] || { [ "$major" -eq 8 ] && [ "$minor" -ge 5 ]; }; then
    opcache_flag=""
    opcache_builtin="yes"
  fi

  local gcc_compat=""
  if [ "$major" -eq 7 ] || { [ "$major" -eq 8 ] && [ "$minor" -lt 4 ]; }; then
    gcc_compat="-std=gnu17 -Wno-error=incompatible-pointer-types -Wno-error=int-conversion -Wno-error=implicit-function-declaration"
  fi

  local patch_tar=""
  if [ -d "${PATCHES_DIR}/${branch}" ] && compgen -G "${PATCHES_DIR}/${branch}/*.patch" >/dev/null; then
    mkdir -p "${work}/patches"
    cp -f "${PATCHES_DIR}/${branch}/"*.patch "${work}/patches/"
    tar -C "${work}" -czf "${work}/SOURCES/local-patches.tar.gz" patches
    patch_tar="local-patches.tar.gz"
  fi

  local spec="${work}/SPECS/ultrapanel-php${tag}.spec"
  cat > "$spec" <<SPEC
%global debug_package %{nil}
%define _source_filedigest_algorithm 8
%define _binary_filedigest_algorithm 8
%define _topdir ${work}
%define php_tag ${tag}
%define php_branch ${branch}
%define php_full ${full_ver}
%define php_prefix ${prefix}
SPEC

  if [ "$use_openssl11" = yes ]; then
    cat >> "$spec" <<'SPEC'
%global __requires_exclude ^(libssl|libcrypto)\.so\.1\.1
%global __provides_exclude_from ^%{php_prefix}/openssl/.*\.so
SPEC
  fi

  cat >> "$spec" <<SPEC

Name:           ultrapanel-php%{php_tag}
Version:        %{php_full}
Release:        ${RELEASE}.el10
Summary:        UltraPanel Hardened Custom PHP %{php_branch} Runtime (No Remi)
License:        PHP-3.01
URL:            https://repo.10corp.com/el10
Source0:        ${php_tar_name}
Source1:        redis-${pecl_redis_ver}.tgz
Source2:        apcu-${APCU_VER}.tgz
SPEC

  if [ "$use_openssl11" = yes ]; then
    echo "Source3:        openssl-${OPENSSL11_VER}.tar.gz" >> "$spec"
  fi
  if [ -n "$patch_tar" ]; then
    echo "Source4:        ${patch_tar}" >> "$spec"
  fi

  cat >> "$spec" <<SPEC
Provides:       ultrapanel-php%{php_tag} = %{version}-%{release}
Provides:       ultrapanel-php(%{php_branch}) = %{version}
BuildArch:      ${RPM_ARCH}

%description
UltraPanel isolated custom-compiled PHP %{php_branch} (%{php_full}) FPM/CLI runtime
built strictly from verified PHP sources with hardened compiler flags, bundled PECL
redis/apcu, and security INI defaults for rootless Quadlet containers.

%prep
rm -rf "%{_builddir}/php-src"
mkdir -p "%{_builddir}/php-src"
tar -xf "%{SOURCE0}" -C "%{_builddir}/php-src" --strip-components=1
SPEC

  if [ -n "$patch_tar" ]; then
    cat >> "$spec" <<'SPEC'
tar -xf "%{SOURCE4}" -C "%{_builddir}"
for p in "%{_builddir}"/patches/*.patch; do
  [ -e "$p" ] || continue
  patch -d "%{_builddir}/php-src" -p1 < "$p"
done
SPEC
  fi

  cat >> "$spec" <<SPEC

%build
set -euo pipefail
export CFLAGS="-O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wformat -Wformat-security ${gcc_compat}"
export CXXFLAGS="-O2 -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=3"
export LDFLAGS="-Wl,-z,relro,-z,now -pie"
SPEC

  if [ "$use_openssl11" = yes ]; then
    cat >> "$spec" <<SPEC
rm -rf "%{_builddir}/openssl-src"
mkdir -p "%{_builddir}/openssl-src"
tar -xf "%{SOURCE3}" -C "%{_builddir}/openssl-src" --strip-components=1
cd "%{_builddir}/openssl-src"
./Configure --prefix="%{php_prefix}/openssl" --openssldir="%{php_prefix}/openssl" -fPIC shared ${OPENSSL_TARGET}
make -j"\$(nproc)"
# Temporarily install bundled OpenSSL 1.1 headers/libs cleanly inside buildroot and symlink for linking
rm -rf "%{buildroot}%{php_prefix}/openssl"
make DESTDIR="%{buildroot}" install_sw
mkdir -p "%{_builddir}/ossl-stage"
cp -a "%{buildroot}%{php_prefix}/openssl/." "%{_builddir}/ossl-stage/"
export PKG_CONFIG_PATH="%{_builddir}/ossl-stage/lib/pkgconfig:\${PKG_CONFIG_PATH:-}"
export LDFLAGS="\${LDFLAGS} -L%{_builddir}/ossl-stage/lib -Wl,-rpath,%{php_prefix}/openssl/lib"
export CPPFLAGS="-I%{_builddir}/ossl-stage/include"
OPENSSL_CFG="--with-openssl=%{_builddir}/ossl-stage"
SPEC
  else
    cat >> "$spec" <<'SPEC'
OPENSSL_CFG="--with-openssl"
SPEC
  fi

  cat >> "$spec" <<SPEC

cd "%{_builddir}/php-src"
./configure \\
  --prefix="%{php_prefix}" \\
  --sysconfdir="%{php_prefix}/etc" \\
  --with-config-file-path="%{php_prefix}/etc" \\
  --with-config-file-scan-dir="%{php_prefix}/etc/php.d" \\
  --enable-fpm \\
  --with-fpm-user=nobody \\
  --with-fpm-group=nobody \\
  --disable-cgi \\
  --disable-phpdbg \\
  --enable-mysqlnd \\
  --with-mysqli=mysqlnd \\
  --with-pdo-mysql=mysqlnd \\
  "\${OPENSSL_CFG}" \\
  --with-curl \\
  --with-sodium \\
  --with-zlib \\
  --with-zip \\
  --enable-gd \\
  --with-webp \\
  --with-jpeg \\
  --with-freetype \\
  --enable-mbstring \\
  --enable-intl \\
  --enable-bcmath \\
  --enable-soap \\
  --enable-exif \\
  --enable-pcntl \\
  --enable-sockets \\
  --with-xsl \\
  --with-gettext \\
  --with-libedit \\
  ${opcache_flag}

make -j"\$(nproc)"

%install
set -euo pipefail
cd "%{_builddir}/php-src"
make INSTALL_ROOT="%{buildroot}" install
install -d -m 0755 "%{buildroot}%{php_prefix}/etc/php.d"

PHP_BIN="%{buildroot}%{php_prefix}/bin/php"
PHPIZE_BIN="%{buildroot}%{php_prefix}/bin/phpize"
PHPCONF_BIN="%{buildroot}%{php_prefix}/bin/php-config"
EXT_DIR="%{php_prefix}/lib/php/extensions"
[ -d "%{buildroot}%{php_prefix}/lib64/php/extensions" ] && EXT_DIR="%{php_prefix}/lib64/php/extensions"
REAL_EXT_DIR="\$(ls -d "%{buildroot}\${EXT_DIR}/"* | head -n 1)"
REAL_EXT_NAME="\$(basename "\$REAL_EXT_DIR")"
TARGET_EXT_REL="\${EXT_DIR}/\${REAL_EXT_NAME}"

SPEC

  if [ "$use_openssl11" = yes ]; then
    cat >> "$spec" <<'SPEC'
export LD_LIBRARY_PATH="%{buildroot}%{php_prefix}/openssl/lib:${LD_LIBRARY_PATH:-}"
SPEC
  fi

  cat >> "$spec" <<'SPEC'
# Fix staged php-config/phpize prefixes cleanly so PECL builds install directly into buildroot
STAGE_PHP_CFG="%{_builddir}/php-config-stage"
STAGE_PHPIZE="%{_builddir}/phpize-stage"
sed "s|%{php_prefix}|%{buildroot}%{php_prefix}|g" "$PHPCONF_BIN" > "$STAGE_PHP_CFG"
sed "s|%{php_prefix}|%{buildroot}%{php_prefix}|g" "$PHPIZE_BIN" > "$STAGE_PHPIZE"
chmod 0755 "$STAGE_PHP_CFG" "$STAGE_PHPIZE"
for pecl_pkg in "apcu:%{SOURCE2}" "redis:%{SOURCE1}"; do
  name="${pecl_pkg%%:*}"
  src="${pecl_pkg#*:}"
  mkdir -p "%{_builddir}/pecl-${name}"
  tar -xf "$src" -C "%{_builddir}/pecl-${name}" --strip-components=1
  cd "%{_builddir}/pecl-${name}"
  "$STAGE_PHPIZE"
  ./configure --with-php-config="$STAGE_PHP_CFG"
  make -j"$(nproc)"
  install -m 0755 "modules/${name}.so" "${REAL_EXT_DIR}/${name}.so"
done

# Base php.ini + hardened drop-in INI files
cp -f "%{_builddir}/php-src/php.ini-production" "%{buildroot}%{php_prefix}/etc/php.ini"
printf '%s\n' \
  'opcache.enable = 1' \
  'opcache.memory_consumption = 128' \
  'opcache.max_accelerated_files = 20000' \
  'max_input_vars = 3000' \
  >> "%{buildroot}%{php_prefix}/etc/php.ini"
SPEC

  if [ "$opcache_builtin" != yes ]; then
    cat >> "$spec" <<'SPEC'
printf '%s\n' 'zend_extension=opcache.so' > "%{buildroot}%{php_prefix}/etc/php.d/10-opcache.ini"
SPEC
  fi

  cat >> "$spec" <<'SPEC'
printf '%s\n' 'extension=apcu.so' 'apc.shm_size = 32M' > "%{buildroot}%{php_prefix}/etc/php.d/20-apcu.ini"
printf '%s\n' 'extension=redis.so' > "%{buildroot}%{php_prefix}/etc/php.d/30-redis.ini"
printf '%s\n' \
  'expose_php = Off' \
  'enable_dl = Off' \
  'allow_url_include = Off' \
  'session.cookie_httponly = 1' \
  'session.cookie_samesite = Lax' \
  'session.use_strict_mode = 1' \
  'mysqli.default_socket = /run/mysqld/mysqld.sock' \
  'pdo_mysql.default_socket = /run/mysqld/mysqld.sock' \
  > "%{buildroot}%{php_prefix}/etc/php.d/99-ultrapanel-hardening.ini"

# Verify compiled modules cleanly against staged buildroot php-fpm before emitting RPM
MODS_REAL="$(env -i PHP_INI_SCAN_DIR="%{buildroot}%{php_prefix}/etc/php.d" \
  LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" \
  "%{buildroot}%{php_prefix}/sbin/php-fpm" \
  -c "%{buildroot}%{php_prefix}/etc/php.ini" \
  -d extension_dir="${REAL_EXT_DIR}" \
  -m)"
for m in redis mysqli pdo_mysql gd intl mbstring xml dom zip sodium curl 'Zend OPcache'; do
  printf '%s\n' "$MODS_REAL" | grep -qix "$m" || { echo "Built PHP %{php_branch} lacks required module: $m" >&2; exit 1; }
done

%files
%defattr(-,root,root,-)
%{php_prefix}
SPEC

  echo "== Building ultrapanel-php${tag} (${full_ver}-${RELEASE}.el10.${RPM_ARCH})"
  rpmbuild --define "_topdir ${work}" \
    --define "_source_filedigest_algorithm 8" \
    --define "_binary_filedigest_algorithm 8" \
    -bb "$spec"

  local built_rpm out_rpm
  built_rpm="$(find "${work}/RPMS" -type f -name '*.rpm' | head -n 1)"
  [ -n "$built_rpm" ] || { echo "build-php-rpm: rpmbuild produced no RPM for $branch" >&2; exit 1; }
  out_rpm="${OUT_DIR}/$(basename "$built_rpm")"
  cp -f "$built_rpm" "$out_rpm"
  sign_rpm_file "$out_rpm" "$GPG_KEY_ID"
  (
    cd "$OUT_DIR"
    sha512sum "$(basename "$out_rpm")" > "$(basename "$out_rpm").sha512"
  )
  echo "   Built: ${out_rpm}"
}

for branch in $VERSIONS; do
  build_one_php "$branch"
done
