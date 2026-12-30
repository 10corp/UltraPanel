#!/bin/bash
# Self-hosted UltraPanel auto-installer (supports Stable & Beta channels, SHA-512 + GPG + Ed25519 verification).
# Example:
#   curl -fsSL https://repo.10corp.com/el10/install.sh -o install.sh
#   sudo bash install.sh --repo-base-url=https://repo.10corp.com/el10 --channel=stable --exclusive-repo --acme-tos
set -euo pipefail

BASE_URL="${REPO_BASE_URL:-https://repo.10corp.com/el10}"
CHANNEL="${UPDATE_CHANNEL:-stable}"
RPM_NAME_OVERRIDE=""
PUBKEY="${ULTRAPANEL_RELEASE_PUBKEY:-}"
REQUIRE_GPG="${ULTRAPANEL_REQUIRE_GPG:-no}"
REPO_CLIENT_CERT="${REPO_CLIENT_CERT:-}"
REPO_CLIENT_KEY="${REPO_CLIENT_KEY:-}"
REPO_CA="${REPO_CA:-}"
FORWARD_ARGS=()

for arg in "$@"; do
  case "$arg" in
    --repo-base-url=*) BASE_URL="${arg#--repo-base-url=}"; FORWARD_ARGS+=("$arg") ;;
    --channel=*)       CHANNEL="${arg#--channel=}"; FORWARD_ARGS+=("$arg") ;;
    --release-pubkey=*) PUBKEY="${arg#--release-pubkey=}"; FORWARD_ARGS+=("$arg") ;;
    --require-gpg)     REQUIRE_GPG=yes ;;
    --exclusive-repo)  REQUIRE_GPG=yes; FORWARD_ARGS+=("$arg") ;;
    --repo-client-cert=*) REPO_CLIENT_CERT="${arg#--repo-client-cert=}"; FORWARD_ARGS+=("$arg") ;;
    --repo-client-key=*)  REPO_CLIENT_KEY="${arg#--repo-client-key=}"; FORWARD_ARGS+=("$arg") ;;
    --repo-ca=*)          REPO_CA="${arg#--repo-ca=}"; FORWARD_ARGS+=("$arg") ;;
    --rpm-name=*)      RPM_NAME_OVERRIDE="${arg#--rpm-name=}" ;;
    --write-vars|--write-vars=*|--help|-h)
      if [ -f setup.sh ]; then exec bash ./setup.sh "$arg"; fi
      FORWARD_ARGS+=("$arg") ;;
    *) FORWARD_ARGS+=("$arg") ;;
  esac
done

case "$CHANNEL" in
  stable|beta) ;;
  *) echo "install.sh: --channel must be stable or beta (got '$CHANNEL')" >&2; exit 1 ;;
esac

BASE_URL="${BASE_URL%/}"
case "$BASE_URL" in
  https://*|http://127.0.0.1:*|http://[::1]:*) ;;
  *) echo "install.sh: --repo-base-url must use https:// (got '$BASE_URL')" >&2; exit 1 ;;
esac

[ "$(id -u)" = 0 ] || { echo "install.sh: run as root" >&2; exit 1; }
command -v curl >/dev/null 2>&1 && command -v sha512sum >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 || {
  dnf -y install curl coreutils jq openssl
}

verify_ed25519_openssl() {
  local payload_file=$1 sig_file=$2 pub_str=$3
  local clean_pub pub_raw sig_raw der_file pem_file sig_clean

  clean_pub="$(printf '%s' "$pub_str" | tr -d '[:space:]')"
  pub_raw="$(mktemp "${TMPDIR}/pub.XXXXXX")"
  sig_raw="$(mktemp "${TMPDIR}/sig.XXXXXX")"
  der_file="$(mktemp "${TMPDIR}/pub.der.XXXXXX")"
  pem_file="$(mktemp "${TMPDIR}/pub.pem.XXXXXX")"

  if printf '%s' "$clean_pub" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    printf '%b' "$(printf '%s' "$clean_pub" | sed 's/../\\x&/g')" > "$pub_raw"
  elif printf '%s' "$clean_pub" | base64 -d > "$pub_raw" 2>/dev/null; then
    :
  else
    echo "install.sh: invalid --release-pubkey encoding (want 32-byte hex or base64)" >&2
    return 1
  fi
  [ "$(wc -c < "$pub_raw")" -eq 32 ] || {
    echo "install.sh: invalid Ed25519 public key length (want 32 bytes)" >&2
    return 1
  }

  if [ "$(wc -c < "$sig_file")" -eq 64 ]; then
    cp -f "$sig_file" "$sig_raw"
  else
    sig_clean="$(tr -d '[:space:]' < "$sig_file")"
    if printf '%s' "$sig_clean" | grep -Eq '^[0-9a-fA-F]{128}$'; then
      printf '%b' "$(printf '%s' "$sig_clean" | sed 's/../\\x&/g')" > "$sig_raw"
    elif printf '%s' "$sig_clean" | base64 -d > "$sig_raw" 2>/dev/null; then
      :
    else
      echo "install.sh: malformed channels.json.sig encoding" >&2
      return 1
    fi
  fi
  [ "$(wc -c < "$sig_raw")" -eq 64 ] || {
    echo "install.sh: malformed Ed25519 signature length (want 64 bytes)" >&2
    return 1
  }

  # Wrap raw 32-byte Ed25519 pubkey in RFC 8410 ASN.1 SubjectPublicKeyInfo header (12 bytes).
  printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$der_file"
  cat "$pub_raw" >> "$der_file"
  openssl pkey -pubin -inform DER -in "$der_file" -outform PEM -out "$pem_file" 2>/dev/null
  openssl pkeyutl -verify -pubin -inkey "$pem_file" -rawin -in "$payload_file" -sigfile "$sig_raw" >/dev/null 2>&1 || {
    echo "install.sh: channels.json Ed25519 signature verification failed" >&2
    return 1
  }
}

TMPDIR="$(mktemp -d)"
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT
cd "$TMPDIR"

# 1. Fetch and SHA-512 verify channels.json (+ Ed25519 signature BEFORE touching DNF if pubkey is set).
CURL_REPO_ARGS=(--proto '=https' --tlsv1.2 -fsSL)
[ -z "$REPO_CLIENT_CERT" ] || CURL_REPO_ARGS+=(--cert "$REPO_CLIENT_CERT")
[ -z "$REPO_CLIENT_KEY" ] || CURL_REPO_ARGS+=(--key "$REPO_CLIENT_KEY")
[ -z "$REPO_CA" ] || CURL_REPO_ARGS+=(--cacert "$REPO_CA")

curl "${CURL_REPO_ARGS[@]}" -O "${BASE_URL}/channels.json"
curl "${CURL_REPO_ARGS[@]}" -O "${BASE_URL}/channels.json.sha512"
sha512sum -c channels.json.sha512

if [ -n "$PUBKEY" ]; then
  curl "${CURL_REPO_ARGS[@]}" -O "${BASE_URL}/channels.json.sig" || { echo "install.sh: missing required channels.json.sig" >&2; exit 1; }
  verify_ed25519_openssl channels.json channels.json.sig "$PUBKEY"
  echo "install.sh: verified channels.json Ed25519 signature"
elif [ "$REQUIRE_GPG" = "yes" ]; then
  echo "install.sh: WARNING: ULTRAPANEL_RELEASE_PUBKEY not set; pass --release-pubkey=... for Ed25519 manifest pinning" >&2
fi

if [ -n "$RPM_NAME_OVERRIDE" ]; then
  RPM_NAME="$RPM_NAME_OVERRIDE"
  RPM_URL="${BASE_URL}/${CHANNEL}/rpms/${RPM_NAME}"
  SHA512_URL="${RPM_URL}.sha512"
else
  RPM_NAME="$(jq -er --arg ch "$CHANNEL" '.channels[$ch].rpm_name' channels.json)"
  RPM_URL="$(jq -er --arg ch "$CHANNEL" '.channels[$ch].rpm_url // empty' channels.json)"
  SHA512_URL="$(jq -er --arg ch "$CHANNEL" '.channels[$ch].sha512_url // empty' channels.json)"
  [ -n "$RPM_URL" ] || RPM_URL="${BASE_URL}/${CHANNEL}/rpms/${RPM_NAME}"
  [ -n "$SHA512_URL" ] || SHA512_URL="${RPM_URL}.sha512"
fi

case "$RPM_NAME" in
  ""|*[!A-Za-z0-9._~+-]*|*..*|/*|-*)
    echo "install.sh: unsafe rpm_name '$RPM_NAME' rejected" >&2; exit 1 ;;
esac

# Require manifest download URLs to match the trusted BASE_URL host.
base_host="${BASE_URL#http*://}"; base_host="${base_host%%/*}"
rpm_host="${RPM_URL#http*://}"; rpm_host="${rpm_host%%/*}"
sha_host="${SHA512_URL#http*://}"; sha_host="${sha_host%%/*}"
if [ "$rpm_host" != "$base_host" ] || [ "$sha_host" != "$base_host" ]; then
  echo "install.sh: cross-origin RPM URL rejected (must match $base_host)" >&2; exit 1
fi

# 2. Download RPM + .sha512, verify checksum, import repo GPG keys, and install via DNF.
curl "${CURL_REPO_ARGS[@]}" -o "${RPM_NAME}" "${RPM_URL}"
curl "${CURL_REPO_ARGS[@]}" -o "${RPM_NAME}.sha512" "${SHA512_URL}"
sha512sum -c "${RPM_NAME}.sha512"

install -d -m 0755 /etc/pki/rpm-gpg
has_ultrapanel_gpg=no
if curl "${CURL_REPO_ARGS[@]}" -o /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel "${BASE_URL}/keys/RPM-GPG-KEY-ultrapanel" 2>/dev/null; then
  chmod 0644 /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel
  rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel
  has_ultrapanel_gpg=yes
else
  rm -f /etc/pki/rpm-gpg/RPM-GPG-KEY-ultrapanel
fi

# Import any mirrored upstream vendor public keys published under /el10/keys/index.txt.
if curl "${CURL_REPO_ARGS[@]}" -o "${TMPDIR}/keys-index.txt" "${BASE_URL}/keys/index.txt" 2>/dev/null; then
  while IFS= read -r kname || [ -n "$kname" ]; do
    kname="${kname%$'\r'}"
    case "$kname" in
      RPM-GPG-KEY-ultrapanel) continue ;;
      RPM-GPG-KEY-*)
        if ! printf '%s' "$kname" | grep -Eq '^RPM-GPG-KEY-[A-Za-z0-9._-]+$'; then
          continue
        fi
        if curl "${CURL_REPO_ARGS[@]}" -o "/etc/pki/rpm-gpg/${kname}" "${BASE_URL}/keys/${kname}" 2>/dev/null; then
          chmod 0644 "/etc/pki/rpm-gpg/${kname}"
          rpm --import "/etc/pki/rpm-gpg/${kname}" || true
        else
          rm -f "/etc/pki/rpm-gpg/${kname}"
        fi
        ;;
    esac
  done < "${TMPDIR}/keys-index.txt"
fi

if [ "$has_ultrapanel_gpg" = "yes" ]; then
  rpm -K "./${RPM_NAME}" | grep -qiE 'digests signatures OK|pgp.*OK' || {
    echo "install.sh: RPM GPG signature verification failed for ${RPM_NAME}" >&2
    exit 1
  }
  dnf -y --setopt=localpkg_gpgcheck=1 install "./${RPM_NAME}"
elif [ "$REQUIRE_GPG" = "yes" ]; then
  echo "install.sh: --require-gpg / --exclusive-repo requires RPM-GPG-KEY-ultrapanel from ${BASE_URL}" >&2
  exit 1
else
  echo "install.sh: WARNING: RPM-GPG-KEY-ultrapanel not published by ${BASE_URL}; installing with --nogpgcheck after SHA-512 verification" >&2
  dnf -y --nogpgcheck install "./${RPM_NAME}"
fi

# Defense-in-depth: also re-verify via installed ultracli when release pubkey is set.
if [ -n "$PUBKEY" ] && [ -x /usr/sbin/ultracli ]; then
  /usr/sbin/ultracli update status -repo-url "$BASE_URL" -pubkey "$PUBKEY" >/dev/null
fi

# 3. Hand off cleanly to setup.sh inside /opt/ultrapanel/current/deploy/el10/.
exec bash /opt/ultrapanel/current/deploy/el10/setup.sh "${FORWARD_ARGS[@]}"
