#!/bin/bash
# Atomically promotes a verified beta snapshot to stable, verifies every .sha512,
# rebuilds/signs channels.json (+ .sha512 + optional Ed25519 .sig), and swaps stable/.
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
. "${SCRIPT_DIR}/repo-lib.sh"

REPO_ROOT="${REPO_ROOT:-/srv/repo/el10}"
REPO_BASE_URL="${REPO_BASE_URL:-https://repo.10corp.com/el10}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
GPG_PASS_FILE="${GPG_PASS_FILE:-}"
ED25519_PRIVKEY_FILE="${ED25519_PRIVKEY_FILE:-}"
STABLE_NOTES="${STABLE_NOTES:-Promoted tested beta release to stable}"
ULTRACLI_BIN="${ULTRACLI_BIN:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo-root=*) REPO_ROOT="${1#--repo-root=}"; shift ;;
    --repo-base-url=*) REPO_BASE_URL="${1#--repo-base-url=}"; shift ;;
    --gpg-key=*) GPG_KEY_ID="${1#--gpg-key=}"; shift ;;
    --gpg-pass-file=*) GPG_PASS_FILE="${1#--gpg-pass-file=}"; shift ;;
    --ed25519-key=*) ED25519_PRIVKEY_FILE="${1#--ed25519-key=}"; shift ;;
    --notes=*) STABLE_NOTES="${1#--notes=}"; shift ;;
    *) echo "promote-stable: unknown option $1" >&2; exit 1 ;;
  esac
done

REPO_BASE_URL="${REPO_BASE_URL%/}"
BETA_DIR="${REPO_ROOT}/beta"
STABLE_DIR="${REPO_ROOT}/stable"
STAGE="${REPO_ROOT}/.staging-stable-$$"
PREV="${REPO_ROOT}/.prev-stable-$$"

cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

[ -d "${BETA_DIR}/rpms" ] || { echo "promote-stable: missing ${BETA_DIR}/rpms" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "promote-stable: jq is required" >&2; exit 1; }

# 1. Fail closed if any mirrored RPM or image checksum in beta fails verification.
verify_dir_sha512() {
  local dir=$1
  [ -d "$dir" ] || return 0
  (
    cd "$dir"
    for sum in *.sha512; do
      [ -e "$sum" ] || continue
      sha512sum -c "$sum" >/dev/null
    done
    [ ! -f SHA512SUMS ] || sha512sum -c SHA512SUMS >/dev/null
  )
}

verify_dir_sha512 "${BETA_DIR}/rpms"
verify_dir_sha512 "${BETA_DIR}/images"

# 2. Stage copy of beta snapshot to stable staging directory & ensure repodata/GPG.
mkdir -p "$STAGE"
cp -a "${BETA_DIR}/." "${STAGE}/"
if [ ! -d "${STAGE}/rpms/repodata" ] || [ -n "$GPG_KEY_ID" ]; then
  build_repodata_and_gpg "${STAGE}/rpms" "$GPG_KEY_ID" "$REPO_ROOT"
  if [ -n "$GPG_KEY_ID" ]; then
    [ ! -f "${STAGE}/rpms/SHA512SUMS" ] || gpg_detach_sign_file "${STAGE}/rpms/SHA512SUMS" "$GPG_KEY_ID"
    [ ! -f "${STAGE}/images/SHA512SUMS" ] || gpg_detach_sign_file "${STAGE}/images/SHA512SUMS" "$GPG_KEY_ID"
  fi
fi

# 3. Atomically swap stable/ directory.
[ ! -e "$STABLE_DIR" ] || mv "$STABLE_DIR" "$PREV"
mv "$STAGE" "$STABLE_DIR"
rm -rf "$PREV"

# 4. Update channels.json stable entry + .sha512 + optional Ed25519 .sig cleanly.
update_channels_manifest "$REPO_ROOT" "$REPO_BASE_URL" "stable" "$STABLE_NOTES" "$ED25519_PRIVKEY_FILE" "$ULTRACLI_BIN"

echo "Promoted beta -> stable cleanly at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
