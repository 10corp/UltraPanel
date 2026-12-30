#!/bin/bash
# Mirrors upstream EL10 RPMs + optional OCI images into /srv/repo/el10/<channel> (default: beta).
# IMPORTANT RPM RULE: Synced upstream RPMs are renamed on disk to ultrapanel-<original>.rpm
# without rewriting internal RPM headers/specs so DNF dependency resolution (Requires/Provides)
# and upstream GPG signatures stay intact.
set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
. "${SCRIPT_DIR}/repo-lib.sh"

REPO_ROOT="${REPO_ROOT:-/srv/repo/el10}"
CHANNEL="${1:-${CHANNEL:-beta}}"
BUILDS_DIR="${BUILDS_DIR:-/srv/builds/${CHANNEL}}"
CUSTOM_RPMS_DIR="${CUSTOM_RPMS_DIR:-/srv/custom-rpms}"
GPG_KEY_ID="${GPG_KEY_ID:-}"
GPG_PASS_FILE="${GPG_PASS_FILE:-}"
SIGN_ALL_RPMS="${SIGN_ALL_RPMS:-no}"
ED25519_PRIVKEY_FILE="${ED25519_PRIVKEY_FILE:-}"
REPO_BASE_URL="${REPO_BASE_URL:-https://repo.10corp.com/el10}"
RELEASE_NOTES="${RELEASE_NOTES:-Nightly ${CHANNEL} mirror sync}"
ULTRACLI_BIN="${ULTRACLI_BIN:-}"

case "$CHANNEL" in
  beta|stable) ;;
  *) echo "sync-mirror: invalid channel '$CHANNEL' (want beta or stable)" >&2; exit 1 ;;
esac

STAGE="${REPO_ROOT}/.staging-${CHANNEL}-$$"
PREV="${REPO_ROOT}/.prev-${CHANNEL}-$$"
TARGET="${REPO_ROOT}/${CHANNEL}"

cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

# Upstream DNF repo IDs enabled on this mirror server (filtered against active dnf repolist).
# NOTE: Remi PHP is intentionally excluded; all PHP (7.4-8.6+) RPMs come strictly from
# custom source-compiled ultrapanel-php* RPMs placed in CUSTOM_RPMS_DIR (/srv/custom-rpms).
UPSTREAM_REPOS=(
  "ppg-19-release-x86_64"
  "ps-97-lts-release-x86_64"
  "pxb-97-lts-release-x86_64"
  "nginx-stable"
  "nodesource-nodejs-22"
  "nodesource-nodejs-24"
  "crowdsec_crowdsec"
  "rspamd"
  "epel"
  "powerdns-auth-51"
  "vinyl-cache"
)

mkdir -p "${STAGE}/rpms" "${STAGE}/images" "${REPO_ROOT}/keys"

# 1. Sync upstream RPMs (preserving original filenames during reposync).
if command -v dnf >/dev/null 2>&1; then
  all_repos="$(dnf repolist --all 2>/dev/null | awk 'NR>1{print $1}' | sed 's/[[:space:]]*$//')"
  enabled_repos="$(dnf repolist --enabled 2>/dev/null | awk 'NR>1{print $1}')"
  for repoid in "${UPSTREAM_REPOS[@]}"; do
    if printf '%s\n' "$enabled_repos" | grep -qx "$repoid" || printf '%s\n' "$all_repos" | grep -qx "$repoid"; then
      echo "== Syncing upstream repo: $repoid"
      dnf reposync --enablerepo="$repoid" --repoid="$repoid" --arch=x86_64 --arch=aarch64 --arch=noarch \
        --newest-only --download-path="${STAGE}/raw"
    fi
  done
fi

# 2. Copy locally built UltraPanel & custom RPMs (e.g. from scripts/build-rpm.sh or PHP custom builds).
if [ -d "$BUILDS_DIR" ]; then
  find "$BUILDS_DIR" -maxdepth 1 -type f -name '*.rpm' -exec cp -f {} "${STAGE}/rpms/" \;
fi
if [ -d "$CUSTOM_RPMS_DIR" ]; then
  find "$CUSTOM_RPMS_DIR" -maxdepth 2 -type f -name '*.rpm' -exec cp -f {} "${STAGE}/rpms/" \;
fi

# 3. Prefix upstream RPM filenames with ultrapanel- (internal RPM headers untouched).
if [ -d "${STAGE}/raw" ]; then
  while IFS= read -r -d '' f; do
    base="$(basename "$f")"
    case "$base" in
      ultrapanel-*) dest="$base" ;;
      *)            dest="ultrapanel-${base}" ;;
    esac
    cp -f "$f" "${STAGE}/rpms/${dest}"
  done < <(find "${STAGE}/raw" -type f -name '*.rpm' -print0)
  rm -rf "${STAGE}/raw"
fi

# 4. Optionally mirror OCI image tarballs (e.g., CONTAINER_IMAGES="docker.io/valkey/valkey:9.0.9-alpine").
if [ -n "${CONTAINER_IMAGES:-}" ] && command -v podman >/dev/null 2>&1; then
  for img in ${CONTAINER_IMAGES}; do
    safe_name="$(printf '%s' "$img" | tr '/:' '__').tar.gz"
    echo "== Saving OCI image: $img -> images/${safe_name}"
    podman pull "$img"
    podman save "$img" | gzip -9 > "${STAGE}/images/${safe_name}"
  done
fi

# 5. Sign unsigned/local RPMs cleanly via rpmsign when GPG_KEY_ID is configured, before generating .sha512.
if [ -n "$GPG_KEY_ID" ]; then
  for rpm in "${STAGE}/rpms/"*.rpm; do
    [ -e "$rpm" ] || continue
    base_rpm="$(basename "$rpm")"
    if [ "$SIGN_ALL_RPMS" = yes ] || [[ "$base_rpm" == ultrapanel-[0-9]*.rpm ]] || ! (rpm -K "$rpm" 2>/dev/null | grep -qi 'signatures OK'); then
      sign_rpm_file "$rpm" "$GPG_KEY_ID"
    fi
  done
fi

# 6. Generate exact .sha512 checksum files alongside every RPM and image archive (+ GPG-signed SHA512SUMS.asc).
(
  cd "${STAGE}/rpms"
  for rpm in *.rpm; do
    [ -e "$rpm" ] || continue
    sha512sum "$rpm" > "${rpm}.sha512"
  done
  if compgen -G "*.rpm" >/dev/null; then
    sha512sum *.rpm > SHA512SUMS
    [ -z "$GPG_KEY_ID" ] || gpg_detach_sign_file "${STAGE}/rpms/SHA512SUMS" "$GPG_KEY_ID"
  fi
)
(
  cd "${STAGE}/images"
  for img in *.tar.gz; do
    [ -e "$img" ] || continue
    sha512sum "$img" > "${img}.sha512"
  done
  if compgen -G "*.tar.gz" >/dev/null; then
    sha512sum *.tar.gz > SHA512SUMS
    [ -z "$GPG_KEY_ID" ] || gpg_detach_sign_file "${STAGE}/images/SHA512SUMS" "$GPG_KEY_ID"
  fi
)

# 7. Build SHA-512 DNF metadata and GPG-sign repomd.xml + export public key.
build_repodata_and_gpg "${STAGE}/rpms" "$GPG_KEY_ID" "$REPO_ROOT"

# 8. Atomically swap staged channel snapshot into live repo path.
[ ! -e "$TARGET" ] || mv "$TARGET" "$PREV"
mv "$STAGE" "$TARGET"
rm -rf "$PREV"

# 9. Refresh channels.json (+ SHA-512 + optional Ed25519 .sig) for this channel cleanly while preserving peer entry.
update_channels_manifest "$REPO_ROOT" "$REPO_BASE_URL" "$CHANNEL" "$RELEASE_NOTES" "$ED25519_PRIVKEY_FILE" "$ULTRACLI_BIN"

echo "Synced ${CHANNEL} mirror successfully at $(date -Is) under ${TARGET} (${REPO_BASE_URL}/${CHANNEL}/rpms/)"
