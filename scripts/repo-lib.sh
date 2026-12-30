#!/bin/bash
# Shared helpers for build-rpm.sh, sync-mirror.sh, and promote-stable.sh.

detect_channel_rpm() {
  local rpms_dir=$1 f matches=()
  [ -d "$rpms_dir" ] || return 0
  for f in "${rpms_dir}"/ultrapanel-[0-9]*.rpm; do
    [ -e "$f" ] || continue
    matches+=("$(basename "$f")")
  done
  [ "${#matches[@]}" -eq 0 ] || printf '%s\n' "${matches[@]}" | sort -V | tail -n 1
}

rpm_version_of() {
  local rpm_path=$1 rpm_base ver
  rpm_base="$(basename "$rpm_path")"
  if [ -e "$rpm_path" ] && command -v rpm >/dev/null 2>&1; then
    ver="$(rpm -qp --qf '%{VERSION}' "$rpm_path" 2>/dev/null || true)"
    [ -n "$ver" ] && { printf '%s\n' "${ver/\~/-}"; return 0; }
  fi
  ver="${rpm_base#ultrapanel-}"
  ver="${ver%-*.el10.*.rpm}"
  printf '%s\n' "${ver/\~/-}"
}

resolve_gpg_passfile() {
  local pf="${GPG_PASS_FILE:-}"
  if [ -z "$pf" ] && [ -n "${CREDENTIALS_DIRECTORY:-}" ] && [ -r "${CREDENTIALS_DIRECTORY}/gpg_pass" ]; then
    pf="${CREDENTIALS_DIRECTORY}/gpg_pass"
  fi
  if [ -n "$pf" ]; then
    [ -f "$pf" ] && [ -r "$pf" ] || { echo "repo-lib: unreadable GPG passphrase file $pf" >&2; return 1; }
    printf '%s\n' "$pf"
  fi
}

sign_rpm_file() {
  local rpm_path=$1 gpg_key_id=$2 passfile
  [ -n "$gpg_key_id" ] || return 0
  command -v rpmsign >/dev/null 2>&1 || { echo "repo-lib: rpmsign is required when GPG_KEY_ID is set" >&2; return 1; }
  passfile="$(resolve_gpg_passfile)"
  if [ -n "$passfile" ]; then
    rpmsign --addsign \
      --define "_gpg_name ${gpg_key_id}" \
      --define "__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file ${passfile} --no-secmem-warning -u \"%{_gpg_name}\" -sbo %{__signature_filename} %{__plaintext_filename}" \
      "$rpm_path"
  else
    rpmsign --addsign --key-id="$gpg_key_id" "$rpm_path"
  fi
}

export_repo_keys() {
  local repo_root=$1 gpg_key_id=${2:-}
  mkdir -p "${repo_root}/keys"
  if [ -n "$gpg_key_id" ] && command -v gpg >/dev/null 2>&1; then
    gpg --batch --yes --export --armor "$gpg_key_id" > "${repo_root}/keys/RPM-GPG-KEY-ultrapanel"
    chmod 0644 "${repo_root}/keys/RPM-GPG-KEY-ultrapanel"
  fi
  # Export public upstream vendor keys (never private keys) so dnf gpgcheck=1 validates mirrored vendor RPMs cleanly.
  if [ -d /etc/pki/rpm-gpg ]; then
    local kf kname
    for kf in /etc/pki/rpm-gpg/RPM-GPG-KEY-*; do
      [ -f "$kf" ] && [ -r "$kf" ] || continue
      kname="$(basename "$kf")"
      [ "$kname" != "RPM-GPG-KEY-ultrapanel" ] || continue
      grep -q "BEGIN PGP PRIVATE KEY" "$kf" 2>/dev/null && continue
      cp -f "$kf" "${repo_root}/keys/${kname}"
      chmod 0644 "${repo_root}/keys/${kname}"
    done
  fi
  # Write explicit index of public RPM GPG key filenames available in /el10/keys/.
  (
    cd "${repo_root}/keys"
    : > index.txt
    for kf in RPM-GPG-KEY-*; do
      [ -f "$kf" ] || continue
      printf '%s\n' "$kf" >> index.txt
    done
  )
}

gpg_detach_sign_file() {
  local target_file=$1 gpg_key_id=$2 passfile=""
  [ -n "$gpg_key_id" ] && [ -f "$target_file" ] || return 0
  command -v gpg >/dev/null 2>&1 || { echo "repo-lib: gpg is required when GPG_KEY_ID is set" >&2; return 1; }
  passfile="$(resolve_gpg_passfile)"
  if [ -n "$passfile" ]; then
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "$passfile" \
      --detach-sign --armor --digest-algo SHA512 -u "$gpg_key_id" "$target_file"
  else
    gpg --batch --yes --detach-sign --armor --digest-algo SHA512 -u "$gpg_key_id" "$target_file"
  fi
}

build_repodata_and_gpg() {
  local rpms_dir=$1 gpg_key_id=${2:-} repo_root=$3
  if command -v createrepo_c >/dev/null 2>&1; then
    createrepo_c --checksum sha512 --workers "$(nproc)" "$rpms_dir"
    if [ -n "$gpg_key_id" ] && [ -f "${rpms_dir}/repodata/repomd.xml" ]; then
      gpg_detach_sign_file "${rpms_dir}/repodata/repomd.xml" "$gpg_key_id"
    fi
  fi
  export_repo_keys "$repo_root" "$gpg_key_id"
}

update_channels_manifest() {
  local repo_root=$1 base_url=$2 target_ch=$3 notes=$4 ed25519_key=${5:-} cli_bin=${6:-}
  command -v jq >/dev/null 2>&1 || return 0

  base_url="${base_url%/}"
  local ch_dir="${repo_root}/${target_ch}"
  local rpm_name ver now_iso today existing tmp_ch
  rpm_name="$(detect_channel_rpm "${ch_dir}/rpms")"
  [ -n "$rpm_name" ] || return 0
  ver="$(rpm_version_of "${ch_dir}/rpms/${rpm_name}")"
  now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  today="$(date -u +%Y-%m-%d)"

  existing='{"channels":{}}'
  if [ -f "${repo_root}/channels.json" ] && jq -e '.channels | type == "object"' "${repo_root}/channels.json" >/dev/null 2>&1; then
    existing="$(cat "${repo_root}/channels.json")"
  fi

  tmp_ch="$(mktemp "${repo_root}/.channels.json.tmp-XXXXXX")"
  printf '%s' "$existing" | jq \
    --arg gen "$now_iso" \
    --arg ch "$target_ch" \
    --arg base "$base_url" \
    --arg ver "$ver" \
    --arg rpm "$rpm_name" \
    --arg today "$today" \
    --arg notes "$notes" \
    '.generated_at = $gen |
     .channels = (.channels // {}) |
     .channels[$ch] = {
       version: $ver,
       rpm_name: $rpm,
       rpm_url: ($base + "/" + $ch + "/rpms/" + $rpm),
       sha512_url: ($base + "/" + $ch + "/rpms/" + $rpm + ".sha512"),
       repo_url: ($base + "/" + $ch + "/rpms/"),
       released_at: $today,
       notes: $notes
     }' > "$tmp_ch"

  (
    cd "$repo_root"
    mv -f "$tmp_ch" channels.json
    sha512sum channels.json > channels.json.sha512
    if [ -n "$ed25519_key" ]; then
      [ -r "$ed25519_key" ] || { echo "repo-lib: unreadable Ed25519 key $ed25519_key" >&2; exit 1; }
      local bin="$cli_bin"
      [ -n "$bin" ] || bin="$(command -v ultracli || true)"
      [ -n "$bin" ] || { echo "repo-lib: ultracli required for Ed25519 signing" >&2; exit 1; }
      "$bin" update sign-channels -in "${repo_root}/channels.json" -key "$ed25519_key" >/dev/null
    fi
  )
}
