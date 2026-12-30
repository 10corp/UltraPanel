# `repo.10corp.com` Hardened Exclusive EL10 Repository Guide

UltraPanel supports both **per-service source selection** (`--php-source=repo`, `--percona-source=direct|repo`, `--nginx-source=direct|repo`, `--nodejs-source=direct|repo` for Node.js LTS `22`/`24` only) AND **full exclusive mode (`--exclusive-repo`)** so hosting nodes can install custom PHP (`7.4`–`8.6+`), Percona PostgreSQL 19 / MySQL 9.7, NGINX, Node.js LTS (`22`/`24`), CrowdSec, Rspamd, PowerDNS, and Vinyl Cache strictly from **`https://repo.10corp.com/el10`** instead of directly trusting third-party internet repositories.

---

## Security Controls (Red Hat / RHEL 10 Baseline)

| Layer | Mechanism | Implemented In |
|---|---|---|
| **RPM Package Payload** | `%_binary_filedigest_algorithm 8` (`SHA-512`) inside every RPM header | [`scripts/build-rpm.sh`](../../scripts/build-rpm.sh), [`scripts/setup-repo-server.sh`](../../scripts/setup-repo-server.sh) |
| **RPM GPG Signatures** | `rpmsign --addsign` on UltraPanel + mirrored/custom PHP RPMs (`SIGN_ALL_RPMS=yes`), enforced client-side by `gpgcheck=1` | [`scripts/repo-lib.sh`](../../scripts/repo-lib.sh), [`deploy/el10/setup.sh`](../el10/setup.sh) |
| **DNF Metadata Anti-Spoof** | `createrepo_c --checksum sha512` + `gpg --detach-sign --armor --digest-algo SHA512 repodata/repomd.xml` (`repomd.xml.asc`), fail-closed `repo_gpgcheck=1` | [`scripts/repo-lib.sh`](../../scripts/repo-lib.sh), [`deploy/el10/setup.sh`](../el10/setup.sh) |
| **Download Integrity** | Per-artifact `.sha512` + signed `SHA512SUMS` / `SHA512SUMS.asc` | [`scripts/sync-mirror.sh`](../../scripts/sync-mirror.sh), [`scripts/promote-stable.sh`](../../scripts/promote-stable.sh) |
| **Channel Manifest Anti-Rollback** | Ed25519 signed `channels.json.sig` + `channels.json.sha512` verified **before** DNF runs; same-origin URL enforcement | [`deploy/el10/install.sh`](../el10/install.sh), [`internal/updater/updater.go`](../../internal/updater/updater.go) |
| **Transport & Access Control** | TLS 1.3 / ECDHE TLS 1.2, HSTS, `nosniff`, `GET`/`HEAD` only, rate limits, optional **Red Hat CDN-style mTLS client certs** (`ssl_verify_client on`) | [`nginx-repo.10corp.com.conf`](./nginx-repo.10corp.com.conf) |
| **SELinux & EL10 Crypto Policy** | Non-SHA1 GPG key requirement (RSA-4096 or Ed25519), `/srv/repo` labeled `httpd_sys_content_t` read-only | [`scripts/setup-repo-server.sh`](../../scripts/setup-repo-server.sh) |

---

## Step-by-Step Setup on Dedicated Repo Server (`repo.10corp.com`)

1. **Bootstrap the repo host (AlmaLinux 10 / Rocky Linux 10):**
   ```bash
   sudo bash scripts/setup-repo-server.sh
   ```

2. **Generate an EL10-compliant RPM GPG key (RSA-4096 or Ed25519, never SHA-1):**
   ```bash
   sudo gpg --full-generate-key   # choose RSA (4096) or ECC (Ed25519), offline passphrase-protected
   sudo gpg --list-secret-keys --keyid-format LONG
   ```
   Keep a backup of the offline master private key in a hardware token / encrypted vault, and store only the passphrase file `0600 root:root` (or systemd `LoadCredential=gpg_pass:...`).

3. **Build custom hardened PHP (`7.4`–`8.6+`, Zero Remi), build UltraPanel RPMs, and sync dependencies:**
   - **NEVER use Remi PHP** — compile all PHP versions strictly from verified sources (`php.net` or your patched tarballs in `/srv/php-sources/`) into hardened SHA-512 RPMs (`ultrapanel-php74` .. `ultrapanel-php86`) inside `/srv/custom-rpms/`:
     ```bash
     GPG_KEY_ID=<KEYID> \
       sudo bash scripts/build-php-rpm.sh --all --out-dir=/srv/custom-rpms
     ```
     *(Build a single patched EOL/future release anytime with `--version=7.4 --tarball=/srv/php-sources/php-7.4.33-sec.tar.xz --sha256=<HEX>` or `--version=8.7 --full-version=8.7.0`.)*
   - Build rolling **Caddy + Coraza WAF v2 + CrowdSec HTTP bouncer + OWASP CRS `v4.11.0`** RPMs (`ultrapanel-caddy`, `ultrapanel-coraza-crs`) into `/srv/custom-rpms/`:
     ```bash
     GPG_KEY_ID=<KEYID> \
       sudo bash scripts/build-caddy-rpm.sh --out-dir=/srv/custom-rpms
     ```
   - Build UltraPanel RPMs into `/srv/builds/beta/`:
     ```bash
     VERSION=0.3.0 CHANNEL=beta OUT_DIR=/srv/builds/beta GPG_KEY_ID=<KEYID> \
       sudo bash scripts/build-rpm.sh
     ```
   - Sync supporting repos (`nginx-stable`, Node.js `22`/`24` LTS, Percona PG 19 / MySQL 9.7 LTS, PowerDNS Auth 5.1 `powerdns-auth-51`, rolling Rspamd, CrowdSec, Vinyl Cache 9.1 LTS, EPEL — Remi intentionally excluded), sign **every** package with your key (`SIGN_ALL_RPMS=yes`), build SHA-512 repodata, and sign manifests:
     ```bash
     GPG_KEY_ID=<KEYID> \
     SIGN_ALL_RPMS=yes \
     ED25519_PRIVKEY_FILE=/etc/ultrapanel-repo/keys/release-ed25519.key \
     REPO_BASE_URL=https://repo.10corp.com/el10 \
       sudo bash scripts/sync-mirror.sh beta
     ```

4. **Test on staging node (`beta`), then atomically promote to `stable`:**
   ```bash
   GPG_KEY_ID=<KEYID> \
   ED25519_PRIVKEY_FILE=/etc/ultrapanel-repo/keys/release-ed25519.key \
   REPO_BASE_URL=https://repo.10corp.com/el10 \
     sudo bash scripts/promote-stable.sh
   ```

5. **Provision UltraPanel hosting nodes exclusively from `repo.10corp.com`:**
   ```bash
   curl -fsSL https://repo.10corp.com/el10/install.sh -o install.sh
   curl -fsSL https://repo.10corp.com/el10/install.sh.sha512 -o install.sh.sha512
   sha512sum -c install.sh.sha512

   sudo bash install.sh \
     --repo-base-url=https://repo.10corp.com/el10 \
     --channel=stable \
     --exclusive-repo \
     --release-pubkey="$(cat /etc/ultrapanel-repo/keys/release-ed25519.pub)" \
     --low-memory \
     --acme-tos \
     --tmux
   ```
   *(Pass `--low-memory --php-versions="8.4 8.3"` on 2 GB RAM VPS nodes, and ensure a 2–4 GB NVMe swapfile exists first.)*

---

## Optional Red Hat CDN-Style Mutual TLS (Entitlement Lockdown)

If you want only your paying/authorized servers to access `https://repo.10corp.com/el10`:
1. Issue a repo CA + per-server client certificate (`/etc/pki/ultrapanel-repo/{ca.crt,client.crt,client.key}`).
2. Uncomment `ssl_client_certificate`, `ssl_verify_client on`, `ssl_verify_depth 2` in `/etc/nginx/conf.d/repo.10corp.com.conf`.
3. Pass `--repo-ca=/etc/pki/ultrapanel-repo/ca.crt --repo-client-cert=/etc/pki/ultrapanel-repo/client.crt --repo-client-key=/etc/pki/ultrapanel-repo/client.key` to `install.sh` / `setup.sh`.
