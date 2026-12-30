# UltraPanel Admin & Operations Guide

This guide covers server installation, multi-node clustering, security hardening, and day-2 administration for Admins (`/`) and Resellers (`/r`), equivalent to WHM.

---

## 1. Fresh EL10 Installation (AlmaLinux 10 / Rocky Linux 10)

UltraPanel uses an **ApisCP-style declarative installer** ([`deploy/el10/setup.sh`](file:///home/tuhin/Downloads/UltraPanel/deploy/el10/setup.sh)) paired with a verified bootstrapper ([`deploy/el10/install.sh`](file:///home/tuhin/Downloads/UltraPanel/deploy/el10/install.sh)).

### Quick Install Options

```bash
# A. Generate a reusable declarative configuration file first
sudo bash deploy/el10/setup.sh --write-vars=/root/ultrapanel-vars.conf

# B. Bootstrap from your self-hosted HTTPS RPM mirror inside a detached tmux session
curl -fsSL https://repo.10corp.com/el10/install.sh -o install.sh
sudo bash install.sh \
  --repo-base-url=https://repo.10corp.com/el10 \
  --channel=stable \
  --exclusive-repo \
  --release-pubkey=<ED25519_PUBKEY> \
  --vars=/root/ultrapanel-vars.conf \
  --acme-tos \
  --tmux

# Monitor a background tmux install anytime
tmux attach -t ultrapanel-install
tail -f /var/log/ultrapanel/install.log
```

> **Flag syntax note:** Both `install.sh` and `setup.sh` require `=` for value flags (`--repo-base-url=URL`, `--channel=stable`, `--release-pubkey=KEY`, `--profile=NAME`, `--vars=FILE`).

### Server Profiles (`--profile=NAME`)

| Profile | Modules Enabled | Intended Use |
| --- | --- | --- |
| `full_stack` | `core`, `web`, `db`, `mail`, `dns`, `cve_trivy`, `cve_wp` | Single-node or all-in-one hosting node |
| `web_only` | `core`, `web`, `db`, `cve_trivy`, `cve_wp` | Dedicated web/database node |
| `mail_only` | `core`, `mail`, `ssl_edge`, `cve_trivy` | Dedicated Postfix/Dovecot/Rspamd/Roundcube node |
| `dns_only` | `core`, `dns` | Dedicated PowerDNS / BIND9 nameserver |

### Adding Services Later

`setup.sh` is idempotent and supports adding roles on an already-provisioned node:

```bash
sudo bash /opt/ultrapanel/current/deploy/el10/setup.sh --add-service=mail --tmux
sudo bash /opt/ultrapanel/current/deploy/el10/setup.sh --add-service=dns --tmux
```

Or adjust visible UI/API modules dynamically at **Security & Operations → Server profile & modules** (`/server/profile`) after recent sign-in re-authentication.

---

## 2. Architecture, Multi-Server Clustering & Accounts (`/nodes`, `/accounts`, `/plans`, `/resellers`)

- **Control Plane (`panel-api`):** Runs unprivileged (`ultrapanel:ultrapanel`), reads secrets from `/etc/ultrapanel/api.env` (`0640 root:ultrapanel`), connects to Percona **PostgreSQL 19** over Unix socket `/run/panel-pg` using role `panel_app` (`NOSUPERUSER`, `NOBYPASSRLS`, transaction-local RLS). Migrations run separately as `panel_migrator` via `/etc/ultrapanel/migrator.env` (`0600 root:root`).
- **Host Agent (`panel-agent`):** Runs only privileged OS mutations.
  - **Single-node default:** Listens on `unix:///run/ultrapanel-agent/agent.sock` (`0660 root:ultrapanel`) enforcing TLS 1.3 SPIFFE mTLS + `SO_PEERCRED` UID verification (zero TCP port opened).
  - **Multi-node workers:** Enrolls via one-time token (`panel-agent enroll -master https://panel.example.com -token opj1...`), communicating over WireGuard / private network TCP `:7443` with mutual TLS 1.3 SPIFFE identity (`spiffe://ultrapanel/...`).
- **Accounts, Plans & Resellers:**
  - `/plans` defines quotas (disk/inode XFS project limits, CPU/memory/IOPS/PID cgroups, max sites/databases/mailboxes, PHP versions) and **Feature Access Lists**.
  - `/resellers` provisions reseller packages and scoped `/r` access; PostgreSQL Row-Level Security isolates tenants and resellers at the engine layer.
  - `/accounts/{id}` supports suspension, plan changes, password rotation, termination, and live **node-to-node account moves**.

---

## 3. Web Stack, Mail, DNS & Backups Administration

- **Web Stack:** Caddy edge (`:80/:443`) + Coraza WAF + CrowdSec HTTP/nftables bouncers → optional Vinyl Cache (`:6081`) → loopback Nginx (`:8081`) or Apache `mpm_event` (`:8082`) → rootless tenant Podman PHP-FPM / Valkey / Node.js containers.
- **DNS (`PowerDNS` + Multi-Provider + Cluster):**
  - Local PowerDNS (`gpgpgsql`) or BIND9 acts as default authoritative DNS when `dns` is enabled.
  - `/dns/cluster` replicates zones to secondary/slave nameservers.
  - `/dns/providers` manages admin/global, reseller, and per-account AES-256-GCM encrypted external DNS profiles (Cloudflare, Route 53, DigitalOcean, Hetzner, Linode, Vultr, RFC 2136, External PowerDNS) powering both DNS records and ACME `DNS-01` wildcards.
- **Mail (`/mail`, `/mail/queue`):**
  - Manage mail domains, mailboxes, Postfix queue actions (`hold`, `release`, `flush`, `delete`), Rspamd outbound spam scoring/quarantine thresholds, and Roundcube webmail SSO.
  - `nftables` (`/etc/nftables/ultrapanel.nft`) blocks legacy plaintext port `25`/`26` abuse rules as configured during setup.
- **Backups & Restores (`/backups`):**
  - Configure encrypted S3, SFTP, Google Drive, or OneDrive destinations, global nightly schedules, and account/granular restores via `fs-worker` streaming (using `/var/lib/ultrapanel/tmp` spool paths).
- **cPanel (`cpmove`) Import (`/accounts`, `ultracli import-cpmove`):**
  - Inspect untrusted `cpmove-*.tar.gz` archives, map sites/databases/files, and import cleanly into isolated UltraPanel tenants.

---

## 4. Security, Updates & Verification (`/firewall`, `/server/updates`, `/audit`)

- **Pass 1–3 Hardening Verification:** Run the read-only host audit script after installation or upgrades:
  ```bash
  sudo /opt/ultrapanel/current/deploy/el10/verify-hardening.sh --allow-restart
  sudo /usr/sbin/ultrapanel-check-web
  ```
- **Self-Hosted RPM Mirror & Updates (`/server/updates`):**
  - Mirror upstream EL10 packages + UltraPanel RPMs into `/srv/repo/el10/beta` (`scripts/sync-mirror.sh`), test on staging, then promote atomically to `/srv/repo/el10/stable` (`scripts/promote-stable.sh`).
  - Nodes verify `channels.json` (`.sha512` + optional Ed25519 `.sig`), download verified RPMs + `.sha512` (+ `rpmsign` GPG when configured), run `ultracli migrate` via `/etc/ultrapanel/migrator.env`, swap `/opt/ultrapanel/current`, restart units, and auto-rollback if `/readyz` fails.
  - Admins can switch between **Stable** and **Beta** channels and stream live logs from `/server/updates` (protected by CSRF + 15-minute step-up re-auth).
- **Audit Log & Billing Integrations (`/audit`, `/billing`, `/integrations`):** All admin, reseller, customer, CLI, and billing API actions are recorded in append-only `audit_log`; `/billing` manages HMAC-signed WHMCS and Blesta integrations (`integrations/whmcs/`, `integrations/blesta/`).
