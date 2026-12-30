# 02 — Master Architecture Blueprint

## 1. System Vision & Design Principles

* **Zero Proprietary Lock-In:** 100% open-source enterprise equivalents (**Percona**, **Vinyl Cache 9.1 LTS**, **Valkey 9**, **Caddy + Coraza WAF**, **CrowdSec**, **Podman**) replacing paid commercial stacks. No Docker, no Redis, no legacy FTP.
* **Strict Blast-Radius Isolation:** Only the edge proxy (**Caddy**) binds to public interfaces (`0.0.0.0` / `[::]`). Every internal service is confined to loopback (`127.0.0.1`) or permission-locked Unix sockets.
* **Control Panel / Customer Separation:** The Control Panel database (**Percona Distribution for PostgreSQL 19.0.1**) runs with TCP networking completely disabled (`listen_addresses = ''`) over a permission-locked Unix socket (`/run/panel-pg/.s.PGSQL.5432`) and is strictly inaccessible to customer workloads, web workers, and SFTP users.
* **Native Performance with Per-Site Flexibility:** Stateless edge and cache layers run on RAM-first paths (`tmpfs` + `malloc`), stateful databases and kernel security run natively under `systemd`, and customer PHP + Valkey workloads run in rootless Podman containers behind a **switchable Nginx / Apache (`mpm_event`)** loopback origin (default selectable during installation: Nginx or Apache, plus per-account and per-site switching).

---

## 2. Supported OS & System Baseline

* **Operating Systems:** AlmaLinux 10.x+ / Rocky Linux 10.x+ (`x86_64` & `ARM64` / `aarch64`)
* **Init & Container Runtime:** `systemd` (native services) + **Podman** (Quadlets in `/etc/containers/systemd/` and per-tenant rootless Quadlets in `/etc/containers/systemd/users/<uid>/` — **no Docker**)
* **Control Plane Backend:** Native Go (`panel-api` + `panel-agent`)
* **File Transfer:** Full-isolation SFTP (`internal-sftp` chroot — **no FTP**)
* **Filesystem & Quotas:** XFS with project quotas (`pquota`) on `/srv/tenants` for hard block and inode limits
* **Reference High-Density Node:** Dual Xeon Gold 6240 (36C/72T), 256 GB DDR4 ECC RAM, 2x 1.92 TB NVMe (Software RAID-1) with NUMA pinning (MySQL on Node 0; Edge/Cache/Tenants on Node 1)

---

## 3. Core Technology Stack Matrix

| Layer | Component | Target Version | Role & Scope |
| --- | --- | --- | --- |
| **Edge Proxy & TLS** | **Caddy** (`xcaddy` build) | Latest | Public HTTP/1.1, HTTP/2, HTTP/3 (QUIC), Auto-TLS / ACME |
| **L7 Web Firewall** | **Coraza WAF** (OWASP CRS) | Latest | In-process Caddy module inspecting HTTP headers and bodies (JSON audit logs) |
| **Threat Intelligence** | **CrowdSec** (LAPI + Bouncers) | Latest | Dual-layer blocking: `nftables` (L3/L4) + Caddy HTTP (L7) |
| **HTTP Full-Page Cache** | **Vinyl Cache (LTS)** | `9.1.1` | RAM-based reverse-proxy cache (`vinyld`, VCL 4.1) routing per-site to Nginx or Apache |
| **Web Server (Switchable)** | **Nginx** (default) / **Apache `httpd`** (`mpm_event`) | Latest EL10 | Loopback origins; Nginx for speed & custom rules, Apache per-site toggle for live `.htaccess` |
| **App Runtime** | **PHP-FPM** (Rootless Podman) | Multi-version | Isolated per-tenant containers communicating over Unix sockets |
| **Object & Session Cache** | **Valkey** (Rootless Podman) | `9.0.9` | Isolated per-tenant Unix-socket containers (sessions, object cache, queues) |
| **Control Panel DB** | **Percona Dist. for PostgreSQL** | `19.0.1` | **Control Panel ONLY** (Unix socket `/run/panel-pg`, `listen_addresses = ''`, `pg_tde`, `pgAudit 19.0`, `pg_stat_monitor 2.4.1`) |
| **Customer DB** | **Percona Server for MySQL** | `9.7.4-4` (LTS) | **Customer workloads ONLY** (`caching_sha2_password`, `t<uid>_%` isolation) |
| **Malware Scanning** | **ImunifyAV + ClamAV** | Latest | ImunifyAV for web/PHP; ClamAV on-demand uploads (staggered) |
| **Backups** | **pgBackRest + XtraBackup + Restic** | `2.60.1` / `9.7.2-2` | Physical hot DB backups + encrypted off-server S3/OAuth tenant snapshots |
| **Observability** | **Percona Monitoring (PMM)** | Latest | Query analytics (PG 19 / MySQL 9.7) & host telemetry |

---

## 4. Request Flow & Port Layout

### End-to-End Request Path

1. **Kernel Firewall (`nftables` + CrowdSec Firewall Bouncer):** Drops banned IPs at L3/L4 before traffic reaches userspace.
2. **Caddy Edge (`:80` / `:443` TCP & UDP):** Terminates Auto-TLS / HTTP/3, checks CrowdSec HTTP Bouncer (`127.0.0.1:8080`), and runs Coraza WAF (OWASP CRS). Blocked attacks return `403` and feed CrowdSec JSON logs.
3. **Vinyl Cache 9.1 (`127.0.0.1:6081`):** Serves full-page cache **HITs** directly from RAM. On a **MISS**, `routes.vcl` forwards the request to either **Nginx (`127.0.0.1:8081`)** or **Apache (`127.0.0.1:8082`)** based on the site or account origin setting (defaulting to Nginx, selectable per install and per site). If Vinyl is unavailable, Caddy fails over directly to the site's origin.
4. **Loopback Web Origin (Nginx `:8081` or Apache `:8082`):** Serves static files and proxies PHP requests to the tenant's rootless Podman PHP-FPM Unix socket (`/run/tenants/t<uid>/php-fpm/php<tag>.sock`).
5. **Tenant App & Data Layer:** PHP-FPM connects to the tenant's isolated **Valkey 9** Unix socket (`/run/tenants/t<uid>/valkey/valkey.sock`, mounted inside container at `/run/valkey/valkey.sock`) and **Percona MySQL 9.7 LTS** (`/run/mysqld/mysqld.sock`). The **Go Control Plane (`panel-api`)** connects exclusively to **Percona PostgreSQL 19.0.1** (`/run/panel-pg/.s.PGSQL.5432`).

### Network Binding & Port Map

| Service | Bind Address | Port / Socket | Exposure | Notes |
| --- | --- | --- | --- | --- |
| **Caddy (Edge)** | `0.0.0.0`, `[::]` | `80`, `443` (TCP/UDP) | Public | Only public web entry point |
| **Caddy Admin** | `127.0.0.1` | `2019` | Loopback | Config validation & reloads |
| **CrowdSec LAPI** | `127.0.0.1` | `8080` | Loopback | Local API for HTTP & nftables bouncers |
| **CrowdSec AppSec** | `127.0.0.1` | `7422` | Loopback | Optional virtual patching |
| **Origin Nginx** | `127.0.0.1` | `8081` | Loopback | Default high-speed origin (per-site/account switchable) |
| **Origin Apache (`mpm_event`)** | `127.0.0.1` | `8082` | Loopback | Per-site/account live `.htaccess` origin |
| **Control Plane API (`panel-api`)** | `127.0.0.1` | `8090` | Loopback | Reached via SSH tunnel or private admin proxy |
| **Vinyl Cache 9.1 (`vinyld`)** | `127.0.0.1` | `6081` | Loopback | HTTP reverse-proxy full-page cache |
| **Vinyl Admin (`vinyladm`)** | `127.0.0.1` | `6082` | Loopback | Live VCL compile & zero-downtime switch |
| **Vinyl Purge Listener** | `127.0.0.1` | `6083` | Loopback | Accepts `PURGE` / `BAN` from tenant PHP containers only |
| **Panel Agent (gRPC)** | Private / WireGuard | `7443` | mTLS Only | Accepts master SPIFFE cert only |
| **Tenant PHP-FPM** | None (TCP Off) | `/run/tenants/t<uid>/php-fpm/php<ver>.sock` | Local Socket | Rootless Podman Quadlet (`0660`, shared via `up-web`) |
| **Tenant Valkey 9** | None (TCP Off) | `/run/tenants/t<uid>/valkey/valkey.sock` | Local Socket | Rootless Podman Quadlet (`0660`, private `0700` dir) |
| **Percona MySQL 9.7 LTS** | `127.0.0.1` / Socket | `3306` / `/run/mysqld/mysqld.sock` | Loopback / Socket | Customer DBs (`t<uid>_%` only) |
| **Percona PG 19.0.1** | None (TCP Off) | `/run/panel-pg/.s.PGSQL.5432` | Local Socket | `0750 postgres:panel` (Control Panel only) |

---

## 5. Database Architecture & Isolation Rules

### Control Panel Database — Percona Distribution for PostgreSQL 19.0.1

* **Strict Isolation:** Configured with `listen_addresses = ''` (TCP disabled), `unix_socket_directories = '/run/panel-pg'`, and `0750 postgres:panel` permissions via `/etc/tmpfiles.d/panel-pg.conf`. Customer workloads and SFTP users have zero read/traverse access.
* **Enterprise Extensions:** `pg_tde` (Transparent Data Encryption), `pgAudit 19.0` (administrative query auditing), `pg_stat_monitor 2.4.1`, and `REPACK CONCURRENTLY` for zero-downtime bloat removal.
* **Auth:** `scram-sha-256` enforced (`md5` deprecated).

### Customer Database — Percona Server for MySQL 9.7.4-4 (LTS)

* **Strict Tenant Scoping:** One MySQL user per customer DB user with `MAX_USER_CONNECTIONS` enforced per plan and grants restricted to `t<uid>_%` schemas. `local_infile = 0` enforced globally.
* **9.7 LTS Compliance:** `caching_sha2_password` exclusively (`mysql_native_password` is removed in 9.7); `component_percona_keyring_encrypted_file` enabled for data-at-rest encryption; `audit_log_filter.format = JSONL` enabled.
* **NUMA Pinning (Dual-Socket Nodes):** Launched via `numactl --cpunodebind=0 --membind=0` with `innodb_buffer_pool_size=96G` and `innodb_flush_method=O_DIRECT` on 256 GB nodes.

### Object Cache — Valkey 9.0.9 (Per-Tenant Podman)

* **Isolation:** Dedicated rootless Podman Quadlet per tenant over `/run/tenants/t<uid>/valkey/valkey.sock` (container path `/run/valkey/valkey.sock`).
* **RAM-Only Caching:** Configured with `--maxmemory` bounded by plan (default `128mb`, plan cap `32mb`–`4096mb`), `--maxmemory-policy allkeys-lru`, `--save ""`, and `--appendonly no`. Never mixed with full-page HTML caching (handled by Vinyl Cache 9.1).

---

## 6. Security & Defense-in-Depth Stack

1. **Layer 3/4 (Kernel):** `nftables` / `firewalld` default-deny inbound policy (allow `22`, `80`, `443` TCP/UDP only) + CrowdSec Firewall Bouncer for automatic IP drops + `tc` per-account egress shaping to protect 1 Gbit/s uplinks.
2. **Layer 7 (HTTP Edge):** Caddy + Coraza WAF (OWASP CRS) + CrowdSec HTTP Bouncer. Coraza JSON block logs (`/var/log/ultrapanel/web/<domain>.firewall.log`) feed directly into CrowdSec to ban repeat attackers at the kernel level.
3. **Malware & File Integrity:**
   * **ImunifyAV:** Scheduled webroot and PHP malware scanning.
   * **ClamAV:** On-demand upload/archive scanning only (staggered to avoid overlapping full-disk RAM spikes with ImunifyAV).
4. **Account & Container Isolation:** Every customer account runs under a dedicated OS UID/GID (`t<uid>`, `uid >= 100000`, `nologin`) with rootless Podman (`--cap-drop=all`, read-only rootfs, unique SELinux MCS category pair), `systemd` `cgroups v2` slice limits (`CPUQuota`, `MemoryMax`, `MemorySwapMax=0`, `TasksMax=150`), XFS `pquota` disk/inode limits, and chrooted `internal-sftp`.

---

## 7. Service Runtime & Systemd Boot Order

| Tier | Services | Runtime | Startup Dependency |
| --- | --- | --- | --- |
| **Tier 1: Data & Security** | `postgresql-19`, `mysqld`, `crowdsec`, `crowdsec-firewall-bouncer` | Native `systemd` | `After=network-online.target` |
| **Tier 2: Control & Origins** | `ultrapanel-api`, `ultrapanel-agent`, `nginx`, `httpd`, tenant Podman Quadlets (`up-php-fpm-*`, `up-valkey`) | Native `systemd` + Rootless Podman | `After=Tier 1` |
| **Tier 3: Cache Layer** | `vinyl` (`vinyld` with `/var/lib/vinyl-cache` on `tmpfs`, `LimitMEMLOCK=infinity`) | Native `systemd` | `After=Tier 2` |
| **Tier 4: Public Edge** | `caddy` (with Coraza + CrowdSec modules) | Native `systemd` | `After=crowdsec.service vinyl.service` |

---

## 8. Backup, Disaster Recovery & Observability

* **Control Panel PostgreSQL 19.0.1:** Continuous WAL archiving + incremental physical backups via **pgBackRest 2.60.1** to S3-compatible object storage (RPO 5 minutes or less).
* **Customer MySQL 9.7 LTS:** Hot physical node backups via **Percona XtraBackup 9.7.2-2** + per-tenant logical dumps (`mydumper`) for self-service account restores.
* **Customer Files & Configs (`/etc`, `/srv/tenants`):** Encrypted, deduplicated snapshots via **Restic** to off-server S3/OAuth destinations using ephemeral `tmpfs` credentials passed over mTLS only during active jobs.
* **Monitoring:** **Percona Monitoring and Management (PMM)** agent collecting PostgreSQL 19, MySQL 9.7, and Linux OS/NVMe telemetry over loopback or private WireGuard VPN.
