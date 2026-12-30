# UltraPanel

**UltraPanel** is a security-first, multi-server web hosting control plane for **EL10** (**AlmaLinux 10 / Rocky Linux 10**, `x86_64` & `aarch64`), written cleanly in Go with privilege separation, fail-closed PostgreSQL Row-Level Security, and rootless per-tenant Podman isolation.

---

## Architecture at a Glance

| Layer / Component | Stack | Security & Isolation Boundary |
| --- | --- | --- |
| **Control Plane (`panel-api`)** | Go HTTP SSR (`html/template` + HTMX) + REST `/api/v1` | Runs unprivileged (`ultrapanel`), CSRF + Passkeys/TOTP + 15m step-up auth |
| **Control-Plane DB** | Percona Distribution for **PostgreSQL 19.0.1** | Isolated on Unix socket `/run/panel-pg` (`listen_addresses = ''`), split roles (`panel_migrator` / `panel_app` / `panel_readonly`), fail-closed **RLS** |
| **Host Agent (`panel-agent`)** | Go gRPC host broker + dropped `fs-worker` / `maildir-write` | Single-node: UDS `/run/ultrapanel-agent/agent.sock` (`SO_PEERCRED` + TLS 1.3 SPIFFE mTLS); Multi-node: TCP/WireGuard mTLS |
| **Web & Cache Stack** | **Caddy** (AutoSSL + Coraza WAF + CrowdSec) + **Vinyl Cache 9.1 LTS** (`:6081`) + switchable **Nginx** / **Apache `mpm_event`** + **Multi-PHP (7.4–8.6+)** + **Node.js (20/22/24)** | Rootless per-tenant Podman containers, Valkey 9 Unix sockets, XFS project quotas, systemd cgroups |
| **Customer Databases** | Percona Server for **MySQL 9.7.4-4 LTS** + XtraBackup `9.7.2-2` | Dedicated to tenant apps; `t<uid>_` isolated schemas & grants |
| **Mail & DNS** | Postfix, Dovecot + Sieve, Rspamd + Valkey, Roundcube SSO; Local **PowerDNS** / **BIND 9** + Cloudflare / Route 53 / DO / Hetzner / Linode / Vultr / RFC 2136 | Outbound Rspamd quarantine, AES-256-GCM encrypted DNS provider profiles, DNS-01 wildcards |
| **Backups & Packaging** | Restic (S3, SFTP, Google Drive, OneDrive), `pkgacct`/`restorepkg`, `cpmove` import, Self-hosted RPM mirror (`Stable` / `Beta`) | SHA-512 + optional Ed25519 + `rpmsign` GPG verification, atomic `/opt/ultrapanel/releases` swap & rollback |

*(Not in the stack: Docker, OpenResty, Redis, Varnish, FTP, MariaDB switching, customer PostgreSQL, MongoDB, Python, or Ruby.)*

---

## Documentation Hub

| Guide | Audience | Covers |
| --- | --- | --- |
| [**User Guide**](docs/user-guide.md) | Hosting Users (`/my`) | Sites, Nginx/Apache, Vinyl Cache, AutoSSL & Custom SSL, WordPress, Node.js, Git, Files/SFTP/Terminal, MySQL, Email, DNS, Cron, Backups, Malware Scanner |
| [**Admin & Operations Guide**](docs/admin-guide.md) | Server Admins & Resellers (`/`, `/r`) | ApisCP-style `--tmux` / `--vars` installer, Server Profiles, Multi-Node mTLS, Plans & Resellers, Mail/DNS Ops, cPanel `cpmove` Imports, Hardening, RPM Mirror & Updates |
| [**CLI & Script Reference**](docs/cli-reference.md) | Admins & Automation | `ultracli`, `pkgacct`, `restorepkg`, `panel-api`, `panel-agent`, `install.sh`, `setup.sh`, `verify-hardening.sh`, `scripts/*.sh` |
| [**Developer Guide & Coding Rules**](docs/developer-guide.md) | Contributors & Reviewers | Trust boundaries, Drupal-style Go coding rules, Pass 2 RLS AST rules, CSRF/step-up auth, `make proto`, clean-room rules |
| [**Contributing Guide**](CONTRIBUTING.md) | GitHub Contributors | Fork/branch/PR workflow, commit conventions, pre-PR verification commands, admin merge rules |

Additional architecture specs: [00-project-overview.md](docs/00-project-overview.md) · [02-master-blueprint.md](docs/02-master-blueprint.md) · [03-decisions.md](docs/03-decisions.md) · [04-runbooks.md](docs/04-runbooks.md)

---

## Quick Start

### 1. EL10 Server Installation (ApisCP-Style + `tmux`)

```bash
# Optional: generate and customize a declarative vars file
sudo bash deploy/el10/setup.sh --write-vars=/root/ultrapanel-vars.conf

# Install from your self-hosted exclusive RPM mirror in a detached tmux session
curl -fsSL https://repo.10corp.com/el10/install.sh -o install.sh
sudo bash install.sh \
  --repo-base-url=https://repo.10corp.com/el10 \
  --channel=stable \
  --exclusive-repo \
  --vars=/root/ultrapanel-vars.conf \
  --acme-tos \
  --tmux
```

Add services anytime later on the same host (e.g., `setup.sh --add-service=mail --tmux` or `--add-service=dns --tmux`), and run `sudo /opt/ultrapanel/current/deploy/el10/verify-hardening.sh --allow-restart` to verify host hardening.

### 2. Local Development (Windows / Linux)

```powershell
# Windows local dev PostgreSQL + panel-api (http://localhost:8090)
.\scripts\dev-up.ps1
.\scripts\dev-node.ps1 -Token <join token>   # optional dry-run node agent
```

```bash
# Build static Linux binaries, vet, and test
go vet ./...
go vet -tags integration ./...
go test -count=1 ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/ ./cmd/...
```

> **Integration & Live EL10 Verification Status:** All Go unit packages, `bash -n` checks, and static RLS/AST guards run locally. Full `-tags integration` PostgreSQL 19 tests (`ULTRAPANEL_TEST_PG_DSN=... go test -tags integration -p 1 ./internal/paneldb/ ./internal/web/ ./internal/nodes/`) and live EL10 Blueprint v2 runtime verification remain for a live AlmaLinux 10 + PostgreSQL 19 staging environment. See [docs/00-project-overview.md](docs/00-project-overview.md).
