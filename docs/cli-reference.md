# UltraPanel CLI & Script Reference

All Go binaries are installed atomically under `/opt/ultrapanel/releases/<version>/bin/`, linked via `/opt/ultrapanel/current/bin/` and `/usr/sbin/{ultracli,pkgacct,restorepkg}`.

---

## 1. `ultracli` (Control-Plane & Operations CLI)

**Global flags** (must appear *before* the subcommand):

- `-json` — compact machine-readable JSON output
- `-url` — API base URL (`$ULTRAPANEL_API_URL`, default `http://127.0.0.1:8090`)
- `-token` — bearer API token (`$ULTRAPANEL_API_TOKEN`)

### Core Administration & Account Lifecycle

| Command | Subcommands / Usage | Key Flags |
| --- | --- | --- |
| `ultracli version` | Print build version | — |
| `ultracli migrate` | Apply SQL migrations as `panel_migrator` | `-env` (default `/etc/ultrapanel/migrator.env`), `-dsn` |
| `ultracli user` | `list \| create \| suspend \| unsuspend \| quota \| delete \| impersonate` | `-id`, `-username`, `-email`, `-plan`, `-node` |
| `ultracli domains` | `list \| add \| remove \| origin-switch \| cache-purge` | `-id`, `-account`, `-name`, `-php`, `-server` (`nginx\|apache`) |
| `ultracli ssl` | `generate-csr \| upload-ev \| tls \| status` | `-site`, `-org`, `-alg` (`ecdsa-p256\|rsa-2048\|rsa-4096`), `-cert`, `-key`, `-force-https`, `-min-tls` |
| `ultracli php` | `install-image` | `-version`, `-source` (`repo\|almalinux10\|openpanel`), `-exclusive-repo`, `-dir`, `-deploy-dir` |
| `ultracli wp` | `install \| update \| clone \| staging \| login-url` | `-site`, `-php`, `-docroot`, `-url`, `-target`, `-staging-docroot`, `-staging-url`, `-admin` |
| `ultracli apps` | `catalog \| list \| create \| delete` | `-id`, `-account`, `-domain-id`, `-kind` (`cms\|nodejs`), `-slug`, `-name`, `-version`, `-docroot`, `-port`, `-cmd` |
| `ultracli git` | `list \| create \| deploy \| delete` | `-id`, `-account`, `-name`, `-repo`, `-branch`, `-dir` |
| `ultracli waf` | `enable \| disable \| exclude-rule \| bot-block` | `-site`, `-paranoia` (`1..4`), `-rule`, `-ua` |
| `ultracli backup` | `list \| prune` | `-account` |
| `ultracli hooks` | `list \| register \| test \| delete` | `-id`, `-name`, `-event`, `-phase` (`pre\|post`), `-type` (`webhook\|exec`), `-target`, `-secret` |
| `ultracli openapi` | Emit OpenAPI specification | `-format` (`json\|yaml`), `-server` |

### DNS, Profiles & Mail Queue

| Command | Subcommands / Usage | Key Flags |
| --- | --- | --- |
| `ultracli dns-provider` | `list \| create \| test \| set-default \| delete` | `-env`, `-dsn`, `-kek`, `-id`, `-provider` (`cloudflare\|route53\|digitalocean\|hetzner\|linode\|vultr\|powerdns-external\|rfc2136`), `-name`, `-scope` (`admin\|reseller\|account`), `-reseller-id`, `-account-id`, `-creds-file`, `-default`, `-skip-test` |
| `ultracli dns-cluster` | `list \| add \| delete` | `-id`, `-name`, `-ipv4`, `-port` |
| `ultracli server-profile` | `get \| set` | `-env`, `-dsn`, `-profile` (`full_stack\|web_only\|mail_only\|dns_only`), `-overrides` (e.g. `dns=true,mail=false`) |
| `ultracli mail-queue` | `list \| flush \| hold \| release \| delete` | `-node-id`, `-queue-id` |

### Migrations & Transfers

| Command | Subcommands / Usage | Key Flags |
| --- | --- | --- |
| `ultracli import-cpmove` | Validate/import cPanel archive | `-file <cpmove-*.tar.gz>` |
| `ultracli transfer` | `import-cpanel \| pkgacct \| push \| restorepkg \| pull` | `-file`, `-account`, `-to` / `-from` (`ssh://...` or `mtls://...`), `-stdout`, `-stdin` |

### Self-Hosted Updates & Release Signing

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `ultracli update status` | Show installed version, active channel, auto-update policy & Latest Stable/Beta | `-repo-url`, `-channel-env`, `-pubkey` |
| `ultracli update channel` | Switch active channel (`stable \| beta`) & rewrite `ultrapanel.repo` (CLI staging use) | `-channel`, `-repo-url`, `-yum-repo`, `-gpg-key` |
| `ultracli update policy` | Configure scheduled updates (`manual \| security \| automatic`) & sync `ultrapanel-upcp.timer` | `-policy`, `-channel-env` |
| `ultracli update apply` | Full-stack `upcp` update (panel RPM + `dnf upgrade` + changed PHP/Web/Node containers + rolling restart) | `-channel`, `-scope` (`full\|security\|panel`), `-panel-only`, `-force`, `-dry-run`, `-state`, `-lock`, `-log`, `-skip-migrate` |
| `ultracli update auto-run` | Execute scheduled update strictly per `ULTRAPANEL_AUTO_UPDATE` (`manual` skips cleanly) | `-channel-env`, `-state`, `-lock`, `-log` |
| `ultracli update check` | Verify legacy `ReleaseManifest` policy & expiry | `-manifest`, `-state`, `-pubkey` |
| `ultracli update sign-channels` | Generate Ed25519 release keypair or sign `channels.json` | `-gen-key <prefix>` \| `-in channels.json -key <priv.key>` |

---

## 2. `pkgacct` & `restorepkg` (Direct Node Archive / Streaming Tools)

- **`pkgacct`** — export one tenant cleanly:
  - Flags: `-account <user|uuid>`, `-out <path|->`, `-stdout`, `-format zstd|gzip|none`, `-home-root`, `-mysql-socket`, `-mysql-user`
- **`restorepkg`** — restore or pull/push live streams across nodes:
  - Source flags: `-file <path|->`, `-stdin`, `-from <ssh://...|mtls://host:port>`, `-account`, `-listen :7445`
  - SSH/mTLS flags: `-ssh-port`, `-ssh-key`, `-ssh-known-hosts`, `-ssh-strict yes|accept-new`, `-remote-bin`, `-mtls-ca`, `-mtls-cert`, `-mtls-key`, `-mtls-spiffe`
  - Target/safety flags: `-inspect`, `-dry-run`, `-username`, `-email`, `-plan`, `-node`, `-reseller`, `-home-root`, `-mysql-socket`, `-mysql-user`, `-chown`, `-verify`

---

## 3. `panel-api` & `panel-agent` Subcommands

- **`panel-api`:**
  - `panel-api serve` — start HTTP UI/API server, outbox dispatcher, and janitor
  - `panel-api create-admin -username <name> -email <addr> [-if-none]` — bootstrap initial administrator
- **`panel-agent`:**
  - `panel-agent serve` — start gRPC node agent (UDS `/run/ultrapanel-agent/agent.sock` or mTLS TCP)
  - `panel-agent enroll -master https://... -token opj1... [-dir /etc/ultrapanel/agent] [-force] [-insecure-http]` — enroll worker node
  - `panel-agent init-web` / `init-mail` / `init-dns` — service initialization helpers called by `setup.sh`
  - `panel-agent tunnel` / `fs-worker` / `maildir-write` / `version` — confined helper entrypoints (never invoked directly by users)

---

## 4. Installer, Verification & Mirror Scripts

- **`deploy/el10/install.sh`:** Verifies `channels.json.sha512` (+ optional OpenSSL Ed25519 `.sig`), imports GPG keys from `/keys/`, installs verified `ultrapanel-*.rpm` via DNF, and hands off to `setup.sh`.
- **`deploy/el10/setup.sh`:** Full EL10 provisioning & post-install role additions (`--write-vars=FILE`, `--vars=FILE`, `--profile=...`, `--add-service=mail|dns|mysql|vinyl|malware`, `--tmux` / `--background`).
- **`deploy/el10/verify-hardening.sh [--allow-restart]`:** Read-only audit verifying single-node PG socket isolation, secret permissions, UDS agent survival, SELinux `bin_t` contexts / zero AVC denials, `sshd -t`, and `systemd-analyze security`.
- **`/usr/sbin/ultrapanel-check-web`:** Inspects active web/DB/mail/DNS stack health on the host.
- **`scripts/build-rpm.sh`:** Builds static Go binaries + packages `ultrapanel-<ver>-1.el10.<arch>.rpm` + `.sha512` (optional `rpmsign` via `GPG_KEY_ID` / `--gpg-pass-file=`).
- **`scripts/sync-mirror.sh`:** Reposyncs upstream EL10 RPMs (`ultrapanel-<orig>.rpm`), generates `.sha512`, runs `createrepo_c` + GPG sign, updates `beta/channels.json`.
- **`scripts/promote-stable.sh`:** Re-verifies every `.sha512` in `beta/`, swaps `stable/` atomically, and updates `channels.json` (+ optional Ed25519 `.sig`).
