# UltraPanel Developer Guide & Coding Standards

This document defines UltraPanel's architecture boundaries, contributor workflow, and **Drupal-inspired strict coding, security, and database rules** for Go and EL10 shell code. Maintainers and admins use this standard as the merge bar for every Pull Request.

---

## 1. Architecture & Privilege Boundaries

UltraPanel physically separates unprivileged web/control-plane code from privileged host operations:

```text
cmd/panel-api      -> HTTP UI/API, auth, navigation gates, outbox, janitor (non-root: ultrapanel)
cmd/panel-agent    -> Host OS mutations (Podman, Caddy, nftables, ClamAV) (root / dropped workers)
cmd/ultracli       -> Admin CLI, schema migrator (panel_migrator), self-hosted RPM updater
cmd/pkgacct        -> Account export (.tar.zst / .tar.gz / stream)
cmd/restorepkg     -> Account restore & mTLS/SSH transfer receiver

internal/nav/      -> Single source of truth (navigation.yaml) for sidebar + RequireGate middleware
internal/paneldb/  -> PostgreSQL 19 pool, migrations, Scope/RLS transactions, outbox
internal/nodes/    -> Control-plane mTLS/UDS client dispatcher & status sync
internal/agent/    -> gRPC server handlers (host-only; NEVER import from internal/web)
internal/web/      -> SSR html/template + HTMX UI, REST /api/v1, sessions, CSRF, rate limits
```

**Hard Rule:** `internal/web` and `internal/paneldb` must **never** import `internal/agent` or execute local host OS tools (`useradd`, `nft`, `podman`, `systemctl`). All host mutations travel over typed protobuf RPCs in [`api/proto/ultrapanel/agent/v1/agent.proto`](file:///home/tuhin/Downloads/UltraPanel/api/proto/ultrapanel/agent/v1/agent.proto).

---

## 2. Strict Coding Standards (Drupal-Style Discipline for Go)

Inspired by Drupal's strict coding, documentation, and security standards:

### A. Formatting, Structure & Documentation
1. **`gofmt` & `go vet` Clean:** Every new or modified `.go` file must be formatted with `gofmt` (do not reformat unrelated untouched files in feature PRs) and pass `go vet ./...` and `go vet -tags integration ./...` with zero warnings.
2. **Docblocks on Every Exported Symbol:** Every exported package, type, function, constant, and method must have a concise Go doc comment starting with the symbol name and ending with a period (e.g., `// TriggerAutoSSL resets a domain's certificate state...`). Comment the *non-obvious why*, never the *obvious what*.
3. **Small Single-Purpose Functions:** Keep nesting shallow; use early returns on errors (`if err != nil { return err }`) rather than deeply nested `else` blocks.
4. **No Duplicated Logic:** Extract shared helpers or data tables when two handlers, validators, or providers share structure.
5. **Typed Enums & Constants:** Validate enums cleanly against allowlists (see `nav.ServerProfile`, `updater.NormalizeChannel`, `certs.ValidateMinTLS`). Never accept arbitrary strings straight into configs or SQL.
6. **Zero Dead Code & Unused Imports:** Remove unused helpers, commented-out blocks, and temporary debug prints before opening a PR.

### B. Database & Fail-Closed RLS Rules (`internal/paneldb/`)
UltraPanel enforces PostgreSQL Row-Level Security (`NOBYPASSRLS` on `panel_app` and `panel_readonly`) plus an automated `go/ast` static analyzer in [`internal/paneldb/rls_test.go`](file:///home/tuhin/Downloads/UltraPanel/internal/paneldb/rls_test.go):

1. **5-Class Table Taxonomy:** Every new SQL table in `internal/paneldb/migrations/` must be classified in `rls_test.go` (`Class 1` direct tenant, `Class 2` indirect FK, `Class 3` mixed scope, `Class 4` pre-auth/session, `Class 5` global/ops).
2. **Mandatory Scoped Transactions:** Every read on Class 1–3 tables must use `db.InScopedReadTx(ctx, sc, ...)`; every write must use `db.InScopedTx(ctx, sc, ...)`. Direct `db.Pool` or `db.InTx` on Class 1–3 tables fails `TestNoUnscopedClass1To3QueriesInPanelDB`.
3. **Transaction-Local GUCs Only:** Never issue session-level `SET app.scope_*`. Scoping uses `set_config(..., true)` automatically inside `InScoped*`.
4. **RLS Policy Completeness:** All Class 1–3 tables require `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, both `USING (...)` and `WITH CHECK (...)`, and B-tree indexes on FK join columns (`account_id`, `domain_id`, `reseller_id`).
5. **Parameterized SQL Only:** Always pass `$1`, `$2`, ... placeholders — never concatenate variables into SQL literals (identifiers only when selected from strict internal allowlists).
6. **Expand-and-Contract Migrations:** New SQL migrations (`internal/paneldb/migrations/00XX_*.sql`) must stay backward-compatible with the previous binary version so atomic `/opt/ultrapanel/current` rollbacks never break schema queries.

### C. Web, Auth & Secrets Rules (`internal/web/`, `internal/secretbox/`)
1. **Route & UI Gate Alignment:** Every HTTP handler (Admin, Reseller `/r`, Customer `/my`) must be wrapped with `s.requireNavGate(...)` referencing an ID in [`internal/nav/navigation.yaml`](file:///home/tuhin/Downloads/UltraPanel/internal/nav/navigation.yaml) **and** still verify account ownership (`acctWritableFor` / `sc`). Never hide a sidebar link without enforcing the route gate.
2. **CSRF & Step-Up Re-Auth:** All state-changing browser `POST` routes require valid `csrf_token`. High-risk changes (passkeys/2FA, branding, billing, firewall, server profile, system updates, shell/SSH policies) must enforce `RecentSignIn()`.
3. **Templates & Escaping:** Use Go's `html/template` (never `template.HTML` on untrusted strings). Never render plaintext secrets, tokens, or private keys back into HTML or API responses; return masked hints (`••••1234`) once-shown where required.
4. **Encryption at Rest:** Encrypt stored credentials and private keys using `internal/secretbox` (AES-256-GCM with domain/context AAD).
5. **Outbound HTTP SSRF Protection:** All external provider integrations (`dnsprov`, webhooks, `appinstall`) must validate targets against loopback/link-local/RFC1918 guards and enforce explicit HTTP timeouts.

### D. Host Agent & Shell Rules (`internal/agent/`, `scripts/`, `deploy/`)
1. **No Raw Shells in Go:** Always invoke host tools with `exec.CommandContext(ctx, bin, args...)` and strictly validated arguments — never `sh -c`.
2. **Path Confinement:** Always resolve symlinks (`filepath.EvalSymlinks`) and verify canonical tenant root prefixes (`/srv/tenants/<uid>/`) before reading, writing, restoring, or quarantining files.
3. **Atomic Writes & Permissions:** Stage config/cert/key updates via temp file + `0600` (`keys/env`) or `0644` (`certs/repo`) + atomic rename.
4. **Shell Scripts:** All `.sh` scripts must use `set -euo pipefail`, quote all expansions (`"$var"`), pass `bash -n`, and avoid leaving secrets on CLI argv.

### E. Clean-Room & Licensing Boundary
- `/home/tuhin/Downloads/UltraPanel/Source/` is excluded via `.gitignore` and **must stay untracked**.
- Inspect third-party code only as behavioral reference when needed; write 100% original Go/SQL/HTML/bash code and never copy source code, comments, or strings verbatim.

---

## 3. Protobuf & Test Requirements

- **Modifying gRPC APIs:** Edit `api/proto/ultrapanel/agent/v1/agent.proto` and regenerate Go bindings with `make proto` (uses pinned `tools/protogen`; no external `protoc`/`buf` needed).
- **Mandatory Local Checks Before Pushing:**
  ```bash
  git diff --name-only --diff-filter=AM -- '*.go' | xargs -r gofmt -l
  go vet ./...
  go vet -tags integration ./...
  go test -count=1 ./...
  bash -n scripts/*.sh deploy/el10/*.sh
  ```
- **Live PostgreSQL Integration Suite (when PG is available):**
  ```bash
  ULTRAPANEL_TEST_PG_DSN='postgres://postgres@/ultrapanel_test?host=/run/panel-pg' \
    go test -tags integration -p 1 -count=1 ./internal/paneldb/ ./internal/web/ ./internal/nodes/
  ```
