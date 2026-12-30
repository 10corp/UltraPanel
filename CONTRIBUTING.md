# Contributing to UltraPanel

Welcome! UltraPanel is an open-source, security-first multi-server hosting control plane for EL10. We welcome bug fixes, documentation improvements, and feature pull requests.

Before writing code, please read our [Developer Guide & Coding Standards](docs/developer-guide.md).

---

## 1. GitHub Fork, Branch & Pull Request Workflow

1. **Fork & Clone**
   ```bash
   git clone https://github.com/<your-user>/ultrapanel.git
   cd ultrapanel
   git remote add upstream https://github.com/10corp/ultrapanel.git
   ```
2. **Sync `master` and Create a Topic Branch**
   Never commit directly to `master` on a PR branch. Use Conventional Commit prefixes in branch names:
   - `feat/<short-name>` — new feature
   - `fix/<short-name>` — bug or security fix
   - `docs/<short-name>` — documentation only
   - `chore/<short-name>` — build/ops/CI maintenance
   ```bash
   git fetch upstream
   git checkout -b feat/my-change upstream/master
   ```
3. **Keep Changes Focused & Modular**
   - Keep each PR scoped to one feature or fix so reviewers can audit security boundaries quickly.
   - Do **not** include secrets, `.env` files, private keys, compiled binaries, or third-party archives (`Source/` must never be tracked).
4. **Commit Message Format**
   Follow Conventional Commits matching repository history:
   - `feat(ssl): ...`
   - `fix(ops): ...`
   - `docs(readme): ...`
   - `chore(ci): ...`

---

## 2. Pre-PR Verification Gates (Required)

Run every check locally before pushing your branch:

```bash
# 1. Format only your modified Go files (avoid noisy diffs on untouched files)
git diff --name-only --diff-filter=AM -- '*.go' | xargs -r gofmt -s -w
test -z "$(git diff --name-only --diff-filter=AM -- '*.go' | xargs -r gofmt -l)"

# 2. Static analysis (unit + integration tags)
go vet ./...
go vet -tags integration ./...

# 3. Full unit test suite + Pass 2 RLS AST static guard
go test -count=1 ./...

# 4. Shell script syntax check
bash -n scripts/*.sh deploy/el10/*.sh
```

If you have PostgreSQL 18/19 available locally or on an EL10 staging node, also run:

```bash
ULTRAPANEL_TEST_PG_DSN='postgres://postgres@127.0.0.1:5432/ultrapanel_test?sslmode=disable' \
  go test -tags integration -p 1 -count=1 ./internal/paneldb/ ./internal/web/ ./internal/nodes/
```

If you modified `api/proto/**/*.proto`, regenerate Go bindings cleanly:

```bash
make proto
```

---

## 3. Repository Admin / Maintainer Merge Rules

Project administrators enforce these rules on protected branches (`master` / `main`) before clicking **Merge**:

1. **Require Pull Requests + Reviews:** No direct pushes to `master`; at least one maintainer/admin approval required (`Dismiss stale PR approvals when new commits are pushed`).
2. **Require Status Checks:** `gofmt` (changed files), `go vet ./...`, `go vet -tags integration ./...`, `go test -count=1 ./...` (including `rls_test.go`), `bash -n`, and clean-room `Source/` tracking check must pass cleanly.
3. **Security & RLS Sign-Off:** Any PR touching `migrations/`, `internal/paneldb/`, `internal/web/`, `internal/agent/`, or `deploy/` is audited against [Developer Guide §2](docs/developer-guide.md#2-strict-coding-standards-drupal-style-discipline-for-go) before merge:
   - Class 1–3 queries wrapped in `InScopedReadTx` / `InScopedTx`
   - New routes gated via `RequireGate` (`navigation.yaml`) + CSRF + `RecentSignIn()` where sensitive
   - No raw shell interpolation, no unmasked secrets, no path traversal
4. **Live EL10 Staging Gate (for OS/systemd/packaging/DB changes):** Changes to `deploy/el10/` or `scripts/` require smoke testing on AlmaLinux 10 (`verify-hardening.sh --allow-restart` + `ultrapanel-check-web`).
5. **Squash or Rebase Cleanly:** Keep commit history linear and readable.
