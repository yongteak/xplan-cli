**Language**: [English](README.md) | [한국어](README.ko.md) | [User Manual (EN)](docs/manual.md) | [사용자 매뉴얼 (KO)](docs/manual.ko.md)

# XPlanFlow CLI

Official command-line client and self-hosted server binary for **XPlanFlow** ([xplanflow.com](https://xplanflow.com), `v0.3.1`, Apache-2.0).

`xplan` (installed alongside the `xplanflow` command alias) is a single native Rust binary built around a focused **2-Pillar architecture**:

1. **Client CLI (Humans and AI Coding Agents)**: Clean **14-command top-level taxonomy** (`auth`, `workspace`, `plan`, `wbs`, `task`, `record`, `doc`, `org`, `search`, `schema`, `api`, `guide`, `doctor`, `server`) with 100% hidden backward-compatible aliases, low-token 2-step offline discovery (`xplan search` -> `xplan schema`), generic HTTP escape hatch (`xplan api`), deterministic JSON machine mode (`-q` / `--json`), bundled domain guides, and human-readable keys (`WBS-1.2`, `TASK-12`, `RISK-3`, `INTAKE-7`, `DOC-3`).
2. **Self-Hosted Server Ops**: Initialize, run, and operate an XPlanFlow v2 HTTP API server backed by SQLite and local or S3-compatible object storage under `xplan server {init, serve, start, stop, restart, status, logs, reload, service, db, admin, config, gc-blobs}` (all legacy top-level server aliases remain supported).

> **Zero Frontend Bundle (`embedsFrontendDist: false`)**: This binary never embeds web frontend static assets (`dist/`). The Client CLI communicates exclusively over the XPlanFlow v2 HTTP API and never opens local Desktop `.db` files directly. See the [User Manual](docs/manual.md) for connecting Desktop (`.dmg` / `.exe`) and reverse-proxied Web frontends.

---

## Installation

### Homebrew (macOS and Linux)

```sh
brew install yongteak/tap/xplan
```

You can also install using either alias formula name (all install `xplan` and symlink `xplanflow -> xplan`):

```sh
brew install yongteak/tap/xplan-cli
# or
brew install yongteak/tap/xplanflow
```

### Shell Installer (macOS and Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh
```

The installer detects your OS and CPU architecture (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`), verifies the release archive against `SHA256SUMS`, installs `xplan` to `${XPLAN_INSTALL_DIR:-$HOME/.local/bin}/xplan` with an `xplanflow -> xplan` symlink, and verifies `xplan --version`.

To preview without downloading or modifying files:

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh -s -- --dry-run
```

### Docker (Self-Hosted API Server)

Run a self-hosted XPlanFlow API server with persistent SQLite WAL and upload storage under `/data`:

```sh
docker compose up -d --build
```

Create the initial Owner user inside the running container:

```sh
docker compose exec xplanflow xplan server admin create-owner \
  --config /data/xplanflow.toml \
  --email owner@example.com \
  --name "Admin" \
  --password "ReplaceWithStrongPassword123!" \
  --workspace "Default Workspace"
```

Check health:

```sh
curl -fsS http://127.0.0.1:8787/api/v2/health
```

### Build from Source (Cargo)

Requires Rust `1.89` or newer:

```sh
cargo install --git https://github.com/yongteak/xplan-cli --locked xplanner-cli
```

Or from a local checkout:

```sh
cargo build --release --locked --bin xplan
./target/release/xplan --version
```

---

## Quickstart

### 1. Authenticate and Inspect Capabilities

Sign in with a 6-digit device approval code (stored in your OS Keychain, never written in plaintext):

```sh
xplan auth login --host https://app.xplanflow.com
xplan auth whoami
xplan doctor -q
```

For headless CI or container environments, provide a Personal Access Token via environment variable:

```sh
export XPLAN_API_URL="https://app.xplanflow.com"
export XPLAN_PAT="xp_pat_<token>"
xplan auth whoami -q
```

### 2. Low-Token Agent Discovery (`search` -> `schema` -> `api`) and Context

```sh
# 1) Search canonical commands offline by intent (< 1.5 KB JSON)
xplan search "create task" -q

# 2) Inspect flags and safety policy for a single command (< 3 KB JSON)
xplan schema wbs import -q

# 3) Optional: compact index of all 14 canonical command groups (< 12 KB)
xplan commands -q

# 4) Call any v2 HTTP endpoint directly with profile auth + UUIDv7 clientOpId
xplan api GET /api/v2/workspaces -q

# Set default workspace and plan for the active profile
xplan workspace ls -q
xplan workspace use <workspace-ulid> -q
xplan plan ls -q
xplan plan use <plan-ulid> -q

# Fetch a token-bounded project brief designed for quick triage and AI context
xplan plan brief -q
```

### 3. Safe Bulk Mutations (`--dry-run` -> `--execute`)

Bulk writes default to non-mutating server-side validation (`POST /api/v2/plans/{id}/mutations?dryRun=true`). Review the dry-run result before committing with `--execute`:

```sh
# Read the bundled WBS contract and generate a safe staging path
xplan wbs guide
FILE="$(xplan wbs import-path --mkdir --name q3-roadmap -q | jq -r .path)"

# 1) Validate dependencies, DAG acyclicity, and invariants without mutating state
xplan wbs import --file "$FILE" --dry-run -q

# 2) Commit atomically with deterministic clientOpId idempotency
xplan wbs import --file "$FILE" --execute -q
```

Destructive commands (`rm`, `purge`, `trash`, `revoke`, `undo`) require `--yes` in non-interactive shells.

### 4. Operate a Self-Hosted Server (CLI)

```sh
# Generate xplanflow.toml, data directories, and JWT signing key
xplan server init --dir ./xplanflow-data

# Run in the foreground
xplan server serve --config ./xplanflow-data/xplanflow.toml

# Or manage as a background daemon
xplan server start --config ./xplanflow-data/xplanflow.toml
xplan server status --config ./xplanflow-data/xplanflow.toml
xplan server db integrity --config ./xplanflow-data/xplanflow.toml
```

For detailed configuration, reverse-proxy setup, Desktop/Web client pairing, and backups, read the [English User Manual](docs/manual.md) or [Korean User Manual](docs/manual.ko.md).

---

## AI Coding Agent Integration

`xplan` is designed as a CLI-first interface for AI coding agents such as Claude Code, Codex, Cursor, and Antigravity.

- **Public `llms.txt` Entrypoint**: [`llms.txt`](llms.txt) provides a concise, token-efficient entrypoint for AI agents and LLM indexers.
- **Bundled Agent Skill**: [`skills/xplan-cli/SKILL.md`](skills/xplan-cli/SKILL.md) (also installed to Homebrew `pkgshare` alongside `llms.txt` and packaged in every release tarball).
- **Machine Mode Contract**: Non-TTY execution, `CI=true`, `--json`, or `-q` switches output to strict machine mode:
  - Exit `0`: single valid JSON object on `stdout`, empty `stderr`.
  - Exit non-zero: empty `stdout`, single stable JSON error object (`{"error":{"code":...,"message":...,"hint":...}}`) on `stderr`.
- **2-Step Offline Self-Discovery**: Use `xplan search "<query>" -q` (~1 KB) followed by `xplan schema <command-path> -q` (~1-3 KB) to discover exact flags, required PAT scopes, and safety properties without dumping large catalogs or scraping `--help` text. Use `xplan commands -q` for a compact overview (< 12 KB) or `xplan commands --full -q` for the full expanded AST.

---

## Security Model

- **Fail-Closed OS Keyring**: Interactive `xplan auth login` stores `xp_pat_` tokens in the native OS credential store (`com.xplanflow.cli` on macOS Keychain, Windows Credential Manager, or Linux Secret Service). If the keyring is locked or unavailable, the CLI fails closed with `secret_store_error` and never falls back to plaintext files on disk.
- **Headless / CI Support**: Pass `XPLAN_PAT` via environment variable (held in memory only, never persisted to `~/.config/xplanflow/config.toml`). Legacy `XPLANNER_*` environment variables are also supported as a fallback.
- **Single Source of Authority (`RBAC` and `PAT` Scopes)**: Effective privileges are enforced strictly on the server as the intersection of workspace/plan RBAC roles, S4 `cost.view` financial permissions, and PAT scopes (`read`, `write`, `admin`).
- **Strict Desktop Isolation**: CLI profiles, tokens (`clientType="cli"`), and HTTP API requests are completely isolated from the XPlanFlow Desktop application and local desktop `.db` files. Revoking a CLI device token does not affect Desktop or Web sessions.
- **Log Sanitization**: Token strings matching `xp_pat_...` are redacted to `xp_pat_***` across errors and diagnostic output.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security guidelines.

---

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for build prerequisites, formatting, Clippy lints, and testing workflows.

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE-APACHE](LICENSE-APACHE) and [NOTICE](NOTICE) for details.
