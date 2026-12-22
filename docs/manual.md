**Language**: [English](manual.md) | [한국어](manual.ko.md) | [README (EN)](../README.md) | [README (KO)](../README.ko.md)

# XPlanFlow CLI User Manual

Version: `0.3.1` | License: `Apache-2.0` | Website: [xplanflow.com](https://xplanflow.com)

---

## 1. Architecture Overview

`xplan` (with the `xplanflow` symlink alias) ships two capabilities in a single Rust binary:

1. **Client CLI**: Talks exclusively to an XPlanFlow v2 HTTP server (`https://app.xplanflow.com` or your self-hosted server). It never accesses XPlanFlow Desktop local `.db` files.
2. **Self-Hosted Server (`xplan server`)**: Runs an HTTP v2 API daemon backed by SQLite (WAL mode) and local or S3-compatible attachment storage (`local` or `s3`).

### Important Boundary: `embedsFrontendDist: false`

The `xplan` binary deliberately excludes the web frontend bundle (`dist/`). This keeps the Apache-2.0 repository small, auditable, and strictly API-first:

- **Terminal and AI Agents**: Use `xplan` directly over HTTPS.
- **Desktop App (`.dmg` / `.exe`)**: Connect the XPlanFlow Desktop app to your self-hosted API URL (`http(s)://<host>:8787`) and receive desktop UI updates independently.
- **Web Browser Access**: Place a reverse proxy (Caddy or Nginx) in front of `xplan server serve` so static web assets (`dist/`) are served at `/` and `/api/v2/*` is proxied to `:8787` on the same origin.

---

## 2. Installation

### macOS and Linux (Homebrew)

```sh
brew install yongteak/tap/xplan
```

Aliases `yongteak/tap/xplan-cli` and `yongteak/tap/xplanflow` install the same formula.

Upgrade later:

```sh
brew update && brew upgrade xplan
```

### macOS and Linux (Shell Installer)

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh
```

Environment variables supported by `install.sh`:

- `XPLAN_VERSION`: Install a specific tag such as `v0.3.1` (defaults to latest release).
- `XPLAN_INSTALL_DIR`: Target bin directory (default `$HOME/.local/bin`).
- `XPLAN_INSTALL_DRY_RUN=1`: Preview resolved target triple and download URL without changing files.

### Verify Binary

```sh
xplan --version
xplanflow --version
```

---

## 3. Client CLI Usage

### 3.1 Interactive Login (Workstation)

```sh
# Sign in to XPlanFlow Cloud
xplan auth login --host https://app.xplanflow.com

# Or sign in to a self-hosted server with a named profile
xplan auth login --host https://plan-api.example.com --profile company

# Headless browserless approval (prints verification code and URL)
xplan auth login --host https://app.xplanflow.com --no-browser

# Request admin PAT scope (requires workspace/server admin approval)
xplan auth login --host https://app.xplanflow.com --admin
```

Verify active authentication and profile context:

```sh
xplan auth whoami
xplan doctor -q
```

### 3.2 Headless / CI / Container Authentication

Set `XPLAN_PAT` in memory (never written to disk):

```sh
export XPLAN_API_URL="https://app.xplanflow.com"
export XPLAN_PAT="xp_pat_<your_token>"
export XPLAN_WORKSPACE="<workspace_ulid>"
export XPLAN_PLAN="<plan_ulid>"
```

### 3.3 Context Switching (Workspace and Plan)

Instead of passing `--workspace` and `--plan` on every invocation, persist them in your active profile:

```sh
xplan workspace ls -q
xplan workspace use <workspace-ulid> -q

xplan plan ls -q
xplan plan use <plan-ulid> -q
```

All non-sensitive profile metadata is stored in `~/.config/xplanflow/config.toml` (`0600`). Secrets stay in the OS keyring (`com.xplanflow.cli`).

### 3.4 AI Agent Discovery Workflow

For AI agents (Claude Code, Codex, Cursor, Antigravity), prefer the 2-step offline lookup to minimize prompt tokens:

1. Search intent offline (~1 KB JSON):

```sh
xplan search "gate" -q
xplan search "weekly report" -q
```

2. Inspect command schema, flags, and required PAT scope (~1-3 KB JSON):

```sh
xplan schema wbs import -q
xplan schema task patch -q
```

3. Use `xplan api` as an escape hatch for any v2 endpoint:

```sh
xplan api GET /api/v2/workspaces -q
```

### 3.5 Common Operational Commands

```sh
# Fetch concise project brief for triage
xplan plan brief -q

# Inspect tasks and WBS hierarchy
xplan wbs ls -q
xplan task ls -q

# Resolve a human key (WBS-1.2, TASK-12, RISK-3, DOC-3)
xplan plan resolve --key WBS-1.2 -q

# Safe WBS bulk import workflow
xplan wbs guide
STAGING_FILE="$(xplan wbs import-path --mkdir --name sprint-plan -q | jq -r .path)"
xplan wbs import --file "$STAGING_FILE" --dry-run -q
xplan wbs import --file "$STAGING_FILE" --execute -q
```

---

## 4. Self-Hosted Server via Docker (Recommended for Server Ops)

Docker is the simplest way to run `xplan server serve` reliably without manual daemon setup.

### 4.1 Quick Start with Docker Compose

From the repository root:

```sh
docker compose up -d --build
```

Check logs and health:

```sh
docker compose logs -f xplanflow
curl -fsS http://127.0.0.1:8787/api/v2/health
```

Expected health response:

```json
{"status":"ok","dbDriver":"sqlite","storageProvider":"local"}
```

### 4.2 Create the Initial Owner Account

Run once after starting the container:

```sh
docker compose exec xplanflow xplan server admin create-owner \
  --config /data/xplanflow.toml \
  --email owner@example.com \
  --name "Workspace Owner" \
  --password "StrongPassword123!" \
  --workspace "Engineering"
```

Save the returned one-time recovery key (`XPL-...`) in your password manager.

### 4.3 Upgrading the Docker Container

Data lives inside the `/data` volume (`xplanflow_data`). SQLite migrations run automatically on startup.

```sh
git pull
docker compose up -d --build
```

Before major upgrades, create a consistent online SQLite backup (`VACUUM INTO`):

```sh
docker compose exec xplanflow xplan server db backup \
  --config /data/xplanflow.toml \
  --out /data/backups/pre-upgrade.db
```

---

## 5. Self-Hosted Server via Native CLI

### 5.1 Initialize Workspace Directory

```sh
mkdir -p ./xplanflow-data
xplan server init --dir ./xplanflow-data
```

This creates:

- `./xplanflow-data/xplanflow.toml`: Server configuration
- `./xplanflow-data/data/xplanflow.db`: SQLite WAL database
- `./xplanflow-data/data/uploads/`: Attachment blobs
- `./xplanflow-data/data/thumbs/`: Pure-Rust local thumbnail cache
- `./xplanflow-data/data/secrets/jwt.key`: Auto-generated JWT signing secret

### 5.2 Key Configuration Options (`xplanflow.toml`)

```toml
[server]
host = "127.0.0.1"           # Use "0.0.0.0" inside containers
port = 8787
public_base_url = "https://plan-api.example.com"
allowed_origins = ["https://plan.example.com"]
trusted_proxy_hops = 1       # Set > 0 only behind a trusted reverse proxy
```

Supported environment variable overrides:

| Variable | Config Field | Description |
| :--- | :--- | :--- |
| `XPLAN_SERVER__HOST` | `server.host` | Bind IP address |
| `XPLAN_SERVER__PORT` | `server.port` | HTTP listen port |
| `XPLAN_DATABASE__SQLITE__PATH` | `database.sqlite.path` | SQLite file path |
| `XPLAN_STORAGE__LOCAL__ROOT_DIR` | `storage.local.root_dir` | Local attachment directory |
| `XPLAN_STORAGE__LOCAL__THUMB_CACHE_DIR` | `storage.local.thumb_cache_dir` | Local thumbnail cache directory |
| `XPLAN_JWT_SECRET` | `auth.jwt_secret_env` | JWT HMAC secret override |

### 5.3 Run Foreground vs Background Daemon

```sh
# Validate configuration
xplan server config validate --config ./xplanflow-data/xplanflow.toml

# Foreground (systemd, launchd, Docker)
xplan server serve --config ./xplanflow-data/xplanflow.toml

# Background daemon management
xplan server start --config ./xplanflow-data/xplanflow.toml
xplan server status --config ./xplanflow-data/xplanflow.toml
xplan server logs --config ./xplanflow-data/xplanflow.toml -n 100
xplan server reload --config ./xplanflow-data/xplanflow.toml
xplan server stop --config ./xplanflow-data/xplanflow.toml

# Print systemd or launchd unit template
xplan server service print --target systemd --config ./xplanflow-data/xplanflow.toml
xplan server service print --target launchd --config ./xplanflow-data/xplanflow.toml
```

### 5.4 Maintenance Commands

```sh
# Verify SQLite integrity
xplan server db integrity --config ./xplanflow-data/xplanflow.toml

# Online hot backup (safe while server is running)
xplan server db backup --config ./xplanflow-data/xplanflow.toml --out ./xplanflow-data/backups/snap.db

# Purge soft-deleted orphan attachment blobs and stale thumbnails
xplan server db gc-blobs --config ./xplanflow-data/xplanflow.toml --dry-run

# Emergency admin password reset (invalidates active sessions and PATs)
xplan server admin reset-password --config ./xplanflow-data/xplanflow.toml --email user@example.com --password "TempPassword123!"
```

---

## 6. Reverse Proxy and Client Pairing

### 6.1 Reverse Proxy (TLS and Web UI)

In production self-hosting, terminate HTTPS with Caddy or Nginx in front of `127.0.0.1:8787`:

- Set `trusted_proxy_hops = 1` in `xplanflow.toml` so rate limiters see the real client IP via `X-Forwarded-For`.
- Keep `allowed_origins` restricted to your Web origin.
- If you serve the compiled XPlanFlow Web `dist/` bundle from the same proxy on `/` and route `/api/v2/*` plus WebSocket upgrades to `127.0.0.1:8787`, no cross-origin CORS headers are required.

### 6.2 Connecting Desktop (`.dmg` / `.exe`) and CLI

- **XPlanFlow Desktop**: Choose server connection during onboarding and enter your server URL (`https://plan-api.example.com`). Desktop UI updates continue arriving via the desktop updater independently of your backend.
- **CLI**: Point any profile directly at your server:

```sh
xplan auth login --host https://plan-api.example.com --profile selfhosted
```

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `secret_store_error` on `xplan auth login` | OS keyring locked or headless Linux without Secret Service | Unlock keychain, or pass `XPLAN_PAT` in environment variable |
| `auth_required` in CI | No profile logged in or `XPLAN_PAT` unset | Export `XPLAN_API_URL` and `XPLAN_PAT` |
| `missing_context` | No default workspace or plan selected | Pass `--workspace` / `--plan`, or run `workspace use` / `plan use` |
| Container cannot bind or write `/data` | Host bind mount permission mismatch | Use the named volume in `docker-compose.yml` or `chown 10001:10001 <host-dir>` |
| Attachment 403 / rate-limit false positives behind proxy | `trusted_proxy_hops = 0` behind Caddy/Nginx | Set `trusted_proxy_hops = 1` (or exact proxy hop count) |
