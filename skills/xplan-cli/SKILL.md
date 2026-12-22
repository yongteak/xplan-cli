---
name: xplan-cli
description: Operate XPlanFlow v2 workspaces, plans, WBS schedules, execution tasks, QA gates, RAID records, intakes, documents, attachments, governance, and financials using the xplan CLI in deterministic machine mode.
---

# XPlanFlow CLI (`xplan` v0.3.1)

`xplan` (also installed with the `xplanflow` command alias) is a single native binary for **XPlanFlow** (`https://xplanflow.com`) built on a CLI-First 2-Pillar architecture:

1. **Client CLI** for humans and AI coding agents organized into **14 clean top-level commands** (`auth`, `workspace`, `plan`, `wbs`, `task`, `record`, `doc`, `org`, `search`, `schema`, `api`, `guide`, `doctor`, `server`) with 100% hidden backward-compatible flat aliases.
2. **Self-Hosted Server Ops** consolidated under `xplan server {init, serve, start, stop, restart, reload, status, logs, service, db, admin, config, gc-blobs}` (with backward-compatible top-level aliases `init`, `serve`, `service`, `db`, `admin`, `config`, `gc-blobs`) and zero embedded frontend static bundle (`embedsFrontendDist: false`).

## 1. Installation

Install via Homebrew (all three formula/alias names install `xplan` and symlink `xplanflow -> xplan`):

```sh
brew install yongteak/tap/xplan
# or
brew install yongteak/tap/xplan-cli
# or
brew install yongteak/tap/xplanflow
```

Or install via the cross-platform POSIX installer (verifies SHA-256 checksums against `SHA256SUMS` and installs `xplan` plus `xplanflow -> xplan`):

```sh
curl -fsSL https://raw.githubusercontent.com/yongteak/xplan-cli/main/install.sh | sh
```

Verify installation:

```sh
xplan --version
```

## 2. Authentication and Strict Session Isolation

### Interactive Login (Human Workstation)

Authenticate with a 6-digit browser approval flow:

```sh
xplan auth login --host https://app.xplanflow.com
# Optional: named profile, headless terminal, or admin scope
xplan auth login --host https://app.xplanflow.com --profile work --no-browser
xplan auth login --host https://app.xplanflow.com --admin
```

- **OS SecretStore (Fail-Closed)**: Issued tokens (`clientType="cli"`) are stored exclusively in the native OS keyring (`service = "com.xplanflow.cli"`, `account = "profile:<name>:pat"` on macOS Keychain, Windows Credential Manager, or Linux Secret Service). If the keyring is unavailable or locked, `xplan` fails closed with `secret_store_error` and **never** falls back to plaintext files on disk.
- **Non-Sensitive Local Config**: `~/.config/xplanflow/config.toml` (honoring `XDG_CONFIG_HOME`, Unix mode `0600`) stores only non-sensitive profile metadata (`api_base_url`, `email`, `user_id`, `workspace_id`, `plan_id`, `locale`, `pat_id`, `client_type`, `scopes`, and redacted `token_hint`) with **0 plaintext token bytes**.

### Headless, CI, and Container Environments

Pass a Personal Access Token via environment variables (kept in memory only, never written to disk):

```sh
export XPLAN_API_URL="https://app.xplanflow.com"
export XPLAN_PAT="<YOUR_PERSONAL_ACCESS_TOKEN>"
export XPLAN_WORKSPACE="<WORKSPACE_ULID>"
export XPLAN_PLAN="<PLAN_ULID>"
```

### Strict Isolation from Desktop App

The `xplan` CLI communicates **exclusively** with the v2 HTTP API (`--host` / `XPLAN_API_URL` / profile `api_base_url`). It is completely isolated from XPlanFlow Desktop local `.db` databases and desktop sessions:

- CLI tokens (`clientType="cli"`) are tracked separately from desktop tokens (`clientType="desktop"`), manual PATs (`clientType="pat"`), and browser web sessions.
- Revoking a CLI token (`xplan auth logout` or `DELETE /api/v2/auth/pats/{id}`) immediately invalidates CLI access without affecting desktop or web sessions.

## 3. Machine Mode Protocol and Stable Error Codes

Always pass `-q` (or `--json`) in agent and script invocations.

### Stream and Exit Code Contract

Machine Mode activates automatically whenever `stdout` is not a TTY, `CI=true`, `--json`, or `-q` / `--quiet` is passed:

- **Success (`exit 0`)**: `stdout` emits a single valid JSON document; `stderr` is empty.
- **Failure (`exit 1`)**: `stdout` is empty; `stderr` emits a single JSON error envelope:

```json
{
  "error": {
    "code": "invariant_violation",
    "message": "...",
    "httpStatus": 409,
    "hint": "...",
    "details": {}
  }
}
```

### Global Flags and Precedence

| Flag | Environment Variable | Purpose |
| :--- | :--- | :--- |
| `--json` | `XPLAN_JSON` | Force machine-readable JSON output |
| `-q, --quiet` | `XPLAN_QUIET` | Suppress human prompts/text and implicitly enable `--json` |
| `-p, --profile <NAME>` | `XPLAN_PROFILE` | Select auth profile (defaults to `active_profile` or `default`) |
| `-w, --workspace <ID>` | `XPLAN_WORKSPACE` | Target workspace ULID |
| `--plan <ID>` | `XPLAN_PLAN` | Target plan ULID |
| `--locale <ko\|en>` | `XPLAN_LOCALE` | Output and content locale (`--locale` > profile > `/auth/me` > `LC_ALL`/`LANG` > `ko`) |
| `--host <URL>` | `XPLAN_API_URL` | Override remote API base URL |
| `--client-op-id <ID>` | - | Explicit write idempotency key (auto-generated UUIDv7 if omitted) |
| `-c, --config <PATH>` | `XPLAN_CONFIG` | Server ops `xplanflow.toml` path |
| `--log-level <LEVEL>` | - | Log verbosity (`trace` \| `debug` \| `info` \| `warn` \| `error`) |

### The 13 Stable Error Codes (`error.code`)

Branch on `stderr` `.error.code` rather than matching localized text:

| Error Code | Typical HTTP | Meaning and Recommended Agent Action |
| :--- | :--- | :--- |
| `auth_required` | - / 401 | No token configured. Prompt user to run `xplan auth login --host <URL>` or set `XPLAN_PAT`. |
| `auth_error` | 401 | Expired/revoked token, invalid code, or reauth needed. Re-authenticate or rotate PAT. |
| `forbidden` | 403 | Insufficient RBAC role, missing PAT scope (`read`/`write`/`admin`), or missing S4 `cost.view`. |
| `missing_context` | - | Missing `--workspace` or `--plan` (and none saved in profile). Run `workspace ls` / `plan ls` and `use`. |
| `not_found` | 404 | Entity, profile, or Human Key not found (also returned for unauthorized D4 private plans/docs). |
| `ambiguous_key` | 409 | Multiple entities match a key. Inspect `details.candidates[]` and pass the exact ULID. |
| `validation_failed` | 400 | Invalid flag, enum, date (`YYYY-MM-DD`), locale, Human Key format, or missing `--fail-reason`. Inspect `error.details` (`field`, `allowedValues`, `reason`) to self-correct. |
| `invariant_violation` | 409 | Domain invariant failed: WBS DAG cycle, QA Gate hard lock, RACI Single-A, `baseSeq` conflict, or invalid Intake state. |
| `confirmation_required` | - | Destructive command (`rm`, `purge`, `trash`, `revoke`, `undo`, `transfer-ownership`) ran non-interactively without `--yes`. |
| `secret_store_error` | - | OS keyring locked or unavailable (e.g., headless Linux). Use `XPLAN_PAT` instead. |
| `rate_limited` | 429 | Server rate limit exceeded. Wait `retryAfterSecs` before retrying. |
| `api_error` | 5xx / net | Remote server or network failure. Fail fast; never treat as an empty success. |
| `config_error` | - | Local config file I/O, TOML parse, or safety-check failure. |

## 4. Low-Token Agent Bootstrap and 2-Step Discovery

Use the 2-step offline discovery pattern (`search` -> `schema`) to keep prompt token usage minimal:

```sh
# 1. Search canonical commands by intent offline (< 1.5 KB JSON)
xplan search "create task" -q
xplan search "weekly report" --limit 5 -q

# 2. Fetch flags, enum possibleValues, positionals, and safety policy for one command (< 3 KB JSON)
xplan schema wbs import -q
xplan schema org resource create -q
xplan schema doc file download -q
xplan schema org finance summary -q

# Optional: compact canonical overview (< 12 KB) or full expanded AST (--full)
xplan commands -q

# 3. Verify active identity, profile, context, locale, and server-computed effective capabilities
xplan auth whoami -q

# 4. Verify remote API health, secret store status, and workspace/plan connectivity
xplan doctor -q

# 5. (If workspace or plan is unset) Select active context
xplan workspace ls -q
xplan workspace use <WORKSPACE_ID> -q
xplan plan ls -q
xplan plan use <PLAN_ID> -q

# 6. Load a token-bounded project brief instead of dumping the entire raw /core payload
xplan plan brief --max-tokens 4000 -q
```

Use `xplan plan core -q` only when you specifically need every raw WBS task row and dependency edge. For any newly added or specialized v2 endpoint, use the generic HTTP escape hatch:

```sh
xplan api GET /api/v2/workspaces -q
xplan api POST /plans/<PLAN_ID>/execution-tasks --data '{"title":"Ship release"}' -q
xplan api DELETE /plans/<PLAN_ID>/execution-tasks/<TASK_ID> --yes -q
```

## 5. Human Key Syntax and Common Pitfalls

Commands accept either ULID/UUID IDs or plan-scoped Human Keys resolved via `GET /api/v2/plans/{plan_id}/resolve`:

| Entity | Human Key Pattern | Valid Examples |
| :--- | :--- | :--- |
| WBS Task | `WBS-<n>[.<n>...]`, `customCode`, or exact raw task `id` | `WBS-1`, `WBS-1.2`, `WBS-BE-01`, `MS-05`, `wbs-ms-05` |
| Execution Task | `TASK-<seq>` | `TASK-1`, `TASK-12` |
| RAID Record | `(ISSUE\|RISK\|DEC\|POL\|CHG\|ASM)-<seq>` | `ISSUE-4`, `RISK-3`, `DEC-8`, `POL-2`, `CHG-5`, `ASM-1` |
| Intake | `INTAKE-<seq>` | `INTAKE-7` |
| Document | `DOC-<seq>` | `DOC-3` |

### Pitfalls to Avoid

- **No zero or zero-padded indices**: `TASK-0`, `TASK-012`, `WBS-0.1`, `RISK-0` fail immediately with `validation_failed`.
- **No bare numbers**: Passing `12` instead of `TASK-12` fails with `validation_failed`.
- **Plan context is required**: Human Keys are plan-scoped; omit `--plan` (with no active profile `plan_id`) and the CLI returns `missing_context`.
- **No cross-entity key mixing**: Passing `RISK-3` to `doc get` or `DOC-3` to `task get` fails with `validation_failed`.
- **Outline key stability**: `WBS-1.2` can shift if sibling tasks are moved. `wbs patch WBS-1.2` binds the resolved ULID and `rowVersion`; inspect `resolvedId` and `name` in dry-run output before committing.

## 6. Safe Write Pipeline

Follow this 5-step safety pipeline for all mutations:

### Step 1: Read the Bundled Domain Guide First

Every major write domain ships an offline contract embedded in the binary:

```sh
xplan guide overview -q
xplan wbs guide -q
xplan task guide -q
xplan record guide -q
xplan doc guide -q
xplan plan weekly guide -q
```

### Step 2: Generate Safe Import Paths Without Shell Utilities

Use `wbs import-path --mkdir` (pure Rust, cross-platform, no `date`/`uuidgen`/`mkdir`):

```sh
FILE=$(xplan wbs import-path --mkdir --name q3-roadmap -q | jq -r '.path')
```

### Step 3: Dry-Run First (Default on Bulk/Composite Writes)

Bulk and composite write commands (`wbs import`, `plan import`, `record intake accept`, `org raci put`) **default to `--dry-run`**. Single WBS mutations (`wbs create`, `wbs patch`, `wbs move`, `wbs rm`, `wbs dep add|patch|rm`, `wbs release-constraints`) also support `--dry-run`.

```sh
# Server runs full RBAC + DAG cycle + invariant validation inside a rolled-back transaction (0 DB changes)
xplan wbs import "$FILE" -q
```

### Step 4: Commit Atomically with `--execute` and Deterministic Idempotency

```sh
# Commits atomically with deterministic clientOpId = imp_<sha256_16>_s<baseSeq>
xplan wbs import "$FILE" --execute -q
```

- Re-running `wbs import "$FILE" --execute` with the same `baseSeq` and file contents is 100% idempotent (`deduplicated: true`, 0 duplicate rows).
- For retriable single mutations, pass `--client-op-id <UUID_OR_KEY>` so network retries return the original `appliedSeq` without creating duplicates.
- `record intake accept INTAKE-7` and `org raci put --data '...'` likewise require `--execute` to commit.

### Step 5: Confirm Destructive Operations with `--yes` and Recover via `plan undo`

Non-interactive destructive commands (`rm`, `purge`, `trash`, `revoke`, `undo`, `transfer-ownership`) fail with `confirmation_required` unless `--yes` is explicitly passed:

```sh
xplan task rm TASK-12 --yes -q
xplan doc purge <DOC_ID> --yes -q
xplan plan history ls --limit 20 -q
xplan plan undo --yes -q
xplan plan undo --tx-id <TX_ID> --yes -q
```

## 7. Permission Single Source of Truth and S4 / D4 Boundaries

There is **no hidden client-side read-only switch**. Effective permissions are enforced exclusively by the server as the intersection:

```text
Effective Permissions = RBAC(workspace_role, plan_role, plan_capabilities) ∩ PAT(scopes)
```

- **PAT Scopes**: `read`, `write`, `admin`. Even a workspace `owner` using a `["read"]` PAT receives `403 forbidden` on any write mutation.
- **S4 Financial Isolation**:
  - `org finance *` and `org resource rates *` require `cost.view` (or `admin+` role; `selfRateVisible` applies to a member's own resource rate where configured). Without `cost.view`, `org finance *` fails with `403 forbidden`.
  - `plan brief`, `workspace portfolio`, `plan snapshot`, `plan weekly`, and `plan history` automatically omit/redact all S4 financial keys when the caller lacks `cost.view` (0-byte leakage). Never fabricate or guess missing financial numbers.
- **D4 Private and Guest Isolation**:
  - Private plans (`visibility="private"`) and other users' private documents (`visibility="private"`) return `404 not_found` to unauthorized actors.
  - Guest accounts (`member_type="guest"`) receive empty arrays `[]` from `org team ls` and `org resource ls` and cannot enumerate non-invited plans.
- **Domain Role Gates**:
  - Confirming a `decision` or `policy` (`status=accepted` or `record supersede`) and `doc purge` require plan `admin+`.
  - T3 high-risk operations (`workspace trash`, `org member transfer-ownership`) require a short-lived reauth token from `xplan auth reauth --password ...` passed via `--reauth-token` or `XPLAN_REAUTH_TOKEN`.

## 8. Domain Command Cheatsheet (14 Canonical Top-Level Groups)

All list commands use `ls` (never `list`). Use `xplan search "<intent>" -q` and `xplan schema <command-path> -q` to inspect exact flags on demand. Legacy flat aliases (`login`, `whoami`, `gate`, `checklist`, `intake`, `comment`, `file`, `link`, `assignee`, `label`, `team`, `resource`, `stakeholder`, `raci`, `assignment`, `weekly`, `snapshot`, `history`, `undo`, `my-tasks`, `home`, `portfolio`, `global`, `profile`, `member`, `invite`, `share`, `audit`, `finance`, `init`, `serve`, `service`, `db`, `admin`, `config`, `gc-blobs`) remain supported as hidden aliases.

### Auth, Discovery, API, and Context

| Group | Commands |
| :--- | :--- |
| `auth` | `login [--host] [--no-browser] [--admin]`, `logout [--local-only]`, `whoami`, `ls`, `switch <profile>`, `rm <profile> --yes`, `status`, `sessions [--revoke <id> --yes]`, `pats [--client-type cli\|desktop\|pat] [--revoke <id> --yes]`, `reauth [--password]` |
| `search` / `schema` / `api` | `search <query> [--limit 5]`, `schema <command-path...>`, `api <METHOD> <PATH> [--data <json\|@file>] [--query k=v] [--header k:v] [--yes]` |
| `guide` / `doctor` | `guide [overview\|wbs\|task]`, `doctor` |
| `workspace` | `ls`, `current`, `use <id>`, `create --name`, `patch [id]`, `archive [id]`, `restore [id]`, `trash <id> --yes [--reauth-token]`, `restore-trash <id>`, `bootstrap [id]`, `my-tasks`, `home`, `portfolio` *(S4-aware)*, `docs`, `files`, `activity`, `profile <user-id>` |
| `plan` | `ls`, `current`, `use <id>`, `core [id]`, `brief [id] [--max-tokens] [--include]`, `create --name`, `patch [id] [--active-baseline-id <id>]`, `clone [id]`, `import <file> [--execute]`, `changes [id] [--since-seq]`, `weekly {draft {get, put, generate --status-date <YYYY-MM-DD> [--apply] [--note <text>]}, close, closed ls, guide}`, `snapshot {ls, create --kind baseline (auto-captures CPM WBS/deps when payload omitted), rm --yes}`, `history ls`, `undo [--tx-id] --yes` |

### Core Planning, Execution, Records, and Docs

| Group | Commands |
| :--- | :--- |
| `wbs` | `ls [--parent]`, `get <key>`, `create --name [--parent] [--duration] [--custom-code] [--dry-run]`, `patch <key> [--progress] [--deadline] [--dry-run]`, `move <key> [--parent\|--root] [--after\|--before] [--dry-run]`, `rm <key> --yes [--dry-run]`, `dep {ls, add --from --to [--type FS\|SS\|FF\|SF] [--lag], patch <id>, rm <id> --yes}`, `release-constraints [--tasks] [--dry-run]`, `guide`, `import-path [--mkdir] [--name]`, `import <file> [--execute] [--base-seq]` |
| `task` | `ls [--status] [--priority] [--bucket-id]`, `get <key>`, `create --title [--status] [--priority] [--start-date] [--due-date]`, `patch <key>`, `rm <key> --yes`, `spawn-recurrence <key>`, `guide`, `gate {ls, create, patch, rm --yes}`, `checklist {ls, create, patch, rm --yes, convert-to-task}`, `assignee {ls, set}`, `label {ls, set}`, `comment {ls, create, patch, rm --yes}`, `link {ls, create, rm --yes}` |
| `record` | `ls [--kind] [--status]`, `get <key>`, `create --kind <issue\|risk\|decision\|policy\|change\|assumption> --title [--severity] [--sections]`, `patch <key>`, `rm <key> --yes`, `raise-issue <risk-key>`, `supersede <dec-or-pol-key> --title`, `create-task <key>`, `guide`, `intake {ls, get, create, patch, rm --yes, accept <key> [--execute]}` |
| `doc` | `ls [--kind] [--visibility]`, `get <key>`, `create --title [--kind meeting\|memo\|material] [--visibility private\|plan] [--markdown-file <path>] [--plain-text\|--plain-text-file] [--blocks] [--held-at]` *(plain-text auto-wraps into a BlockNote paragraph)*, `patch <key> [--markdown-file <path>]`, `rm <key> --yes`, `restore <id>`, `purge <id> --yes`, `create-work <key> --title [--work-type execution_task\|record]`, `guide`, `file {ls, get, upload, download [--variant original\|thumb] [--width 160\|320\|480\|640\|960\|1280] [--fit scale-down\|cover] [--mode stream\|redirect\|json], rm --yes}` |

### Organization, Governance, S4 Finance, and Server Ops

| Group | Commands |
| :--- | :--- |
| `org` | `team {ls, create, patch, rm --yes, members-set}`, `resource {ls, create, patch, rm --yes, bulk-upsert, rates *(S4)*}`, `stakeholder {ls, create, patch, put, rm --yes}`, `raci {ls, put [--execute], rm --yes}`, `assignment {ls, create, patch, put, rm --yes}`, `member {ls, patch, rm --yes, impact, transfer-ownership --reauth-token --yes, break-glass}`, `invite {ls, create, patch, revoke --yes, resend, link, requests}`, `share {ls, create, patch, rotate, revoke --yes, bulk-pause, transfer}`, `audit ls [--csv]`, `finance *(S4)* {summary, budget, cost-actuals, task-costs, solutions, assignment-rates}` |
| `server` | `init`, `serve`, `start`, `stop`, `restart`, `reload`, `status`, `logs`, `service print`, `db {migrate, backup --out, integrity, gc-blobs}`, `admin {create-owner, reset-password}`, `config {path, show, validate}`, `gc-blobs` |

## 9. Common Mistakes and Remedies

| Mistake | Error Code / Symptom | Remedy |
| :--- | :--- | :--- |
| Running `xplan task list` instead of `ls` | `validation_failed` | Always use `ls` across all domains (`task ls`, `wbs ls`, `record ls`). |
| Parsing `--help` text instead of JSON catalog | Fragile flag guesses | Run `xplan search "<query>" -q` and `xplan schema <path> -q` (or `xplan commands -q`). |
| Running `wbs import`, `intake accept`, or `raci put` without `--execute` | `dryRun: true` (no DB write) | Inspect dry-run preview first, then re-run with `--execute` to commit. |
| Transitioning a QA Gate directly `unverified -> passed` | `invariant_violation` (409) | Move gate to `--status ready` first, then `--status passed`. |
| Failing a QA Gate without `--fail-reason` | `validation_failed` (400) | Pass a non-empty `--fail-reason "<reason>"` whenever `--status failed`. |
| Marking a task `done` while a QA Gate is not `passed` | `invariant_violation` (409) | Resolve all attached QA Gates to `passed` (server auto-settles task to `done`). |
| Omitting `--yes` on `rm`, `purge`, `trash`, `revoke`, or `undo` | `confirmation_required` | Explicitly pass `--yes` in non-interactive / Machine Mode invocations. |
| Passing `TASK-0`, `TASK-012`, or bare `12` as a Human Key | `validation_failed` (400) | Use canonical keys (`TASK-12`, `WBS-1.2`, `RISK-3`) or exact ULIDs with `--plan`. |
| Running `xplan auth login` inside headless Linux / Docker | `secret_store_error` | Set `XPLAN_PAT` and `XPLAN_API_URL` environment variables instead. |
| Assuming missing `financialSummary` means budget is zero | Misleading report | Check `auth whoami -q` (`capabilities.plan.capabilities.canViewS4Financials`); omitted keys mean S4 restricted, not zero. |
| Guessing constrained enum flag values (e.g., `--grade`, `--category`, `--billing-cycle`) | `validation_failed` (400) | Inspect `xplan schema <cmd> -q` (`possibleValues`) or `error.details.allowedValues` before retrying. |
| Creating a baseline snapshot with an empty payload or forgetting activation | Blank Gantt baseline comparison | Run `xplan plan snapshot create --kind baseline --name "..." -q` without `--data` (server auto-captures CPM schedule), then run `xplan plan patch --active-baseline-id <SNAPSHOT_ID> -q`. |
| Hand-assembling weekly report draft JSON from scratch | Stale metrics or S4 schema drift | Run `xplan plan weekly draft generate --status-date YYYY-MM-DD --apply -q` (server aggregates live WBS/tasks/gates/RAID/intakes and enforces S4 0-byte redaction). |
