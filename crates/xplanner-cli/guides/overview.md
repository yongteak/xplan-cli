# XPlanFlow CLI Guide (Overview)

`xplan` is the first-class CLI for humans and AI coding agents operating against an XPlanFlow v2 HTTP API server (also installed with the `xplanflow` command alias).

## 1. Low-Token Discovery Workflow (`search` -> `schema` -> Execute)

Instead of loading the entire command tree into context, use the 2-step offline discovery flow:

```sh
# 1) Search matching canonical commands by intent (~1 KB, offline)
xplan search "create task" -q
xplan search "weekly report" --limit 5 -q

# 2) Inspect flags, positionals, and safety policy for a single command (~1-3 KB, offline)
xplan schema wbs import -q
xplan schema org finance summary -q

# 3) Optional: compact overview of all 14 canonical command groups (< 12 KB)
xplan commands -q
# Full AST including all flags and hidden backward-compatible aliases:
xplan commands --full -q
```

## 2. Clean 14-Command Top-Level Taxonomy

- **Auth**: `auth {login, logout, whoami, ls, switch, rm, status, sessions, pats, reauth}`
- **Workspace**: `workspace {ls, current, use, create, patch, archive, restore, trash, restore-trash, bootstrap, my-tasks, home, portfolio, docs, files, activity, profile}`
- **Plan**: `plan {ls, current, use, core, brief, create, patch, clone, import, changes, weekly, snapshot, history, undo}`
- **Core Work**: `wbs`, `task {..., gate, checklist, assignee, label, comment, link}`, `record {..., intake}`, `doc {..., file}`
- **Organization and S4**: `org {team, resource, stakeholder, raci, assignment, member, invite, share, audit, finance}`
- **Discovery and API**: `search`, `schema`, `api`, `guide`, `doctor`
- **Server Ops**: `server {init, serve, start, stop, restart, reload, status, logs, service, db, admin, config, gc-blobs}`

All legacy flat commands (`login`, `whoami`, `gate`, `weekly`, `undo`, `finance`, `serve`, `db`, etc.) remain available as hidden aliases for 100% backward compatibility.

## 3. Protocol and Machine Mode

- **Automatic Machine Mode**: When `stdout` is not a TTY, `CI=true`, `--json`, or `-q/--quiet` is set:
  - Exit `0`: `stdout` emits a single valid JSON document and `stderr` stays empty.
  - Exit `1`: `stdout` stays empty and `stderr` emits `{"error":{"code":"...","message":"...","httpStatus":...,"hint":"..."}}`.
- **Capabilities Check**: Run `xplan auth whoami -q` and `xplan doctor -q` to verify your active profile, workspace, plan, and effective permissions (`RBAC` intersection with PAT scopes).
- **Generic API Escape Hatch**: Run `xplan api <METHOD> <PATH> [--data <json|@file>] [--query k=v] [--header k:v] [--yes]` to call any v2 endpoint directly with automatic profile auth and UUIDv7 `X-Client-Op-Id`.

## 4. Context Management

Global context resolution order:
1. CLI flags (`--workspace`, `--plan`, `--profile`, `--host`, `--locale`)
2. Environment variables (`XPLAN_WORKSPACE`, `XPLAN_PLAN`, `XPLAN_PROFILE`, `XPLAN_API_URL`, `XPLAN_LOCALE`, `XPLAN_PAT`)
3. Active profile in `~/.config/xplanflow/config.toml` (non-sensitive metadata only; `xp_pat_` secrets live exclusively in OS Keychain or `XPLAN_PAT`)

Common bootstrap flow:
```sh
xplan workspace ls -q
xplan workspace use <WORKSPACE_ID> -q
xplan plan ls -q
xplan plan use <PLAN_ID> -q
xplan plan brief --max-tokens 4000 -q
```

## 5. Human Keys

Commands accept either ULID/UUID IDs or plan-scoped Human Keys resolved via `GET /api/v2/plans/{plan_id}/resolve`:
- WBS tasks: `WBS-1`, `WBS-1.2`, or custom code (`WBS-BE-01`)
- Execution tasks: `TASK-12`
- RAID records: `ISSUE-4`, `RISK-3`, `DEC-8`, `POL-2`, `CHG-5`, `ASM-1`
- Intakes: `INTAKE-7`
- Documents: `DOC-3`

Invalid keys (`TASK-0`, `TASK-012`, `WBS-0.1`, bare numbers like `12`) fail fast with `validation_failed`.

## 6. Safety Guards

- **Bulk mutations default to dry-run**: `wbs import`, `plan import`, `record intake accept`, and `org raci put` validate without committing unless `--execute` is passed.
- **Deterministic idempotency**: `wbs import --execute` derives `clientOpId = imp_<sha256_16>_s<baseSeq>` from the plan ID, `baseSeq`, and file bytes so retries never duplicate tasks.
- **Destructive commands require `--yes` in non-TTY**: `rm`, `trash`, `purge`, `revoke`, `undo`, and `api DELETE` fail with `confirmation_required` unless `--yes` is explicitly passed.

## 7. Domain Guides

- `xplan guide overview` (this guide)
- `xplan wbs guide` (or `xplan guide wbs`)
- `xplan task guide` (or `xplan guide task`)
- `xplan record guide`
- `xplan doc guide`
- `xplan plan weekly guide` (or `xplan weekly guide`)
