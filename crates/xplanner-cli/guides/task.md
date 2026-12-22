# XPlanFlow Execution Task, QA Gate, and Checklist Contract (`xplan task`, `gate`, `checklist`)

Use this guide when managing execution tasks (`TASK-*`), QA verification gates, and checklists.

## 1. Execution Tasks (`xplan task`)

- **Identifiers**: ULID/UUID or Human Key `TASK-<seq>` (positive integer without leading zeros, e.g. `TASK-12`).
- **Allowed `status`**: `"notStarted"` | `"inProgress"` | `"blocked"` | `"done"`.
- **Allowed `priority`**: `"urgent"` | `"important"` | `"medium"` | `"low"`.
- **Dates**: ISO calendar date `YYYY-MM-DD` (`--start-date`, `--due-date`).
- **Recurrence**: `xplan task spawn-recurrence TASK-12` creates the next recurring instance (`POST /api/v2/plans/{plan_id}/execution-tasks/{id}/spawn-recurrence`).

## 2. QA Gate Hard Lock (Invariant A3.1)

- **Allowed `gateType`**: `"qa"` | `"spec"` | `"uat"` | `"security"` | `"custom"`.
- **Allowed `status`**: `"unverified"` | `"ready"` | `"passed"` | `"failed"`.
- **Mandatory FSM rules**:
  1. Direct transition `unverified -> passed` is **forbidden** (`invariant_violation`, HTTP 409). Transition to `ready` first.
  2. Transition to `failed` **requires a non-empty `--fail-reason`** (validated both client-side and server-side with `validation_failed`).
  3. **Hard Lock**: An execution task with any non-`passed` gate cannot be set to `done` (`invariant_violation`, HTTP 409).
  4. **Auto-settle**: When all gates on a task reach `passed`, the server atomically settles the parent task to `done`. If any gate reverts from `passed` while the task is `done`, the server atomically reverts the task to `inProgress`.

## 3. Checklists (`xplan task checklist`)

- **Owner**: Defaults to `ownerType = "execution_task"` (accepts `TASK-12` or ULID); also supports `"gate_tag"`.
- **States**: `"pending"` | `"done"` | `"pass"` | `"fail"` (or `--done true|false`).
- **Promote to Task**: `xplan task checklist convert-to-task <checklist_id>` converts a checklist item into a standalone execution task.

## 4. Common Commands

```sh
# Execution tasks
xplan task ls -q
xplan task get TASK-12 -q
xplan task create --title "Implement OAuth callback" --priority important --due-date 2026-07-01 -q
xplan task patch TASK-12 --status inProgress -q
xplan task spawn-recurrence TASK-12 -q
xplan task rm TASK-12 --yes -q

# QA Gates
xplan task gate ls --task TASK-12 -q
xplan task gate create --task TASK-12 --title "Security review" --gate-type security -q
xplan task gate patch <GATE_ID> --status ready -q
xplan task gate patch <GATE_ID> --status failed --fail-reason "Missing CSRF header check" -q
xplan task gate patch <GATE_ID> --status passed -q
xplan task gate rm <GATE_ID> --yes -q

# Checklists
xplan task checklist ls --owner TASK-12 -q
xplan task checklist create --owner TASK-12 --label "Add unit tests" -q
xplan task checklist patch <ITEM_ID> --done true -q
xplan task checklist convert-to-task <ITEM_ID> -q
xplan task checklist rm <ITEM_ID> --yes -q
```
