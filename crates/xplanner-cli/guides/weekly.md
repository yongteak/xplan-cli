# XPlanFlow Weekly Report Guide (`xplan plan weekly`)

This contract describes how to inspect, update, and close weekly status reports through `xplan plan weekly` (or the `xplan weekly` alias).

## 1. Command Overview

| Command | HTTP API | Required Scope | Notes |
|---|---|---|---|
| `xplan plan weekly draft get [--status-date YYYY-MM-DD]` | `GET /api/v2/plans/{plan_id}/weekly/draft` | `read` | Returns the latest draft or the draft for `statusDate` (may be `null` if none exists). |
| `xplan plan weekly draft generate --status-date YYYY-MM-DD [--apply] [--note <text>]` | `GET /api/v2/plans/{plan_id}/weekly/draft/generate` | `write` (`editor+` for `--apply`) | Aggregates live WBS, tasks, QA gates, RAID, intakes, and S4 EVM into a `WeeklyReportDraft` (saves via `PUT /weekly/draft` when `--apply` is passed). |
| `xplan plan weekly draft put --status-date YYYY-MM-DD (--file <path> \| --data <json>)` | `PUT /api/v2/plans/{plan_id}/weekly/draft` | `write` (`editor+`) | Upserts the weekly draft payload for `statusDate`. |
| `xplan plan weekly close --status-date YYYY-MM-DD [--note <text>] [--file <path> \| --data <json>]` | `POST /api/v2/plans/{plan_id}/weekly/close` | `write` (`editor+`) | Freezes the draft into an immutable `weekly_closed` plan snapshot (`plan_snapshots`). |
| `xplan plan weekly closed ls` | `GET /api/v2/plans/{plan_id}/weekly/closed` | `read` | Lists closed weekly report snapshots for the active plan. |
| `xplan plan weekly guide` | Offline (bundled) | `read` | Prints this contract. |

## 2. Draft Payload Contract (`PUT /api/v2/plans/{plan_id}/weekly/draft`)

Request JSON sent to the server:

```json
{
  "statusDate": "2026-12-18",
  "draft": {
    "summary": "Core API milestone completed; integration tests green.",
    "highlights": [
      "Completed authentication and RBAC audit coverage",
      "Reduced schedule recalculation latency"
    ],
    "nextWeekPlans": [
      "Finalize release verification checklist",
      "Run cross-platform smoke checks"
    ],
    "risksAndBlockers": [
      {
        "title": "Staging environment maintenance window",
        "mitigation": "Scheduled cutover for Saturday 02:00 UTC"
      }
    ],
    "metrics": {
      "overallProgress": 72,
      "delayedTasks": 1
    }
  }
}
```

### Rules & Invariants

1. `statusDate` must be a valid calendar date in `YYYY-MM-DD` format.
2. When providing `--file` or `--data` to `plan weekly draft put`, pass either the draft JSON object itself (wrapped automatically into `{"statusDate": ..., "draft": <value>}`) or a full envelope containing `draft`.
3. Closing a weekly report creates an immutable `plan_snapshots` entry with `kind = "weekly_closed"` and `periodKey = statusDate`.
4. **S4 Financial Isolation (`INV-CLI-05`)**: If the calling actor lacks `cost.view` permission, the server automatically redacts all S4 financial keys from both draft reads and closed weekly snapshots. Clients never fabricate or bypass financial redaction.
5. All write requests automatically include a UUIDv7 `X-Client-Op-Id` header (or `--client-op-id` if explicitly provided).

## 3. Recommended Agent Workflow

```bash
# 1. Check existing draft
xplan --plan <PLAN_ID> plan weekly draft get --status-date 2026-12-18 -q

# 2. Save updated draft from a JSON file
xplan --plan <PLAN_ID> plan weekly draft put \
  --status-date 2026-12-18 \
  --file ./weekly-2026-12-18.json -q

# 3. Close the weekly report into an immutable snapshot
xplan --plan <PLAN_ID> plan weekly close \
  --status-date 2026-12-18 \
  --note "Week 51 sign-off" -q

# 4. Verify closed history
xplan --plan <PLAN_ID> plan weekly closed ls -q
```
