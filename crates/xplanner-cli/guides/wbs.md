# XPlanFlow WBS Execution Contract (`xplan wbs`)

Use this guide when reading, editing, or bulk-importing WBS schedules and dependencies.

## 1. Core Data Model and Allowed Values

- **Task identifier**: ULID/UUID or Human Key (`WBS-1`, `WBS-1.2`, or `customCode` such as `WBS-BE-01`).
  - Outline numbers (`WBS-1.2`) can shift when siblings move. `wbs patch <key>` always binds the resolved ULID and `rowVersion`.
- **`duration`**: Non-negative integer business days (`0` = milestone, `>= 1` = standard task).
- **`percentComplete`**: Float in `0.0..=100.0` (`--progress`).
- **`progressMethod`**: `"percent"` | `"0/100"` | `"50/50"` | `"milestone"`.
- **`constraintType`**: `"SNET"` (Start No Earlier Than) | `"MSO"` (Must Start On), paired with `constraintDate` (`YYYY-MM-DD`).
- **`depType`**: `"FS"` (Finish-to-Start, default) | `"SS"` | `"FF"` | `"SF"`; `lag` is an integer in business days (may be negative for lead).
- **`rank`**: Base-62 fractional index string (`a0`, `a1`, ...). When omitted on `wbs create` or `wbs import`, the CLI computes strictly ordered sibling ranks automatically.

## 2. Hard Invariants (Server-Enforced)

- **A2.1 (Acyclic Forest)**: Moving a WBS task under itself or any descendant fails with `invariant_violation` (HTTP 409).
- **A2.2 (Tree/Dependency Orthogonality)**: Dependencies between ancestor and descendant tasks are forbidden. Moving a task prunes conflicting edges atomically.
- **A2.3 (DAG Acyclicity)**: Adding a dependency cycle (e.g. `A -> B -> A`) fails with `invariant_violation` (HTTP 409).
- **A2.4 (Non-negative Duration)**: Negative durations fail with `validation_failed` (HTTP 400).
- **A3.4 (Subtree Delete)**: `wbs rm <key> --yes` soft-deletes the target task, all descendants, and attached dependencies atomically.

## 3. Safe Bulk Import Pipeline (`import-path` -> `--dry-run` -> `--execute`)

Always generate a deterministic local import file path with `import-path` (pure Rust, cross-platform, no shell `date`/`uuidgen`):

```sh
FILE=$(xplan wbs import-path --mkdir --name q3-roadmap -q | jq -r '.path')
```

Write either the **Friendly WBS JSON** format or the **Raw MutationBatch** format into `$FILE`, then dry-run first:

```sh
# Step 1: Server rollback validation (0 DB changes, INV-CLI-03)
xplan wbs import "$FILE" --dry-run -q

# Step 2: Atomic commit with deterministic clientOpId = imp_<sha256_16>_s<baseSeq> (INV-CLI-06)
xplan wbs import "$FILE" --execute -q
```

### Example A: Friendly WBS JSON Format
```json
{
  "tasks": [
    {
      "id": "phase-1",
      "parentId": null,
      "name": "Phase 1: Architecture",
      "duration": 5,
      "customCode": "WBS-ARCH-01",
      "deliverable": "Design Specification"
    },
    {
      "id": "task-api",
      "parentId": "phase-1",
      "name": "Implement v2 API",
      "duration": 8,
      "deadline": "2026-06-30",
      "progressMethod": "percent",
      "percentComplete": 0
    },
    {
      "id": "ms-launch",
      "parentId": null,
      "name": "Beta Launch",
      "duration": 0,
      "progressMethod": "milestone"
    }
  ],
  "dependencies": [
    {
      "predecessorId": "task-api",
      "successorId": "ms-launch",
      "depType": "FS",
      "lag": 0
    }
  ]
}
```

### Example B: Raw `MutationBatch` Commands Format
```json
{
  "commands": [
    {
      "op": "wbs_task_create",
      "task_id": "01JFA1Z8Q9W2X3Y4Z5A6B7C8D1",
      "parent_id": null,
      "rank": "a0",
      "name": "Kickoff",
      "duration": 1,
      "custom_code": "WBS-KICK-01"
    },
    {
      "op": "wbs_dep_add",
      "dependency_id": "01JFA1Z8Q9W2X3Y4Z5A6B7C8D2",
      "predecessor_id": "01JFA1Z8Q9W2X3Y4Z5A6B7C8D1",
      "successor_id": "01JFA1Z8Q9W2X3Y4Z5A6B7C8D3",
      "dep_type": "FS",
      "lag": 0
    }
  ]
}
```

## 4. Common Commands

```sh
xplan wbs ls -q
xplan wbs get WBS-1.2 -q
xplan wbs create --name "API Audit" --parent WBS-1 --duration 3 -q
xplan wbs patch WBS-1.2 --progress 50 --deadline 2026-07-15 --dry-run -q
xplan wbs move WBS-1.2 --parent WBS-2 -q
xplan wbs dep add --from WBS-1.1 --to WBS-1.2 --type FS --lag 1 -q
xplan wbs release-constraints -q
xplan wbs rm WBS-1.2 --yes -q
```
