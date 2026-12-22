# XPlanFlow CLI `record` (RAID Records) Execution Contract

This guide specifies the execution contract for humans and AI agents creating and managing issues, risks, decisions, policies, change requests, and assumptions via `xplan record`.

## 1. Record Kinds (`--kind`) and Allowed Statuses (Invariant A3.3)

The server and database enforce allowed `status` values per `kind`. Invalid combinations are rejected with `400 validation_failed`.

| `--kind` | Human Key Prefix | Default Initial Status | Allowed `status` Values |
| :--- | :--- | :--- | :--- |
| `issue` | `ISSUE-<seq>` | `open` | `open`, `inProgress`, `resolved`, `closed` |
| `risk` | `RISK-<seq>` | `identified` | `identified`, `mitigating`, `occurred`, `closed` |
| `decision` | `DEC-<seq>` | `proposed` | `proposed`, `accepted`, `rejected`, `superseded` |
| `policy` | `POL-<seq>` | `proposed` | `proposed`, `accepted`, `superseded`, `deprecated` |
| `change` | `CHG-<seq>` | `requested` | `requested`, `reviewing`, `approved`, `rejected`, `applied` |
| `assumption` | `ASM-<seq>` | `proposed` | `proposed`, `accepted`, `rejected`, `closed` |

## 2. Permissions and Invariants

- Creating or transitioning a `decision` or `policy` to `accepted` (`create`, `patch`, `supersede`) requires plan `admin` role or higher.
- Allowed `severity` values: `high`, `medium`, `low`.
- Allowed `probability` and `impactScore` values: integers from `1` to `5` (recommended for `risk` records).
- `dueDate` format: ISO calendar date `YYYY-MM-DD`.
- `sections`: valid JSON object string or `@<file_path>` using the canonical section keys below so fields render in the Web UI RAID drawer and Weekly Reports.
- `rm` requires `--yes` in non-interactive (Machine Mode / CI) environments.

### Canonical `--sections` Keys by Record Kind

| `--kind` | Canonical Section Keys |
| :--- | :--- |
| `issue` | `summary`, `cause`, `resolution` |
| `risk` | `summary`, `mitigation` |
| `decision` | `context`, `decision`, `alternatives`, `consequences` |
| `policy` | `statement`, `applicability`, `exceptions`, `context` |
| `change` | `summary`, `reason`, `impactAnalysis` |
| `assumption` | `statement`, `context`, `impactAnalysis` |

## 3. Human Key Resolution Rules

- `get`, `patch`, `rm`, `raise-issue`, `supersede`, and `create-task` accept both ULID/UUID IDs and Human Keys (`ISSUE-4`, `RISK-3`, `DEC-8`, `POL-2`, `CHG-5`, `ASM-1`).
- Using a Human Key requires `--plan <plan_id>` (or a default plan configured on the active profile).
- Malformed keys (`RISK-0`, `DEC-01`, bare numbers like `3`) or keys from another domain (`DOC-3`) fail fast with `validation_failed`.

## 4. Cross-Domain Atomic Workflows

- `xplan record raise-issue RISK-3 [--title ...] [--severity high|medium|low] [--due-date YYYY-MM-DD]`
  - Allowed only on `kind='risk'` records.
  - Atomically creates a new `issue` record, transitions the source risk to `occurred`, and links them via `entity_links(related)` in a single transaction.
- `xplan record supersede DEC-8 --title "New decision title" [--due-date YYYY-MM-DD] [--sections '{...}']`
  - Allowed only on `kind='decision'` or `kind='policy'` records (requires `admin` or higher).
  - Creates a new `accepted` record and transitions the original record to `superseded`.
- `xplan record create-task ISSUE-4 [--title ...] [--priority urgent|important|medium|low] [--bucket-id <id>] [--due-date YYYY-MM-DD]`
  - Atomically creates an execution task linked to the record via `entity_links(related)`.

## 5. Examples

```bash
# List risks (JSON)
xplan record ls --plan <plan_id> --kind risk -q

# Create a risk
xplan record create --plan <plan_id> \
  --kind risk \
  --title "External payment API latency risk" \
  --severity high \
  --probability 4 \
  --impact-score 5 \
  --sections '{"mitigation":"Apply circuit breaker"}' -q

# Escalate a risk to an issue
xplan record raise-issue RISK-3 --plan <plan_id> --severity high -q

# Supersede a decision
xplan record supersede DEC-8 --plan <plan_id> --title "Adopt PostgreSQL storage" -q

# Delete a record (non-interactive)
xplan record rm ISSUE-4 --plan <plan_id> --yes -q
```
