# XPlanFlow CLI `doc` (Documents) Execution Contract

This guide specifies the execution contract for humans and AI agents listing, reading, creating, editing, restoring, purging, and spawning work from plan documents (meeting notes, memos, and reference materials) via `xplan doc`.

## 1. Document Kinds (`--kind`) and Visibility (`--visibility`)

| Field | Allowed Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `kind` | `meeting`, `memo`, `material` | `memo` | Meeting notes (`meeting`), memo (`memo`), or reference material (`material`) |
| `visibility` | `private`, `plan` | `private` | Author-only (`private`) or visible to plan members (`plan`) |

## 2. Access Control and Security Invariants

- Documents with `visibility="private"` can only be read, updated, deleted, or commented on by their author. Access attempts or Human Key (`DOC-3`) resolution by other users return `404 not_found`.
- Changing another author's `plan`-visible document to `private` (`patch --visibility private`) is rejected by the server with `403 forbidden`.
- `doc ls` returns lightweight summaries (`DocumentSummary`) only; full body content (`blocks`, `plainText`) is fetched only via `doc get <key>`.
- `doc rm <key>` performs a soft delete (requires `--yes` in non-interactive mode). Soft-deleted documents can be restored with `doc restore <key>` (ULID/UUID is recommended when restoring).
- `doc purge <key>` performs an irreversible physical delete. It requires both `admin` role or higher and `--yes` in non-interactive mode.

## 3. Body Content and Meeting Date Conventions

- `--blocks`: BlockNote block tree JSON array string or `@<file_path>` (for example, `'[{"type":"paragraph","content":"Summary"}]'` or `@blocks.json`).
- `--markdown-file <path>`: Markdown file automatically converted into `BlockNote` blocks (headings `#..###`, paragraphs, bullet/numbered/check lists, quotes, fenced code blocks, dividers) and clean plain text. Cannot be combined with `--blocks`.
- `--plain-text` or `--plain-text-file <path>`: plain-text body used for full-text search and previews (automatically wrapped into `BlockNote` paragraph blocks when `--blocks` and `--markdown-file` are omitted).
- `--held-at`: meeting date (`YYYY-MM-DD`).

## 4. Spawning Work from a Document (`create-work`)

`xplan doc create-work <key> --title <title> [--work-type execution_task|record] [--kind <record_kind>] [--priority <priority>] [--due-date YYYY-MM-DD]`

- Atomically creates an execution task (`execution_task`, default) or a RAID record (`record`) from the document and links them with `entity_links(relationType="doc_mention")`.
- When `--work-type record` is specified, pass `--kind` (`issue`, `risk`, `decision`, `policy`, `change`, `assumption`).

## 5. Examples

```bash
# List plan-visible documents
xplan doc ls --plan <plan_id> --visibility plan -q

# Fetch document details (Human Key supported)
xplan doc get DOC-3 --plan <plan_id> -q

# Create meeting notes
xplan doc create --plan <plan_id> \
  --title "2026-12-17 Architecture Design Meeting" \
  --kind meeting \
  --visibility plan \
  --held-at 2026-12-17 \
  --plain-text "Finalized CLI v0.3.0 execution contract." -q

# Create an execution task from a document
xplan doc create-work DOC-3 --plan <plan_id> \
  --title "Implement attachment download path validation" \
  --work-type execution_task \
  --priority important -q

# Soft-delete, restore, and permanently purge a document
xplan doc rm DOC-3 --plan <plan_id> --yes -q
xplan doc restore <doc_id> --plan <plan_id> -q
xplan doc purge <doc_id> --plan <plan_id> --yes -q
```
