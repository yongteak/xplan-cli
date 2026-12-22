//! Plan governance and history commands:
//! `stakeholder`, `raci`, `assignment`, `weekly` (including bundled `guide`), `snapshot`, `history`, `undo`.

use std::collections::HashMap;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::cmd_gov::common::{
    append_query, auth_with_plan, encode_path_segment, ensure_non_empty_patch,
    format_human_summary, guard_destructive, normalize_batch_array, parse_inline_json,
    read_json_input, read_optional_json_input,
};
use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Bundled markdown contract for `xplan weekly guide`.
pub(crate) const WEEKLY_GUIDE_MD: &str = include_str!("../../guides/weekly.md");

/// Subcommands for `xplan stakeholder`.
#[derive(Debug, Subcommand)]
pub(crate) enum StakeholderAction {
    /// List plan stakeholders (`GET /api/v2/plans/{plan}/stakeholders`)
    Ls,
    /// Create a stakeholder (`POST /api/v2/plans/{plan}/stakeholders`)
    Create {
        /// Name
        #[arg(long)]
        name: String,
        /// Optional stakeholder ID
        #[arg(long)]
        id: Option<String>,
        /// Organization
        #[arg(long, default_value = "")]
        org: String,
        /// Role
        #[arg(long, default_value = "")]
        role: String,
        /// Interest level (`low` | `medium` | `high`)
        #[arg(long, value_parser = ["low", "medium", "high"])]
        interest: Option<String>,
        /// Influence level (`low` | `medium` | `high`)
        #[arg(long, value_parser = ["low", "medium", "high"])]
        influence: Option<String>,
        /// Email address
        #[arg(long)]
        email: Option<String>,
        /// Memo
        #[arg(long)]
        memo: Option<String>,
    },
    /// Update a stakeholder (`PATCH /api/v2/plans/{plan}/stakeholders/{id}`)
    Patch {
        /// Stakeholder ID
        id: String,
        /// Name
        #[arg(long)]
        name: Option<String>,
        /// Organization
        #[arg(long)]
        org: Option<String>,
        /// Role
        #[arg(long)]
        role: Option<String>,
        /// Interest level (`low` | `medium` | `high`)
        #[arg(long, value_parser = ["low", "medium", "high"])]
        interest: Option<String>,
        /// Influence level (`low` | `medium` | `high`)
        #[arg(long, value_parser = ["low", "medium", "high"])]
        influence: Option<String>,
        /// Email address
        #[arg(long)]
        email: Option<String>,
        /// Memo
        #[arg(long)]
        memo: Option<String>,
    },
    /// Bulk replace plan stakeholders (`PUT /api/v2/plans/{plan}/stakeholders`)
    Put {
        /// Input JSON file path (`{"stakeholders": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete a stakeholder (`DELETE /api/v2/plans/{plan}/stakeholders/{id}`)
    Rm {
        /// Stakeholder ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan raci`.
#[derive(Debug, Subcommand)]
pub(crate) enum RaciAction {
    /// List plan RACI matrix entries (`GET /api/v2/plans/{plan}/raci`)
    Ls,
    /// Bulk apply RACI matrix (dry-run preview by default; pass `--execute` to apply)
    Put {
        /// Input JSON file path (`{"entries": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
        /// Explicit dry-run preview (default behavior)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Execute `PUT /api/v2/plans/{plan}/raci` on the server
        #[arg(long, default_value_t = false)]
        execute: bool,
    },
    /// Delete a RACI entry (`DELETE /api/v2/plans/{plan}/raci/{id}`)
    Rm {
        /// RACI entry ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan assignment`.
#[derive(Debug, Subcommand)]
pub(crate) enum AssignmentAction {
    /// List plan resource assignments (`GET /api/v2/plans/{plan}/resource-assignments`)
    Ls,
    /// Create a resource assignment (`POST /api/v2/plans/{plan}/resource-assignments`)
    Create {
        /// Resource ID
        #[arg(long)]
        resource_id: String,
        /// Start date (`YYYY-MM-DD`)
        #[arg(long)]
        start_date: String,
        /// End date (`YYYY-MM-DD`)
        #[arg(long)]
        end_date: String,
        /// Optional assignment ID
        #[arg(long)]
        id: Option<String>,
        /// Project role
        #[arg(long, default_value = "")]
        project_role: String,
        /// Plan access role (`admin` | `pm` | `pl` | `member` | `viewer`)
        #[arg(long, value_parser = ["admin", "pm", "pl", "member", "viewer"])]
        access_role: Option<String>,
        /// Allocation ratio (e.g., `1.0`, `0.5`)
        #[arg(long)]
        allocation_ratio: Option<f64>,
        /// Planned person-months (MM)
        #[arg(long)]
        planned_mm: Option<f64>,
        /// Monthly allocation overrides JSON object
        #[arg(long)]
        monthly_overrides: Option<String>,
    },
    /// Update a resource assignment (`PATCH /api/v2/plans/{plan}/resource-assignments/{id}`)
    Patch {
        /// Assignment ID
        id: String,
        /// Project role
        #[arg(long)]
        project_role: Option<String>,
        /// Plan access role (`admin` | `pm` | `pl` | `member` | `viewer`)
        #[arg(long, value_parser = ["admin", "pm", "pl", "member", "viewer"])]
        access_role: Option<String>,
        /// Start date (`YYYY-MM-DD`)
        #[arg(long)]
        start_date: Option<String>,
        /// End date (`YYYY-MM-DD`)
        #[arg(long)]
        end_date: Option<String>,
        /// Allocation ratio
        #[arg(long)]
        allocation_ratio: Option<f64>,
        /// Planned person-months (MM)
        #[arg(long)]
        planned_mm: Option<f64>,
        /// Monthly allocation overrides JSON object
        #[arg(long)]
        monthly_overrides: Option<String>,
        /// Clear monthly allocation overrides
        #[arg(long, default_value_t = false)]
        clear_monthly_overrides: bool,
    },
    /// Bulk replace resource assignments (`PUT /api/v2/plans/{plan}/resource-assignments`)
    Put {
        /// Input JSON file path (`{"assignments": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete a resource assignment (`DELETE /api/v2/plans/{plan}/resource-assignments/{id}`)
    Rm {
        /// Assignment ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan weekly draft`.
#[derive(Debug, Subcommand)]
pub(crate) enum WeeklyDraftAction {
    /// Get weekly report draft (`GET /api/v2/plans/{plan}/weekly/draft`)
    Get {
        /// Status date filter (`YYYY-MM-DD`)
        #[arg(long)]
        status_date: Option<String>,
    },
    /// Save weekly report draft (`PUT /api/v2/plans/{plan}/weekly/draft`)
    Put {
        /// Status date (`YYYY-MM-DD`)
        #[arg(long)]
        status_date: String,
        /// Draft payload JSON file path
        #[arg(long)]
        file: Option<PathBuf>,
        /// Draft payload inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Auto-generate a live weekly report draft from current plan data (`GET /api/v2/plans/{plan}/weekly/draft/generate`)
    Generate {
        /// Status date (`YYYY-MM-DD`)
        #[arg(long)]
        status_date: String,
        /// Persist the generated draft via `PUT /api/v2/plans/{plan}/weekly/draft`
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Optional weekly memo note to attach as `weekMemo`
        #[arg(long)]
        note: Option<String>,
    },
}

/// Subcommands for `xplan weekly closed`.
#[derive(Debug, Subcommand)]
pub(crate) enum WeeklyClosedAction {
    /// List closed weekly reports (`GET /api/v2/plans/{plan}/weekly/closed`)
    Ls,
}

/// Subcommands for `xplan weekly`.
#[derive(Debug, Subcommand)]
pub(crate) enum WeeklyAction {
    /// View and save weekly report drafts
    Draft {
        #[command(subcommand)]
        action: WeeklyDraftAction,
    },
    /// Close a weekly report and create an immutable snapshot (`POST /api/v2/plans/{plan}/weekly/close`)
    Close {
        /// Status date (`YYYY-MM-DD`)
        #[arg(long)]
        status_date: String,
        /// Closing note
        #[arg(long)]
        note: Option<String>,
        /// Additional payload JSON file path to record on close
        #[arg(long)]
        file: Option<PathBuf>,
        /// Additional payload inline JSON string to record on close
        #[arg(long)]
        data: Option<String>,
    },
    /// View closed weekly reports
    Closed {
        #[command(subcommand)]
        action: WeeklyClosedAction,
    },
    /// Print the weekly report execution contract guide (bundled offline document)
    Guide,
}

/// Subcommands for `xplan snapshot`.
#[derive(Debug, Subcommand)]
pub(crate) enum SnapshotAction {
    /// List plan snapshots (`GET /api/v2/plans/{plan}/snapshots`)
    Ls {
        /// Filter by snapshot kind (`baseline` | `checkpoint` | `weekly_closed` | `report_period` | `auto_compaction`)
        #[arg(long, value_parser = ["baseline", "checkpoint", "weekly_closed", "report_period", "auto_compaction"])]
        kind: Option<String>,
    },
    /// Create a plan snapshot (`POST /api/v2/plans/{plan}/snapshots`)
    Create {
        /// Snapshot kind (`baseline` | `checkpoint` | `weekly_closed`)
        #[arg(long, value_parser = ["baseline", "checkpoint", "weekly_closed"])]
        kind: String,
        /// Snapshot name
        #[arg(long)]
        name: String,
        /// Period key (e.g., `2026-W51`)
        #[arg(long)]
        period_key: Option<String>,
        /// Note
        #[arg(long)]
        note: Option<String>,
        /// Snapshot payload JSON file path (defaults to `{}`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Snapshot payload inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Delete a plan snapshot (`DELETE /api/v2/plans/{plan}/snapshots/{id}`)
    Rm {
        /// Snapshot ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan history`.
#[derive(Debug, Subcommand)]
pub(crate) enum HistoryAction {
    /// List plan change history (`GET /api/v2/plans/{plan}/history`)
    Ls {
        /// Filter by actor user ID
        #[arg(long)]
        actor_id: Option<String>,
        /// Filter by entity type
        #[arg(long)]
        entity_type: Option<String>,
        /// Maximum number of items to return
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination offset
        #[arg(long)]
        offset: Option<u32>,
    },
}

/// Arguments for `xplan undo`.
#[derive(Debug, Clone, Args)]
pub(crate) struct UndoArgs {
    /// Specific transaction ID to undo (defaults to the latest transaction)
    #[arg(long)]
    pub(crate) tx_id: Option<String>,
    /// Skip undo confirmation in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_stakeholder(
    action: &StakeholderAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        StakeholderAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/stakeholders"))?;
            let human = format_human_summary("Stakeholders", &resp);
            Ok((resp, human))
        }
        StakeholderAction::Create {
            name,
            id,
            org,
            role,
            interest,
            influence,
            email,
            memo,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("name".to_string(), json!(name));
            body.insert("org".to_string(), json!(org));
            body.insert("role".to_string(), json!(role));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = interest {
                body.insert("interest".to_string(), json!(v));
            }
            if let Some(v) = influence {
                body.insert("influence".to_string(), json!(v));
            }
            if let Some(v) = email {
                body.insert("email".to_string(), json!(v));
            }
            if let Some(v) = memo {
                body.insert("memo".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/stakeholders"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Stakeholder created", &resp);
            Ok((resp, human))
        }
        StakeholderAction::Patch {
            id,
            name,
            org,
            role,
            interest,
            influence,
            email,
            memo,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = name {
                body.insert("name".to_string(), json!(v));
            }
            if let Some(v) = org {
                body.insert("org".to_string(), json!(v));
            }
            if let Some(v) = role {
                body.insert("role".to_string(), json!(v));
            }
            if let Some(v) = interest {
                body.insert("interest".to_string(), json!(v));
            }
            if let Some(v) = influence {
                body.insert("influence".to_string(), json!(v));
            }
            if let Some(v) = email {
                body.insert("email".to_string(), json!(v));
            }
            if let Some(v) = memo {
                body.insert("memo".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "stakeholder patch")?;
            let resp = client.patch_json(
                &format!("/api/v2/plans/{plan_seg}/stakeholders/{id_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Stakeholder updated", &resp);
            Ok((resp, human))
        }
        StakeholderAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "stakeholder put")?;
            let body = normalize_batch_array(raw, "stakeholders", "stakeholder put")?;
            let resp = client.put_json(&format!("/api/v2/plans/{plan_seg}/stakeholders"), &body)?;
            let human = format_human_summary("Stakeholders bulk saved", &resp);
            Ok((resp, human))
        }
        StakeholderAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("stakeholder rm {id}"),
                &format!("Confirm deletion with: xplan stakeholder rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp =
                client.delete_json(&format!("/api/v2/plans/{plan_seg}/stakeholders/{id_seg}"))?;
            let human = format_human_summary("Stakeholder deleted", &resp);
            Ok((resp, human))
        }
    }
}

pub(crate) fn execute_raci(
    action: &RaciAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        RaciAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/raci"))?;
            let human = format_human_summary("RACI matrix", &resp);
            Ok((resp, human))
        }
        RaciAction::Put {
            file,
            data,
            dry_run,
            execute,
        } => {
            if *dry_run && *execute {
                return Err(CliError::validation_failed(
                    "raci put: cannot specify both --dry-run and --execute",
                ));
            }
            let plan_id = runtime.require_plan_id()?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "raci put")?;
            let body = normalize_batch_array(raw, "entries", "raci put")?;
            let entries = body
                .get("entries")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    CliError::validation_failed("raci put: 'entries' array is required")
                })?;
            validate_raci_entries(entries)?;

            if !execute {
                let preview = json!({
                    "dryRun": true,
                    "executed": false,
                    "planId": plan_id,
                    "entryCount": entries.len(),
                    "singleACheck": "passed",
                    "entries": entries,
                    "hint": "Add --execute to apply changes to the server"
                });
                let human = format!(
                    "RACI bulk apply dry-run preview (plan={plan_id}, {} entries, Single-A check passed)\nAdd --execute to apply changes to the server.",
                    entries.len()
                );
                return Ok((preview, human));
            }

            let (client, _) = runtime.authenticated_client()?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp = client.put_json(&format!("/api/v2/plans/{plan_seg}/raci"), &body)?;
            let human = format_human_summary("RACI matrix bulk applied", &resp);
            Ok((resp, human))
        }
        RaciAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("raci rm {id}"),
                &format!("Confirm deletion with: xplan raci rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!("/api/v2/plans/{plan_seg}/raci/{id_seg}"))?;
            let human = format_human_summary("RACI entry deleted", &resp);
            Ok((resp, human))
        }
    }
}

/// Validates required keys, allowed letters (`R|A|C|I`), and the Single-A invariant for RACI entries.
fn validate_raci_entries(entries: &[Value]) -> Result<(), CliError> {
    let mut a_count_by_task: HashMap<String, usize> = HashMap::new();
    for (idx, item) in entries.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(CliError::validation_failed(format!(
                "raci put: entries[{idx}] must be a JSON object"
            )));
        };
        let stakeholder_id = obj
            .get("stakeholderId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::validation_failed(format!(
                    "raci put: entries[{idx}].stakeholderId is empty"
                ))
            })?;
        let _ = stakeholder_id;

        let task_id = obj
            .get("wbsTaskId")
            .or_else(|| obj.get("taskId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::validation_failed(format!("raci put: entries[{idx}].wbsTaskId is empty"))
            })?;

        let letter = obj
            .get("letter")
            .and_then(Value::as_str)
            .map_or("", str::trim);
        let normalized = letter.to_ascii_uppercase();
        if !matches!(normalized.as_str(), "R" | "A" | "C" | "I") {
            return Err(CliError::validation_failed(format!(
                "raci put: invalid entries[{idx}].letter value '{letter}' (allowed: R, A, C, I)"
            )));
        }
        if normalized == "A" {
            let count = a_count_by_task.entry(task_id.to_string()).or_insert(0);
            *count += 1;
            if *count > 1 {
                return Err(CliError::invariant_violation(format!(
                    "RACI Single-A invariant violated: task '{task_id}' has more than one Accountable (A) entry"
                )));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_assignment(
    action: &AssignmentAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        AssignmentAction::Ls => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let resp =
                client.get_json(&format!("/api/v2/plans/{plan_seg}/resource-assignments"))?;
            let human = format_human_summary("Resource assignments", &resp);
            Ok((resp, human))
        }
        AssignmentAction::Create {
            resource_id,
            start_date,
            end_date,
            id,
            project_role,
            access_role,
            allocation_ratio,
            planned_mm,
            monthly_overrides,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("resourceId".to_string(), json!(resource_id));
            body.insert("projectRole".to_string(), json!(project_role));
            body.insert("startDate".to_string(), json!(start_date));
            body.insert("endDate".to_string(), json!(end_date));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = access_role {
                body.insert("accessRole".to_string(), json!(v));
            }
            if let Some(v) = allocation_ratio {
                body.insert("allocationRatio".to_string(), json!(v));
            }
            if let Some(v) = planned_mm {
                body.insert("plannedMm".to_string(), json!(v));
            }
            if let Some(raw) = monthly_overrides {
                body.insert(
                    "monthlyOverrides".to_string(),
                    parse_inline_json(raw, "--monthly-overrides")?,
                );
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/resource-assignments"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Resource assignment created", &resp);
            Ok((resp, human))
        }
        AssignmentAction::Patch {
            id,
            project_role,
            access_role,
            start_date,
            end_date,
            allocation_ratio,
            planned_mm,
            monthly_overrides,
            clear_monthly_overrides,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = project_role {
                body.insert("projectRole".to_string(), json!(v));
            }
            if let Some(v) = access_role {
                body.insert("accessRole".to_string(), json!(v));
            }
            if let Some(v) = start_date {
                body.insert("startDate".to_string(), json!(v));
            }
            if let Some(v) = end_date {
                body.insert("endDate".to_string(), json!(v));
            }
            if let Some(v) = allocation_ratio {
                body.insert("allocationRatio".to_string(), json!(v));
            }
            if let Some(v) = planned_mm {
                body.insert("plannedMm".to_string(), json!(v));
            }
            if *clear_monthly_overrides {
                body.insert("monthlyOverrides".to_string(), Value::Null);
            } else if let Some(raw) = monthly_overrides {
                body.insert(
                    "monthlyOverrides".to_string(),
                    parse_inline_json(raw, "--monthly-overrides")?,
                );
            }
            ensure_non_empty_patch(&body, "assignment patch")?;
            let resp = client.patch_json(
                &format!("/api/v2/plans/{plan_seg}/resource-assignments/{id_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Resource assignment updated", &resp);
            Ok((resp, human))
        }
        AssignmentAction::Put { file, data } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "assignment put")?;
            let body = normalize_batch_array(raw, "assignments", "assignment put")?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{plan_seg}/resource-assignments"),
                &body,
            )?;
            let human = format_human_summary("Resource assignments bulk saved", &resp);
            Ok((resp, human))
        }
        AssignmentAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("assignment rm {id}"),
                &format!("Confirm deletion with: xplan assignment rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{plan_seg}/resource-assignments/{id_seg}"
            ))?;
            let human = format_human_summary("Resource assignment deleted", &resp);
            Ok((resp, human))
        }
    }
}

pub(crate) fn execute_weekly(
    action: &WeeklyAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        WeeklyAction::Guide => {
            let payload = json!({
                "topic": "weekly",
                "format": "markdown",
                "content": WEEKLY_GUIDE_MD,
            });
            Ok((payload, WEEKLY_GUIDE_MD.to_string()))
        }
        WeeklyAction::Draft { action } => execute_weekly_draft(action, runtime),
        WeeklyAction::Close {
            status_date,
            note,
            file,
            data,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let payload =
                read_optional_json_input(file.as_deref(), data.as_deref(), "weekly close")?;
            let mut body = Map::new();
            body.insert("statusDate".to_string(), json!(status_date));
            if let Some(v) = note {
                body.insert("note".to_string(), json!(v));
            }
            if let Some(v) = payload {
                body.insert("payload".to_string(), v);
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/weekly/close"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Weekly report closed", &resp);
            Ok((resp, human))
        }
        WeeklyAction::Closed { action } => match action {
            WeeklyClosedAction::Ls => {
                let (client, plan_id) = auth_with_plan(runtime)?;
                let plan_seg = encode_path_segment(&plan_id)?;
                let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/weekly/closed"))?;
                let human = format_human_summary("Closed weekly reports", &resp);
                Ok((resp, human))
            }
        },
    }
}

fn execute_weekly_draft(
    action: &WeeklyDraftAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        WeeklyDraftAction::Get { status_date } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let path = append_query(
                &format!("/api/v2/plans/{plan_seg}/weekly/draft"),
                &[("statusDate", status_date.clone())],
            );
            let resp = client.get_json(&path)?;
            let human = format_human_summary("Weekly report draft", &resp);
            Ok((resp, human))
        }
        WeeklyDraftAction::Put {
            status_date,
            file,
            data,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "weekly draft put")?;
            let body = json!({
                "statusDate": status_date,
                "draft": unwrap_draft_envelope(raw),
            });
            let resp = client.put_json(&format!("/api/v2/plans/{plan_seg}/weekly/draft"), &body)?;
            let human = format_human_summary("Weekly report draft saved", &resp);
            Ok((resp, human))
        }
        WeeklyDraftAction::Generate {
            status_date,
            apply,
            note,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let path = append_query(
                &format!("/api/v2/plans/{plan_seg}/weekly/draft/generate"),
                &[("statusDate", Some(status_date.clone()))],
            );
            let mut generated = client.get_json(&path)?;

            if let Some(memo) = note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                attach_week_memo(&mut generated, memo);
            }

            if !apply {
                let human = format_human_summary(
                    "Weekly report draft generated (preview; pass --apply to save)",
                    &generated,
                );
                return Ok((generated, human));
            }

            let put_body = json!({
                "statusDate": status_date,
                "draft": unwrap_draft_envelope(generated),
            });
            let saved =
                client.put_json(&format!("/api/v2/plans/{plan_seg}/weekly/draft"), &put_body)?;
            let human = format_human_summary("Weekly report draft generated and saved", &saved);
            Ok((saved, human))
        }
    }
}

fn unwrap_draft_envelope(raw: Value) -> Value {
    match raw {
        Value::Object(mut map) => map.remove("draft").unwrap_or(Value::Object(map)),
        other => other,
    }
}

fn attach_week_memo(payload: &mut Value, memo: &str) {
    if let Some(inner) = payload
        .as_object_mut()
        .and_then(|m| m.get_mut("draft"))
        .and_then(Value::as_object_mut)
    {
        inner.insert("weekMemo".to_string(), json!(memo));
    } else if let Some(obj) = payload.as_object_mut() {
        obj.insert("weekMemo".to_string(), json!(memo));
    }
}

pub(crate) fn execute_snapshot(
    action: &SnapshotAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        SnapshotAction::Ls { kind } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let path = append_query(
                &format!("/api/v2/plans/{plan_seg}/snapshots"),
                &[("kind", kind.clone())],
            );
            let resp = client.get_json(&path)?;
            let human = format_human_summary("Snapshots", &resp);
            Ok((resp, human))
        }
        SnapshotAction::Create {
            kind,
            name,
            period_key,
            note,
            file,
            data,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let payload =
                read_optional_json_input(file.as_deref(), data.as_deref(), "snapshot create")?
                    .unwrap_or_else(|| json!({}));
            let mut body = Map::new();
            body.insert("kind".to_string(), json!(kind));
            body.insert("name".to_string(), json!(name));
            if let Some(v) = period_key {
                body.insert("periodKey".to_string(), json!(v));
            }
            if let Some(v) = note {
                body.insert("note".to_string(), json!(v));
            }
            body.insert("payload".to_string(), payload);
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/snapshots"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Snapshot created", &resp);
            Ok((resp, human))
        }
        SnapshotAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("snapshot rm {id}"),
                &format!("Confirm deletion with: xplan snapshot rm {id} --yes"),
            )?;
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let id_seg = encode_path_segment(id)?;
            let resp =
                client.delete_json(&format!("/api/v2/plans/{plan_seg}/snapshots/{id_seg}"))?;
            let human = format_human_summary("Snapshot deleted", &resp);
            Ok((resp, human))
        }
    }
}

pub(crate) fn execute_history(
    action: &HistoryAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        HistoryAction::Ls {
            actor_id,
            entity_type,
            limit,
            offset,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let path = append_query(
                &format!("/api/v2/plans/{plan_seg}/history"),
                &[
                    ("actorId", actor_id.clone()),
                    ("entityType", entity_type.clone()),
                    ("limit", limit.map(|v| v.to_string())),
                    ("offset", offset.map(|v| v.to_string())),
                ],
            );
            let resp = client.get_json(&path)?;
            let human = format_human_summary("Plan history", &resp);
            Ok((resp, human))
        }
    }
}

pub(crate) fn execute_undo(
    args: &UndoArgs,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let desc = match args.tx_id.as_deref() {
        Some(tx) => format!("undo --tx-id {tx}"),
        None => "undo".to_string(),
    };
    guard_destructive(
        runtime,
        args.yes,
        &desc,
        "Confirm undo execution with: xplan undo --yes",
    )?;
    let (client, plan_id) = auth_with_plan(runtime)?;
    let plan_seg = encode_path_segment(&plan_id)?;
    let mut body = Map::new();
    if let Some(tx) = &args.tx_id {
        body.insert("txId".to_string(), json!(tx));
    }
    body.insert("clientOpId".to_string(), json!(client.next_client_op_id()));
    let resp = client.post_json(
        &format!("/api/v2/plans/{plan_seg}/undo"),
        Some(&Value::Object(body)),
    )?;
    let human = format_human_summary("Transaction undone", &resp);
    Ok((resp, human))
}
