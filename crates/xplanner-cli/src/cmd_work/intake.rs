//! `xplan intake` intake request commands (`BL-CLI-015`).

use std::path::Path;

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_work::{
    build_plan_client, find_by_id, json_str, percent_encode, resolve_entity_key,
};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

/// Intake source (`intakes.source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum IntakeSource {
    Internal,
    Client,
    Voc,
    Bug,
    Regulation,
}

impl IntakeSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::Client => "client",
            Self::Voc => "voc",
            Self::Bug => "bug",
            Self::Regulation => "regulation",
        }
    }
}

/// Intake type (`intakes.intake_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum IntakeType {
    Bug,
    #[value(name = "specChange", alias = "spec-change")]
    SpecChange,
    #[value(name = "newScope", alias = "new-scope")]
    NewScope,
    #[value(name = "techDebt", alias = "tech-debt")]
    TechDebt,
}

impl IntakeType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::SpecChange => "specChange",
            Self::NewScope => "newScope",
            Self::TechDebt => "techDebt",
        }
    }
}

/// Intake status (`intakes.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum IntakeStatus {
    Pending,
    Reviewing,
    Accepted,
    Rejected,
    Deferred,
}

impl IntakeStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Reviewing => "reviewing",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
        }
    }
}

/// Intake priority (`intakes.priority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum IntakePriority {
    Urgent,
    High,
    Medium,
    Low,
}

impl IntakePriority {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Urgent => "urgent",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Gate type attached automatically on intake acceptance (`intakes.gate_tag_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum IntakeGateType {
    Qa,
    Spec,
    Uat,
    Security,
    Custom,
}

impl IntakeGateType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Qa => "qa",
            Self::Spec => "spec",
            Self::Uat => "uat",
            Self::Security => "security",
            Self::Custom => "custom",
        }
    }
}

/// Subcommands for `xplan intake`.
#[derive(Debug, Subcommand)]
pub(crate) enum IntakeAction {
    /// List intake requests
    Ls {
        /// Filter by status (`pending` | `reviewing` | `accepted` | `rejected` | `deferred`)
        #[arg(long, value_enum)]
        status: Option<IntakeStatus>,
        /// Filter by priority (`urgent` | `high` | `medium` | `low`)
        #[arg(long, value_enum)]
        priority: Option<IntakePriority>,
    },
    /// Get a single intake request (ULID or `INTAKE-7`)
    Get {
        /// Intake ID or Human Key
        key: String,
    },
    /// Create a new intake request
    Create {
        /// Intake title
        #[arg(long)]
        title: String,
        /// Detailed background and description
        #[arg(long)]
        description: Option<String>,
        /// Intake source (`internal` | `client` | `voc` | `bug` | `regulation`)
        #[arg(long, value_enum)]
        source: Option<IntakeSource>,
        /// Intake type (`bug` | `specChange` | `newScope` | `techDebt`)
        #[arg(long, value_enum)]
        intake_type: Option<IntakeType>,
        /// Priority (`urgent` | `high` | `medium` | `low`)
        #[arg(long, value_enum)]
        priority: Option<IntakePriority>,
        /// Requester name
        #[arg(long)]
        requester: Option<String>,
        /// Target WBS task ID or Human Key (e.g. `WBS-1.2`)
        #[arg(long)]
        target_wbs_task_id: Option<String>,
        /// Gate type attached automatically on acceptance (`qa` | `spec` | `uat` | `security` | `custom`)
        #[arg(long, value_enum)]
        gate_tag_type: Option<IntakeGateType>,
        /// Acceptance criteria item (repeatable)
        #[arg(long = "criteria")]
        acceptance_criteria: Vec<String>,
    },
    /// Update an intake request
    Patch {
        /// Intake ID or Human Key (e.g. `INTAKE-7`)
        key: String,
        /// New title
        #[arg(long)]
        title: Option<String>,
        /// New description
        #[arg(long)]
        description: Option<String>,
        /// New status (`pending` | `reviewing` | `accepted` | `rejected` | `deferred`)
        #[arg(long, value_enum)]
        status: Option<IntakeStatus>,
        /// New priority (`urgent` | `high` | `medium` | `low`)
        #[arg(long, value_enum)]
        priority: Option<IntakePriority>,
        /// Target WBS task ID or Human Key
        #[arg(long)]
        target_wbs_task_id: Option<String>,
        /// Gate type (`qa` | `spec` | `uat` | `security` | `custom`)
        #[arg(long, value_enum)]
        gate_tag_type: Option<IntakeGateType>,
        /// Replace acceptance criteria list (repeatable)
        #[arg(long = "criteria")]
        acceptance_criteria: Option<Vec<String>>,
        /// Review note
        #[arg(long)]
        review_note: Option<String>,
    },
    /// Delete an intake request (soft delete)
    Rm {
        /// Intake ID or Human Key (e.g. `INTAKE-7`)
        key: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Atomically accept an intake into an execution task, QA/UAT gates, and checklists (defaults to `--dry-run`; pass `--execute` to commit)
    Accept {
        /// Intake ID or Human Key (e.g. `INTAKE-7`)
        key: String,
        /// Commit on the server (`POST /api/v2/plans/{id}/intakes/{intake_id}/accept-to-task`)
        #[arg(long, default_value_t = false)]
        execute: bool,
        /// Explicitly run dry-run preview only (default behavior)
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

/// Entrypoint for `xplan intake`.
pub(crate) fn execute_intake(
    action: &IntakeAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_intake_with_client(action, &client, &plan_id, globals)
}

/// Shared `intake` execution implementation used by production and mock HTTP tests.
#[expect(
    clippy::too_many_lines,
    reason = "handles all 6 intake subcommands with explicit A3.2 dry-run preview and validation"
)]
pub(crate) fn execute_intake_with_client(
    action: &IntakeAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        IntakeAction::Ls { status, priority } => {
            let raw = client.get_json(&format!("/api/v2/plans/{encoded_plan}/intakes"))?;
            let items: Vec<Value> = raw
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|item| {
                    status.is_none_or(|st| {
                        item.get("status").and_then(Value::as_str) == Some(st.as_str())
                    })
                })
                .filter(|item| {
                    priority.is_none_or(|pr| {
                        item.get("priority").and_then(Value::as_str) == Some(pr.as_str())
                    })
                })
                .collect();
            let human = format_intakes_human(&items);
            Ok((Value::Array(items), human))
        }
        IntakeAction::Get { key } => {
            let id = resolve_entity_key(client, plan_id, key, Some("intake"))?;
            let list = client.get_json(&format!("/api/v2/plans/{encoded_plan}/intakes"))?;
            let found = find_by_id(&list, &id)
                .ok_or_else(|| CliError::not_found(format!("Intake request not found: {key}")))?;
            let human = format_intake_detail_human(&found);
            Ok((found, human))
        }
        IntakeAction::Create {
            title,
            description,
            source,
            intake_type,
            priority,
            requester,
            target_wbs_task_id,
            gate_tag_type,
            acceptance_criteria,
        } => {
            if title.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Intake title (--title) must not be empty",
                ));
            }
            let mut body = Map::new();
            body.insert("title".to_string(), json!(title.trim()));
            if let Some(desc) = description.as_deref() {
                body.insert("description".to_string(), json!(desc));
            }
            if let Some(src) = source {
                body.insert("source".to_string(), json!(src.as_str()));
            }
            if let Some(it) = intake_type {
                body.insert("intakeType".to_string(), json!(it.as_str()));
            }
            if let Some(pr) = priority {
                body.insert("priority".to_string(), json!(pr.as_str()));
            }
            if let Some(req) = requester
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body.insert("requester".to_string(), json!(req));
            }
            if let Some(raw_wbs) = target_wbs_task_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let wbs_id = resolve_entity_key(client, plan_id, raw_wbs, Some("wbs_task"))?;
                body.insert("targetWbsTaskId".to_string(), json!(wbs_id));
            }
            if let Some(gt) = gate_tag_type {
                body.insert("gateTagType".to_string(), json!(gt.as_str()));
            }
            if !acceptance_criteria.is_empty() {
                body.insert("acceptanceCriteria".to_string(), json!(acceptance_criteria));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/intakes"),
                Some(&Value::Object(body)),
            )?;
            let human = format!("Intake created: {}", format_intake_brief(&resp));
            Ok((resp, human))
        }
        IntakeAction::Patch {
            key,
            title,
            description,
            status,
            priority,
            target_wbs_task_id,
            gate_tag_type,
            acceptance_criteria,
            review_note,
        } => {
            let mut body = Map::new();
            if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), json!(t));
            }
            if let Some(desc) = description.as_deref() {
                body.insert("description".to_string(), json!(desc));
            }
            if let Some(st) = status {
                body.insert("status".to_string(), json!(st.as_str()));
            }
            if let Some(pr) = priority {
                body.insert("priority".to_string(), json!(pr.as_str()));
            }
            if let Some(raw_wbs) = target_wbs_task_id.as_deref() {
                let trimmed = raw_wbs.trim();
                if trimmed.is_empty() {
                    body.insert("targetWbsTaskId".to_string(), Value::Null);
                } else {
                    let wbs_id = resolve_entity_key(client, plan_id, trimmed, Some("wbs_task"))?;
                    body.insert("targetWbsTaskId".to_string(), json!(wbs_id));
                }
            }
            if let Some(gt) = gate_tag_type {
                body.insert("gateTagType".to_string(), json!(gt.as_str()));
            }
            if let Some(criteria) = acceptance_criteria {
                body.insert("acceptanceCriteria".to_string(), json!(criteria));
            }
            if let Some(note) = review_note.as_deref() {
                body.insert("reviewNote".to_string(), json!(note));
            }
            if body.is_empty() {
                return Err(CliError::validation_failed(
                    "Specify at least one field to update",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("intake"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.patch_json(
                &format!("/api/v2/plans/{encoded_plan}/intakes/{encoded_id}"),
                &Value::Object(body),
            )?;
            let human = format!("Intake updated: {}", format_intake_brief(&resp));
            Ok((resp, human))
        }
        IntakeAction::Rm { key, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "intake rm",
                "Pass --yes to delete an intake request in non-interactive mode",
            )?;
            let id = resolve_entity_key(client, plan_id, key, Some("intake"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/intakes/{encoded_id}"
            ))?;
            let human = format!("Intake deleted: {key} ({id})");
            Ok((resp, human))
        }
        IntakeAction::Accept {
            key,
            execute,
            dry_run,
        } => {
            if *execute && *dry_run {
                return Err(CliError::validation_failed(
                    "--execute and --dry-run cannot be used together",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("intake"))?;
            let encoded_id = percent_encode(&id);
            if !*execute {
                let list = client.get_json(&format!("/api/v2/plans/{encoded_plan}/intakes"))?;
                let intake = find_by_id(&list, &id).ok_or_else(|| {
                    CliError::not_found(format!("Intake request not found: {key}"))
                })?;
                let current_status = intake
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let eligible = matches!(current_status, "pending" | "reviewing");
                let source = intake
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("internal");
                let gate_tag_type = intake.get("gateTagType").and_then(Value::as_str);
                let needs_uat = matches!(source, "client" | "voc" | "regulation")
                    || gate_tag_type == Some("uat");
                let gates = if needs_uat {
                    vec!["qa", "uat"]
                } else {
                    vec!["qa"]
                };
                let criteria_count = intake
                    .get("acceptanceCriteria")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let violations: Vec<String> = if eligible {
                    Vec::new()
                } else {
                    vec![format!(
                        "Invariant A3.2 violation: cannot accept intake in status '{current_status}' (allowed: pending, reviewing)"
                    )]
                };
                let preview = json!({
                    "dryRun": true,
                    "eligible": eligible,
                    "planId": plan_id,
                    "intakeId": id,
                    "humanKey": intake.get("humanKey").cloned().unwrap_or(Value::Null),
                    "title": intake.get("title").cloned().unwrap_or(Value::Null),
                    "currentStatus": current_status,
                    "wouldCreateTask": eligible,
                    "wouldCreateGates": gates,
                    "wouldCreateChecklistCount": criteria_count,
                    "wouldCreateLinkRelation": "intake_source",
                    "violations": violations,
                    "hint": "Pass --execute to commit the intake-to-task conversion"
                });
                let human = format!(
                    "[dry-run] Intake acceptance preview: {} (eligible={eligible}, gates={}, checklist={criteria_count})\nPass --execute to commit.",
                    format_intake_brief(&intake),
                    gates.join(", ")
                );
                return Ok((preview, human));
            }

            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/intakes/{encoded_id}/accept-to-task"),
                None,
            )?;
            let task_key = resp
                .pointer("/task/humanKey")
                .and_then(Value::as_str)
                .or_else(|| resp.pointer("/task/id").and_then(Value::as_str))
                .unwrap_or("-");
            let checklist_count = resp
                .get("checklistCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let human = format!(
                "Intake accepted: {key} -> execution task {task_key} ({checklist_count} checklist items)"
            );
            Ok((resp, human))
        }
    }
}

fn format_intake_brief(item: &Value) -> String {
    let key = item
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(item, "id"));
    format!(
        "{key} [{} / {}] {}",
        json_str(item, "status"),
        json_str(item, "priority"),
        json_str(item, "title")
    )
}

fn format_intakes_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No intake requests found.".to_string();
    }
    let mut lines = vec![format!("Intakes ({}):", items.len())];
    for item in items {
        lines.push(format!("  {}", format_intake_brief(item)));
    }
    lines.join("\n")
}

fn format_intake_detail_human(item: &Value) -> String {
    let key = item
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(item, "id"));
    format!(
        "{key} ({})\n  Status   : {}\n  Priority : {}\n  Type     : {}\n  Source   : {}\n  Title    : {}",
        json_str(item, "id"),
        json_str(item, "status"),
        json_str(item, "priority"),
        json_str(item, "intakeType"),
        json_str(item, "source"),
        json_str(item, "title")
    )
}
