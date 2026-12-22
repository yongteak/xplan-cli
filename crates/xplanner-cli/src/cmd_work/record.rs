//! `xplan record` RAID record commands (`BL-CLI-015`).

use std::path::Path;

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_work::intake::{execute_intake, execute_intake_with_client, IntakeAction};
use crate::cmd_work::{
    build_plan_client, find_by_id, json_str, parse_json_arg, percent_encode, resolve_entity_key,
};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

const RECORD_GUIDE_MD: &str = include_str!("../../guides/record.md");

/// RAID record kind (`records.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum RecordKind {
    Issue,
    Risk,
    Decision,
    Policy,
    Change,
    Assumption,
}

impl RecordKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Risk => "risk",
            Self::Decision => "decision",
            Self::Policy => "policy",
            Self::Change => "change",
            Self::Assumption => "assumption",
        }
    }

    pub(crate) const fn default_status(self) -> &'static str {
        match self {
            Self::Issue => "open",
            Self::Risk => "identified",
            Self::Decision | Self::Policy | Self::Assumption => "proposed",
            Self::Change => "requested",
        }
    }
}

/// RAID record severity (`records.severity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum RecordSeverity {
    High,
    Medium,
    Low,
}

impl RecordSeverity {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Subcommands for `xplan record`.
#[derive(Debug, Subcommand)]
pub(crate) enum RecordAction {
    /// List RAID records
    Ls {
        /// Filter by record kind (`issue` | `risk` | `decision` | `policy` | `change` | `assumption`)
        #[arg(long, value_enum)]
        kind: Option<RecordKind>,
        /// Filter by status (e.g. `open`, `identified`, `accepted`)
        #[arg(
            long,
            value_parser = [
                "open",
                "inProgress",
                "resolved",
                "closed",
                "identified",
                "mitigating",
                "occurred",
                "proposed",
                "accepted",
                "rejected",
                "superseded",
                "deprecated",
                "requested",
                "reviewing",
                "approved",
                "applied",
            ]
        )]
        status: Option<String>,
    },
    /// Get a single RAID record (ULID or `ISSUE-4`/`RISK-3`/`DEC-8`/`POL-2`/`CHG-5`/`ASM-1`)
    Get {
        /// Record ID or Human Key
        key: String,
    },
    /// Create a new RAID record
    Create {
        /// Record kind (`issue` | `risk` | `decision` | `policy` | `change` | `assumption`)
        #[arg(long, value_enum)]
        kind: RecordKind,
        /// Record title
        #[arg(long)]
        title: String,
        /// Initial status (defaults to the default initial status for the kind)
        #[arg(
            long,
            value_parser = [
                "open",
                "inProgress",
                "resolved",
                "closed",
                "identified",
                "mitigating",
                "occurred",
                "proposed",
                "accepted",
                "rejected",
                "superseded",
                "deprecated",
                "requested",
                "reviewing",
                "approved",
                "applied",
            ]
        )]
        status: Option<String>,
        /// Severity (`high` | `medium` | `low`)
        #[arg(long, value_enum)]
        severity: Option<RecordSeverity>,
        /// Risk probability (1 to 5)
        #[arg(long)]
        probability: Option<i64>,
        /// Risk impact score (1 to 5)
        #[arg(long)]
        impact_score: Option<i64>,
        /// Target action date or effective date (`YYYY-MM-DD`)
        #[arg(long)]
        due_date: Option<String>,
        /// Body sections as a JSON object string or `@<file_path>`
        #[arg(long)]
        sections: Option<String>,
    },
    /// Partially update a RAID record's title, status, severity, or sections
    Patch {
        /// Record ID or Human Key
        key: String,
        /// New title
        #[arg(long)]
        title: Option<String>,
        /// New status
        #[arg(
            long,
            value_parser = [
                "open",
                "inProgress",
                "resolved",
                "closed",
                "identified",
                "mitigating",
                "occurred",
                "proposed",
                "accepted",
                "rejected",
                "superseded",
                "deprecated",
                "requested",
                "reviewing",
                "approved",
                "applied",
            ]
        )]
        status: Option<String>,
        /// New severity (`high` | `medium` | `low`)
        #[arg(long, value_enum)]
        severity: Option<RecordSeverity>,
        /// New sections as a JSON object string or `@<file_path>`
        #[arg(long)]
        sections: Option<String>,
    },
    /// Delete a RAID record (soft delete)
    Rm {
        /// Record ID or Human Key
        key: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Atomically escalate a `risk` record into an `issue` (A3.3)
    RaiseIssue {
        /// Risk ID or Human Key (e.g. `RISK-3`)
        key: String,
        /// Title for the new issue (omit to use server default prefix)
        #[arg(long)]
        title: Option<String>,
        /// Severity for the new issue (`high` | `medium` | `low`)
        #[arg(long, value_enum)]
        severity: Option<RecordSeverity>,
        /// Due date for the new issue (`YYYY-MM-DD`)
        #[arg(long)]
        due_date: Option<String>,
    },
    /// Supersede a `decision` or `policy` with a new accepted record (`admin` or higher)
    Supersede {
        /// Record ID or Human Key to supersede (e.g. `DEC-8`, `POL-2`)
        key: String,
        /// Title for the superseding record
        #[arg(long)]
        title: String,
        /// Effective or target date (`YYYY-MM-DD`)
        #[arg(long)]
        due_date: Option<String>,
        /// New sections as a JSON object string or `@<file_path>`
        #[arg(long)]
        sections: Option<String>,
    },
    /// Atomically create a linked execution task from a RAID record
    CreateTask {
        /// Record ID or Human Key
        key: String,
        /// Execution task title (defaults to the record title)
        #[arg(long)]
        title: Option<String>,
        /// Execution task priority (`urgent` | `important` | `medium` | `low`)
        #[arg(long, value_parser = ["urgent", "important", "medium", "low"])]
        priority: Option<String>,
        /// Target bucket ID
        #[arg(long)]
        bucket_id: Option<String>,
        /// Due date (`YYYY-MM-DD`)
        #[arg(long)]
        due_date: Option<String>,
    },
    /// Print the bundled `record` execution contract guide (offline)
    Guide,
    /// List, edit, and atomically accept intake requests into execution tasks
    Intake {
        #[command(subcommand)]
        action: IntakeAction,
    },
}

/// Entrypoint for `xplan record`.
pub(crate) fn execute_record(
    action: &RecordAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    if matches!(action, RecordAction::Guide) {
        return Ok(render_record_guide());
    }
    if let RecordAction::Intake { action } = action {
        return execute_intake(action, globals, client_config_path, env_pat, secret_store);
    }
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_record_with_client(action, &client, &plan_id, globals)
}

pub(crate) fn render_record_guide() -> (Value, String) {
    let payload = json!({
        "domain": "record",
        "content": RECORD_GUIDE_MD,
    });
    (payload, RECORD_GUIDE_MD.to_string())
}

/// Shared `record` execution implementation used by production and mock HTTP tests.
#[expect(
    clippy::too_many_lines,
    reason = "handles all 9 RAID record subcommands including atomic transitions"
)]
pub(crate) fn execute_record_with_client(
    action: &RecordAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        RecordAction::Guide => Ok(render_record_guide()),
        RecordAction::Ls { kind, status } => {
            let raw = client.get_json(&format!("/api/v2/plans/{encoded_plan}/records"))?;
            let items: Vec<Value> = raw
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|item| {
                    kind.is_none_or(|k| {
                        item.get("kind").and_then(Value::as_str) == Some(k.as_str())
                    })
                })
                .filter(|item| {
                    status.as_deref().is_none_or(|st| {
                        item.get("status").and_then(Value::as_str) == Some(st.trim())
                    })
                })
                .collect();
            let human = format_records_human(&items);
            Ok((Value::Array(items), human))
        }
        RecordAction::Get { key } => {
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let list = client.get_json(&format!("/api/v2/plans/{encoded_plan}/records"))?;
            let found = find_by_id(&list, &id)
                .ok_or_else(|| CliError::not_found(format!("RAID record not found: {key}")))?;
            let human = format_record_detail_human(&found);
            Ok((found, human))
        }
        RecordAction::Create {
            kind,
            title,
            status,
            severity,
            probability,
            impact_score,
            due_date,
            sections,
        } => {
            if title.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Record title (--title) must not be empty",
                ));
            }
            if let Some(p) = probability {
                if !(1..=5).contains(p) {
                    return Err(CliError::validation_failed(
                        "--probability must be between 1 and 5",
                    ));
                }
            }
            if let Some(i) = impact_score {
                if !(1..=5).contains(i) {
                    return Err(CliError::validation_failed(
                        "--impact-score must be between 1 and 5",
                    ));
                }
            }
            let effective_status = status
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| kind.default_status());
            let mut body = Map::new();
            body.insert("kind".to_string(), json!(kind.as_str()));
            body.insert("title".to_string(), json!(title.trim()));
            body.insert("status".to_string(), json!(effective_status));
            if let Some(sev) = severity {
                body.insert("severity".to_string(), json!(sev.as_str()));
            }
            if let Some(p) = probability {
                body.insert("probability".to_string(), json!(p));
            }
            if let Some(i) = impact_score {
                body.insert("impactScore".to_string(), json!(i));
            }
            if let Some(dd) = due_date.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("dueDate".to_string(), json!(dd));
            }
            if let Some(raw_sec) = sections.as_deref() {
                body.insert("sections".to_string(), parse_json_arg(raw_sec, "sections")?);
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/records"),
                Some(&Value::Object(body)),
            )?;
            let human = format!("Record created: {}", format_record_brief(&resp));
            Ok((resp, human))
        }
        RecordAction::Patch {
            key,
            title,
            status,
            severity,
            sections,
        } => {
            let mut body = Map::new();
            if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), json!(t));
            }
            if let Some(st) = status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("status".to_string(), json!(st));
            }
            if let Some(sev) = severity {
                body.insert("severity".to_string(), json!(sev.as_str()));
            }
            if let Some(raw_sec) = sections.as_deref() {
                body.insert("sections".to_string(), parse_json_arg(raw_sec, "sections")?);
            }
            if body.is_empty() {
                return Err(CliError::validation_failed(
                    "Specify at least one field to update (--title, --status, --severity, --sections)",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.patch_json(
                &format!("/api/v2/plans/{encoded_plan}/records/{encoded_id}"),
                &Value::Object(body),
            )?;
            let human = format!("Record updated: {}", format_record_brief(&resp));
            Ok((resp, human))
        }
        RecordAction::Rm { key, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "record rm",
                "Pass --yes to delete a record in non-interactive mode",
            )?;
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/records/{encoded_id}"
            ))?;
            let human = format!("Record deleted: {key} ({id})");
            Ok((resp, human))
        }
        RecordAction::RaiseIssue {
            key,
            title,
            severity,
            due_date,
        } => {
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let encoded_id = percent_encode(&id);
            let mut body = Map::new();
            if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), json!(t));
            }
            if let Some(sev) = severity {
                body.insert("severity".to_string(), json!(sev.as_str()));
            }
            if let Some(dd) = due_date.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("dueDate".to_string(), json!(dd));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/records/{encoded_id}/raise-issue"),
                Some(&Value::Object(body)),
            )?;
            let human = format!("Risk escalated to issue: {}", format_record_brief(&resp));
            Ok((resp, human))
        }
        RecordAction::Supersede {
            key,
            title,
            due_date,
            sections,
        } => {
            if title.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Superseding record title (--title) must not be empty",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let encoded_id = percent_encode(&id);
            let mut body = Map::new();
            body.insert("title".to_string(), json!(title.trim()));
            if let Some(dd) = due_date.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("dueDate".to_string(), json!(dd));
            }
            if let Some(raw_sec) = sections.as_deref() {
                body.insert("sections".to_string(), parse_json_arg(raw_sec, "sections")?);
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/records/{encoded_id}/supersede"),
                Some(&Value::Object(body)),
            )?;
            let human = format!("Record superseded: {}", format_record_brief(&resp));
            Ok((resp, human))
        }
        RecordAction::CreateTask {
            key,
            title,
            priority,
            bucket_id,
            due_date,
        } => {
            let id = resolve_entity_key(client, plan_id, key, Some("record"))?;
            let encoded_id = percent_encode(&id);
            let mut body = Map::new();
            if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), json!(t));
            }
            if let Some(p) = priority.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("priority".to_string(), json!(p));
            }
            if let Some(b) = bucket_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body.insert("bucketId".to_string(), json!(b));
            }
            if let Some(dd) = due_date.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("dueDate".to_string(), json!(dd));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/records/{encoded_id}/create-task"),
                Some(&Value::Object(body)),
            )?;
            let task_key = resp
                .get("humanKey")
                .and_then(Value::as_str)
                .unwrap_or_else(|| json_str(&resp, "id"));
            let human = format!(
                "Execution task created from record: {task_key} ({})",
                json_str(&resp, "title")
            );
            Ok((resp, human))
        }
        RecordAction::Intake { action } => {
            execute_intake_with_client(action, client, plan_id, globals)
        }
    }
}

fn format_record_brief(rec: &Value) -> String {
    let key = rec
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(rec, "id"));
    format!(
        "{key} [{} / {}] {}",
        json_str(rec, "kind"),
        json_str(rec, "status"),
        json_str(rec, "title")
    )
}

fn format_records_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No RAID records found.".to_string();
    }
    let mut lines = vec![format!("RAID records ({}):", items.len())];
    for rec in items {
        lines.push(format!("  {}", format_record_brief(rec)));
    }
    lines.join("\n")
}

fn format_record_detail_human(rec: &Value) -> String {
    let key = rec
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(rec, "id"));
    format!(
        "{key} ({})\n  Kind     : {}\n  Status   : {}\n  Severity : {}\n  Title    : {}",
        json_str(rec, "id"),
        json_str(rec, "kind"),
        json_str(rec, "status"),
        json_str(rec, "severity"),
        json_str(rec, "title")
    )
}
