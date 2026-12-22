//! `xplan task`, `xplan gate`, and `xplan checklist` core domain commands (`BL-CLI-014`).
//!
//! All HTTP routes and JSON payloads match the actual Axum handlers in
//! `xplanner-api` (`routes_domains.rs`, `routes_work.rs`) 1:1.

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};
use xplanner_domain::invariants::{
    validate_execution_task_priority, validate_execution_task_status, validate_gate_status,
    validate_gate_type,
};

use crate::cmd_core::guide::{render_bundled_guide, GUIDE_TASK};
use crate::cmd_core::{encode_query_component, resolve_execution_task_key, str_field, CoreExecCtx};
use crate::cmd_work::{
    execute_assignee, execute_comment, execute_label, execute_link, AssigneeAction, CommentAction,
    LabelAction, LinkAction,
};
use crate::protocol::{require_confirmation, CliError};

/// Subcommands for `xplan task`.
#[derive(Debug, Subcommand)]
pub(crate) enum TaskAction {
    /// List execution tasks (`GET /api/v2/plans/{plan_id}/execution-tasks`)
    Ls(TaskLsArgs),
    /// Get a single execution task (`ULID` or `TASK-12`)
    Get {
        /// Execution task ID or Human Key (`TASK-12`)
        key: String,
    },
    /// Create an execution task (`POST /api/v2/plans/{plan_id}/execution-tasks`)
    Create(TaskCreateArgs),
    /// Update an execution task (`PATCH /api/v2/plans/{plan_id}/execution-tasks/{id}`)
    Patch(TaskPatchArgs),
    /// Delete an execution task (`DELETE /api/v2/plans/{plan_id}/execution-tasks/{id}`, requires `--yes` in non-TTY)
    Rm(TaskRmArgs),
    /// Spawn the next recurring execution task instance (`POST /api/v2/plans/{plan_id}/execution-tasks/{id}/spawn-recurrence`)
    SpawnRecurrence {
        /// Target execution task ID or Human Key (`TASK-12`)
        key: String,
    },
    /// Print the bundled execution task and QA Gate contract markdown guide (offline)
    Guide,
    /// List, create, transition, and delete QA gates on execution tasks
    Gate {
        #[command(subcommand)]
        action: GateAction,
    },
    /// Manage checklist items and convert them into execution tasks
    Checklist {
        #[command(subcommand)]
        action: ChecklistAction,
    },
    /// List and set assignees for execution tasks and RAID records
    Assignee {
        #[command(subcommand)]
        action: AssigneeAction,
    },
    /// List and set labels for execution tasks and RAID records
    Label {
        #[command(subcommand)]
        action: LabelAction,
    },
    /// List, create, update, and delete threaded comments on entities
    Comment {
        #[command(subcommand)]
        action: CommentAction,
    },
    /// List, create, and delete many-to-many entity links within a plan
    Link {
        #[command(subcommand)]
        action: LinkAction,
    },
}

#[derive(Debug, Clone, Args)]
pub(crate) struct TaskLsArgs {
    /// Filter by status (`notStarted` | `inProgress` | `blocked` | `done`)
    #[arg(long, value_parser = ["notStarted", "inProgress", "blocked", "done"])]
    pub(crate) status: Option<String>,
    /// Filter by priority (`urgent` | `important` | `medium` | `low`)
    #[arg(long, value_parser = ["urgent", "important", "medium", "low"])]
    pub(crate) priority: Option<String>,
    /// Filter by bucket ID
    #[arg(long)]
    pub(crate) bucket_id: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct TaskCreateArgs {
    /// Execution task title
    #[arg(long)]
    pub(crate) title: String,
    /// Initial status (`notStarted` | `inProgress` | `blocked` | `done`)
    #[arg(long, value_parser = ["notStarted", "inProgress", "blocked", "done"])]
    pub(crate) status: Option<String>,
    /// Priority (`urgent` | `important` | `medium` | `low`)
    #[arg(long, value_parser = ["urgent", "important", "medium", "low"])]
    pub(crate) priority: Option<String>,
    /// Bucket ID
    #[arg(long)]
    pub(crate) bucket_id: Option<String>,
    /// Sort key (default `a0`)
    #[arg(long, default_value = "a0")]
    pub(crate) rank: String,
    /// Start date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) start_date: Option<String>,
    /// Due date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) due_date: Option<String>,
    /// Notes
    #[arg(long)]
    pub(crate) notes: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct TaskPatchArgs {
    /// Target execution task ID or Human Key (`TASK-12`)
    pub(crate) key: String,
    /// New title
    #[arg(long)]
    pub(crate) title: Option<String>,
    /// New status (`notStarted` | `inProgress` | `blocked` | `done`)
    #[arg(long, value_parser = ["notStarted", "inProgress", "blocked", "done"])]
    pub(crate) status: Option<String>,
    /// New priority (`urgent` | `important` | `medium` | `low`)
    #[arg(long, value_parser = ["urgent", "important", "medium", "low"])]
    pub(crate) priority: Option<String>,
    /// New bucket ID
    #[arg(long)]
    pub(crate) bucket_id: Option<String>,
    /// New sort key
    #[arg(long)]
    pub(crate) rank: Option<String>,
    /// New due date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) due_date: Option<String>,
    /// New notes
    #[arg(long)]
    pub(crate) notes: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct TaskRmArgs {
    /// Execution task ID or Human Key (`TASK-12`) to delete
    pub(crate) key: String,
    /// Skip delete confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
}

/// Subcommands for `xplan gate`.
#[derive(Debug, Subcommand)]
pub(crate) enum GateAction {
    /// List QA gates (aggregated from `GET /api/v2/plans/{plan_id}/execution-tasks`)
    Ls(GateLsArgs),
    /// Add a QA gate to an execution task (`POST /api/v2/plans/{plan_id}/execution-tasks/{task_id}/gates`)
    Create(GateCreateArgs),
    /// Transition QA gate status (`PATCH /api/v2/plans/{plan_id}/gates/{gate_id}`; `--fail-reason` required for `failed`)
    Patch(GatePatchArgs),
    /// Delete a QA gate (`DELETE /api/v2/plans/{plan_id}/gates/{gate_id}`, requires `--yes` in non-TTY)
    Rm(GateRmArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct GateLsArgs {
    /// Filter gates for a specific execution task (`ULID` or `TASK-12`)
    #[arg(long)]
    pub(crate) task: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct GateCreateArgs {
    /// Execution task ID or Human Key (`TASK-12`) to attach the gate to
    #[arg(long)]
    pub(crate) task: String,
    /// Gate title
    #[arg(long)]
    pub(crate) title: String,
    /// Gate type (`qa` | `spec` | `uat` | `security` | `custom`)
    #[arg(long, value_parser = ["qa", "spec", "uat", "security", "custom"])]
    pub(crate) gate_type: Option<String>,
    /// Required reviewer role
    #[arg(long)]
    pub(crate) required_role: Option<String>,
    /// Sort key (default `a0`)
    #[arg(long, default_value = "a0")]
    pub(crate) rank: String,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct GatePatchArgs {
    /// Target QA gate ID
    pub(crate) id: String,
    /// Target status (`unverified` | `ready` | `passed` | `failed`)
    #[arg(long, value_parser = ["unverified", "ready", "passed", "failed"])]
    pub(crate) status: String,
    /// Failure reason (required and non-empty when `--status failed`)
    #[arg(long)]
    pub(crate) fail_reason: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct GateRmArgs {
    /// QA gate ID to delete
    pub(crate) id: String,
    /// Skip delete confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
}

/// Subcommands for `xplan checklist`.
#[derive(Debug, Subcommand)]
pub(crate) enum ChecklistAction {
    /// List checklist items (`GET /api/v2/plans/{plan_id}/checklists`)
    Ls(ChecklistLsArgs),
    /// Create a checklist item (`POST /api/v2/plans/{plan_id}/checklists`)
    Create(ChecklistCreateArgs),
    /// Update a checklist item (`PATCH /api/v2/plans/{plan_id}/checklists/{id}`)
    Patch(ChecklistPatchArgs),
    /// Delete a checklist item (`DELETE /api/v2/plans/{plan_id}/checklists/{id}`, requires `--yes` in non-TTY)
    Rm(ChecklistRmArgs),
    /// Promote a checklist item to an execution task (`POST /api/v2/plans/{plan_id}/checklists/{id}/convert-to-task`)
    ConvertToTask {
        /// Checklist item ID to convert into an execution task
        id: String,
    },
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ChecklistLsArgs {
    /// Filter by owner entity ID or execution task key (`TASK-12`)
    #[arg(long, alias = "task")]
    pub(crate) owner: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ChecklistCreateArgs {
    /// Owner entity ID or execution task key (`TASK-12`)
    #[arg(long, alias = "task")]
    pub(crate) owner: String,
    /// Owner entity type (`execution_task` | `gate_tag`, default `execution_task`)
    #[arg(
        long,
        default_value = "execution_task",
        value_parser = ["execution_task", "gate_tag"]
    )]
    pub(crate) owner_type: String,
    /// Checklist item label (`label`)
    #[arg(long, alias = "title")]
    pub(crate) label: String,
    /// Initial state (`pending` | `done` | `pass` | `fail` | `block`)
    #[arg(long, value_parser = ["pending", "done", "pass", "fail", "block"])]
    pub(crate) state: Option<String>,
    /// Developer self-check flag
    #[arg(long, default_value_t = false)]
    pub(crate) dev_checked: bool,
    /// Failure reason
    #[arg(long)]
    pub(crate) fail_reason: Option<String>,
    /// Assignee name or ID
    #[arg(long)]
    pub(crate) assignee: Option<String>,
    /// Due date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) due_date: Option<String>,
    /// Sort key
    #[arg(long)]
    pub(crate) rank: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ChecklistPatchArgs {
    /// Checklist item ID to update
    pub(crate) id: String,
    /// New label (`label`)
    #[arg(long, alias = "title")]
    pub(crate) label: Option<String>,
    /// New state (`pending` | `done` | `pass` | `fail` | `block`)
    #[arg(long, value_parser = ["pending", "done", "pass", "fail", "block"])]
    pub(crate) state: Option<String>,
    /// Completion flag (`true` | `false`)
    #[arg(long)]
    pub(crate) done: Option<bool>,
    /// Developer self-check flag (`true` | `false`)
    #[arg(long)]
    pub(crate) dev_checked: Option<bool>,
    /// Failure reason
    #[arg(long)]
    pub(crate) fail_reason: Option<String>,
    /// Assignee
    #[arg(long)]
    pub(crate) assignee: Option<String>,
    /// Due date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) due_date: Option<String>,
    /// Sort key
    #[arg(long)]
    pub(crate) rank: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ChecklistRmArgs {
    /// Checklist item ID to delete
    pub(crate) id: String,
    /// Skip delete confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
}

/// Executor for `xplan task <action>`.
pub(crate) fn execute_task(
    action: &TaskAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        TaskAction::Ls(args) => task_ls(args, ctx),
        TaskAction::Get { key } => task_get(key, ctx),
        TaskAction::Create(args) => task_create(args, ctx),
        TaskAction::Patch(args) => task_patch(args, ctx),
        TaskAction::Rm(args) => task_rm(args, ctx),
        TaskAction::SpawnRecurrence { key } => task_spawn_recurrence(key, ctx),
        TaskAction::Guide => Ok(render_bundled_guide("task", GUIDE_TASK)),
        TaskAction::Gate { action } => execute_gate(action, ctx),
        TaskAction::Checklist { action } => execute_checklist(action, ctx),
        TaskAction::Assignee { action } => execute_assignee(
            action,
            ctx.globals,
            ctx.client_config_path,
            ctx.env_pat,
            ctx.secret_store,
        ),
        TaskAction::Label { action } => execute_label(
            action,
            ctx.globals,
            ctx.client_config_path,
            ctx.env_pat,
            ctx.secret_store,
        ),
        TaskAction::Comment { action } => execute_comment(
            action,
            ctx.globals,
            ctx.client_config_path,
            ctx.env_pat,
            ctx.secret_store,
        ),
        TaskAction::Link { action } => execute_link(
            action,
            ctx.globals,
            ctx.client_config_path,
            ctx.env_pat,
            ctx.secret_store,
        ),
    }
}

/// Executor for `xplan gate <action>`.
pub(crate) fn execute_gate(
    action: &GateAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        GateAction::Ls(args) => gate_ls(args, ctx),
        GateAction::Create(args) => gate_create(args, ctx),
        GateAction::Patch(args) => gate_patch(args, ctx),
        GateAction::Rm(args) => gate_rm(args, ctx),
    }
}

/// Executor for `xplan checklist <action>`.
pub(crate) fn execute_checklist(
    action: &ChecklistAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        ChecklistAction::Ls(args) => checklist_ls(args, ctx),
        ChecklistAction::Create(args) => checklist_create(args, ctx),
        ChecklistAction::Patch(args) => checklist_patch(args, ctx),
        ChecklistAction::Rm(args) => checklist_rm(args, ctx),
        ChecklistAction::ConvertToTask { id } => checklist_convert_to_task(id, ctx),
    }
}

fn task_ls(args: &TaskLsArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if let Some(ref st) = args.status {
        validate_execution_task_status(st)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }
    if let Some(ref prio) = args.priority {
        validate_execution_task_priority(prio)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let data = client.get_json(&format!("/api/v2/plans/{plan_id}/execution-tasks"))?;
    let all_items = data.as_array().cloned().unwrap_or_default();

    let filtered: Vec<Value> = all_items
        .into_iter()
        .filter(|t| {
            let status_ok = args
                .status
                .as_deref()
                .is_none_or(|s| t.get("status").and_then(Value::as_str) == Some(s));
            let priority_ok = args
                .priority
                .as_deref()
                .is_none_or(|p| t.get("priority").and_then(Value::as_str) == Some(p));
            let bucket_ok = args
                .bucket_id
                .as_deref()
                .is_none_or(|b| t.get("bucketId").and_then(Value::as_str) == Some(b));
            status_ok && priority_ok && bucket_ok
        })
        .collect();

    let mut lines = vec![format!(
        "Execution tasks ({}, plan={plan_id}):",
        filtered.len()
    )];
    for item in &filtered {
        let key = item
            .get("humanKey")
            .and_then(Value::as_str)
            .unwrap_or_else(|| str_field(item, "id"));
        let title = str_field(item, "title");
        let status = str_field(item, "status");
        let gates = item
            .get("gates")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        lines.push(format!("  {key:<10}  [{status}]  {title}  (gates={gates})"));
    }

    let payload = json!({
        "planId": plan_id,
        "count": filtered.len(),
        "tasks": filtered,
    });
    Ok((payload, lines.join("\n")))
}

fn task_get(raw_key: &str, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_execution_task_key(&client, &plan_id, raw_key)?;

    let list = client.get_json(&format!("/api/v2/plans/{plan_id}/execution-tasks"))?;
    let found = list
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("id").and_then(Value::as_str) == Some(resolved.id.as_str()))
                .cloned()
        })
        .ok_or_else(|| CliError::not_found(format!("Execution task not found: '{raw_key}'")))?;

    let display_key = found
        .get("humanKey")
        .and_then(Value::as_str)
        .or(resolved.human_key.as_deref())
        .unwrap_or(resolved.id.as_str());
    let human = format!(
        "Task {display_key}: {} [{}] (id={})",
        str_field(&found, "title"),
        str_field(&found, "status"),
        resolved.id
    );
    Ok((found, human))
}

fn task_create(args: &TaskCreateArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let title = args.title.trim();
    if title.is_empty() {
        return Err(CliError::validation_failed(
            "Execution task title (--title) must not be empty",
        ));
    }
    if let Some(ref st) = args.status {
        validate_execution_task_status(st)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }
    if let Some(ref prio) = args.priority {
        validate_execution_task_priority(prio)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let mut body = Map::new();
    body.insert("title".to_string(), json!(title));
    body.insert("rank".to_string(), json!(args.rank));
    if let Some(ref st) = args.status {
        body.insert("status".to_string(), json!(st));
    }
    if let Some(ref prio) = args.priority {
        body.insert("priority".to_string(), json!(prio));
    }
    if let Some(ref bucket) = args.bucket_id {
        body.insert("bucketId".to_string(), json!(bucket));
    }
    if let Some(ref start_date) = args.start_date {
        body.insert("startDate".to_string(), json!(start_date));
    }
    if let Some(ref due_date) = args.due_date {
        body.insert("dueDate".to_string(), json!(due_date));
    }
    if let Some(ref notes) = args.notes {
        body.insert("notes".to_string(), json!(notes));
    }

    let created = client.post_json(
        &format!("/api/v2/plans/{plan_id}/execution-tasks"),
        Some(&Value::Object(body)),
    )?;
    let key = created
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| str_field(&created, "id"));
    let human = format!("Execution task created: {key} ({title})");
    Ok((created, human))
}

fn task_patch(args: &TaskPatchArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if let Some(ref st) = args.status {
        validate_execution_task_status(st)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }
    if let Some(ref prio) = args.priority {
        validate_execution_task_priority(prio)
            .map_err(|err| CliError::validation_failed(err.to_string()))?;
    }

    let mut body = Map::new();
    if let Some(ref title) = args.title {
        body.insert("title".to_string(), json!(title));
    }
    if let Some(ref st) = args.status {
        body.insert("status".to_string(), json!(st));
    }
    if let Some(ref prio) = args.priority {
        body.insert("priority".to_string(), json!(prio));
    }
    if let Some(ref bucket) = args.bucket_id {
        body.insert("bucketId".to_string(), json!(bucket));
    }
    if let Some(ref rank) = args.rank {
        body.insert("rank".to_string(), json!(rank));
    }
    if let Some(ref due_date) = args.due_date {
        body.insert("dueDate".to_string(), json!(due_date));
    }
    if let Some(ref notes) = args.notes {
        body.insert("notes".to_string(), json!(notes));
    }
    if body.is_empty() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--title, --status, --priority, etc.)",
        ));
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_execution_task_key(&client, &plan_id, &args.key)?;

    let updated = client.patch_json(
        &format!("/api/v2/plans/{plan_id}/execution-tasks/{}", resolved.id),
        &Value::Object(body),
    )?;
    let display = updated
        .get("humanKey")
        .and_then(Value::as_str)
        .or(resolved.human_key.as_deref())
        .unwrap_or(resolved.id.as_str());
    let human = format!("Execution task updated: {display}");
    Ok((updated, human))
}

fn task_rm(args: &TaskRmArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    require_confirmation(
        args.yes,
        ctx.globals.is_interactive(),
        &format!("task rm {}", args.key),
        &format!("Confirm deletion with `xplan task rm {} --yes`", args.key),
    )?;

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_execution_task_key(&client, &plan_id, &args.key)?;

    let resp = client.delete_json(&format!(
        "/api/v2/plans/{plan_id}/execution-tasks/{}",
        resolved.id
    ))?;
    let payload = json!({
        "planId": plan_id,
        "deletedTaskId": resolved.id,
        "humanKey": resolved.human_key,
        "deletedSeq": resp.get("deletedSeq"),
    });
    let human = format!("Execution task deleted: {}", resolved.id);
    Ok((payload, human))
}

fn task_spawn_recurrence(
    raw_key: &str,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_execution_task_key(&client, &plan_id, raw_key)?;

    let spawned = client.post_json(
        &format!(
            "/api/v2/plans/{plan_id}/execution-tasks/{}/spawn-recurrence",
            resolved.id
        ),
        None,
    )?;
    let new_key = spawned
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| str_field(&spawned, "id"));
    let human = format!("Recurring execution task spawned: {new_key}");
    Ok((spawned, human))
}

fn gate_ls(args: &GateLsArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let task_filter = match args
        .task
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(resolve_execution_task_key(&client, &plan_id, raw)?.id),
        None => None,
    };

    let list = client.get_json(&format!("/api/v2/plans/{plan_id}/execution-tasks"))?;
    let tasks = list.as_array().cloned().unwrap_or_default();

    let mut gates = Vec::new();
    for task in &tasks {
        let tid = task.get("id").and_then(Value::as_str).unwrap_or("");
        if let Some(ref want) = task_filter {
            if tid != want.as_str() {
                continue;
            }
        }
        let task_hk = task.get("humanKey").cloned().unwrap_or(Value::Null);
        let task_title = task.get("title").cloned().unwrap_or(Value::Null);
        if let Some(arr) = task.get("gates").and_then(Value::as_array) {
            for gate in arr {
                let mut entry = gate.clone();
                if let Value::Object(ref mut map) = entry {
                    map.insert("taskHumanKey".to_string(), task_hk.clone());
                    map.insert("taskTitle".to_string(), task_title.clone());
                }
                gates.push(entry);
            }
        }
    }

    let mut lines = vec![format!("QA Gates ({}, plan={plan_id}):", gates.len())];
    for g in &gates {
        let id = str_field(g, "id");
        let status = str_field(g, "status");
        let gtype = str_field(g, "gateType");
        let title = str_field(g, "title");
        let task_ref = g
            .get("taskHumanKey")
            .and_then(Value::as_str)
            .unwrap_or_else(|| str_field(g, "executionTaskId"));
        lines.push(format!("  {id}  [{status}/{gtype}]  {title}  ({task_ref})"));
    }

    let payload = json!({
        "planId": plan_id,
        "taskId": task_filter,
        "count": gates.len(),
        "gates": gates,
    });
    Ok((payload, lines.join("\n")))
}

fn gate_create(args: &GateCreateArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let title = args.title.trim();
    if title.is_empty() {
        return Err(CliError::validation_failed(
            "Gate title (--title) must not be empty",
        ));
    }
    if let Some(ref gt) = args.gate_type {
        validate_gate_type(gt).map_err(|err| CliError::validation_failed(err.to_string()))?;
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved_task = resolve_execution_task_key(&client, &plan_id, &args.task)?;

    let mut body = Map::new();
    body.insert("title".to_string(), json!(title));
    body.insert("rank".to_string(), json!(args.rank));
    if let Some(ref gt) = args.gate_type {
        body.insert("gateType".to_string(), json!(gt));
    }
    if let Some(ref role) = args.required_role {
        body.insert("requiredRole".to_string(), json!(role));
    }

    let created = client.post_json(
        &format!(
            "/api/v2/plans/{plan_id}/execution-tasks/{}/gates",
            resolved_task.id
        ),
        Some(&Value::Object(body)),
    )?;
    let id = str_field(&created, "id");
    let human = format!("QA Gate created: {id} ({title})");
    Ok((created, human))
}

fn gate_patch(args: &GatePatchArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let status = args.status.trim();
    validate_gate_status(status).map_err(|err| CliError::validation_failed(err.to_string()))?;

    // A3.1 client-side preflight: transitioning to `failed` requires a non-empty --fail-reason
    let cleaned_fail_reason = args
        .fail_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if status == "failed" && cleaned_fail_reason.is_none() {
        return Err(CliError::validation_failed(
            "Transitioning a gate to `failed` requires a non-empty --fail-reason (A3.1)",
        )
        .with_hint(format!(
            "Run: xplan gate patch {} --status failed --fail-reason \"<reason>\"",
            args.id
        )));
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let mut body = Map::new();
    body.insert("status".to_string(), json!(status));
    if let Some(ref reason) = cleaned_fail_reason {
        body.insert("failReason".to_string(), json!(reason));
    }

    let updated = client.patch_json(
        &format!("/api/v2/plans/{plan_id}/gates/{}", args.id),
        &Value::Object(body),
    )?;
    let human = format!("QA Gate status updated: {} -> {status}", args.id);
    Ok((updated, human))
}

fn gate_rm(args: &GateRmArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    require_confirmation(
        args.yes,
        ctx.globals.is_interactive(),
        &format!("gate rm {}", args.id),
        &format!("Confirm deletion with `xplan gate rm {} --yes`", args.id),
    )?;

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resp = client.delete_json(&format!("/api/v2/plans/{plan_id}/gates/{}", args.id))?;
    let payload = json!({
        "planId": plan_id,
        "deletedGateId": args.id,
        "deletedSeq": resp.get("deletedSeq"),
    });
    let human = format!("QA Gate deleted: {}", args.id);
    Ok((payload, human))
}

fn checklist_ls(
    args: &ChecklistLsArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let owner_id = match args
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(resolve_execution_task_key(&client, &plan_id, raw)?.id),
        None => None,
    };

    let path = match owner_id.as_deref() {
        Some(oid) => format!(
            "/api/v2/plans/{plan_id}/checklists?ownerId={}",
            encode_query_component(oid)
        ),
        None => format!("/api/v2/plans/{plan_id}/checklists"),
    };

    let data = client.get_json(&path)?;
    let items = data.as_array().cloned().unwrap_or_default();

    let mut lines = vec![format!(
        "Checklist items ({}, plan={plan_id}):",
        items.len()
    )];
    for item in &items {
        let id = str_field(item, "id");
        let state = str_field(item, "state");
        let label = item
            .get("title")
            .or_else(|| item.get("label"))
            .and_then(Value::as_str)
            .unwrap_or("-");
        lines.push(format!("  {id}  [{state}]  {label}"));
    }

    let payload = json!({
        "planId": plan_id,
        "ownerId": owner_id,
        "count": items.len(),
        "items": items,
    });
    Ok((payload, lines.join("\n")))
}

fn checklist_create(
    args: &ChecklistCreateArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let label = args.label.trim();
    if label.is_empty() {
        return Err(CliError::validation_failed(
            "Checklist item label (--label) must not be empty",
        ));
    }
    let owner_type = args.owner_type.trim();
    if !matches!(owner_type, "execution_task" | "gate_tag") {
        return Err(CliError::validation_failed(format!(
            "Unsupported --owner-type value: '{owner_type}' (allowed: execution_task, gate_tag)"
        )));
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let owner_id = if owner_type == "execution_task" {
        resolve_execution_task_key(&client, &plan_id, &args.owner)?.id
    } else {
        args.owner.trim().to_string()
    };

    let mut body = Map::new();
    body.insert("ownerType".to_string(), json!(owner_type));
    body.insert("ownerId".to_string(), json!(owner_id));
    body.insert("label".to_string(), json!(label));
    body.insert("devChecked".to_string(), json!(args.dev_checked));
    if let Some(ref st) = args.state {
        body.insert("state".to_string(), json!(st));
    }
    if let Some(ref fr) = args.fail_reason {
        body.insert("failReason".to_string(), json!(fr));
    }
    if let Some(ref assignee) = args.assignee {
        body.insert("assignee".to_string(), json!(assignee));
    }
    if let Some(ref due) = args.due_date {
        body.insert("dueDate".to_string(), json!(due));
    }
    if let Some(ref rank) = args.rank {
        body.insert("rank".to_string(), json!(rank));
    }

    let created = client.post_json(
        &format!("/api/v2/plans/{plan_id}/checklists"),
        Some(&Value::Object(body)),
    )?;
    let id = str_field(&created, "id");
    let human = format!("Checklist item created: {id} ({label})");
    Ok((created, human))
}

fn checklist_patch(
    args: &ChecklistPatchArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let mut body = Map::new();
    if let Some(ref label) = args.label {
        body.insert("label".to_string(), json!(label));
    }
    if let Some(ref state) = args.state {
        body.insert("state".to_string(), json!(state));
    }
    if let Some(done) = args.done {
        body.insert("done".to_string(), json!(done));
    }
    if let Some(dev_checked) = args.dev_checked {
        body.insert("devChecked".to_string(), json!(dev_checked));
    }
    if let Some(ref fr) = args.fail_reason {
        body.insert("failReason".to_string(), json!(fr));
    }
    if let Some(ref assignee) = args.assignee {
        body.insert("assignee".to_string(), json!(assignee));
    }
    if let Some(ref due) = args.due_date {
        body.insert("dueDate".to_string(), json!(due));
    }
    if let Some(ref rank) = args.rank {
        body.insert("rank".to_string(), json!(rank));
    }
    if body.is_empty() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--label, --state, --done, etc.)",
        ));
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let updated = client.patch_json(
        &format!("/api/v2/plans/{plan_id}/checklists/{}", args.id),
        &Value::Object(body),
    )?;
    let human = format!("Checklist item updated: {}", args.id);
    Ok((updated, human))
}

fn checklist_rm(
    args: &ChecklistRmArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    require_confirmation(
        args.yes,
        ctx.globals.is_interactive(),
        &format!("checklist rm {}", args.id),
        &format!(
            "Confirm deletion with `xplan checklist rm {} --yes`",
            args.id
        ),
    )?;

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resp = client.delete_json(&format!("/api/v2/plans/{plan_id}/checklists/{}", args.id))?;
    let payload = json!({
        "planId": plan_id,
        "deletedChecklistId": args.id,
        "deletedSeq": resp.get("deletedSeq"),
    });
    let human = format!("Checklist item deleted: {}", args.id);
    Ok((payload, human))
}

fn checklist_convert_to_task(id: &str, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed(
            "Checklist item ID to convert must not be empty",
        ));
    }
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let created = client.post_json(
        &format!("/api/v2/plans/{plan_id}/checklists/{trimmed}/convert-to-task"),
        None,
    )?;
    let task_key = created
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| str_field(&created, "id"));
    let human = format!("Checklist item converted to execution task: {task_key}");
    Ok((created, human))
}
