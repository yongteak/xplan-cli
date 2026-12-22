//! `xplan wbs` core domain commands (`BL-CLI-014`).
//!
//! Supported commands:
//! - `ls`, `get <key>`, `create`, `patch <key>`, `move <key>`, `rm <key> [--yes]`
//! - `dep {ls, add, patch, rm}`
//! - `release-constraints`
//! - `guide` (bundled `wbs.md` via `include_str!`)
//! - `import-path [--mkdir] [--name <slug>]` (pure Rust cross-platform path)
//! - `import <file> [--execute]` (defaults to `--dry-run`; `--execute` commits with deterministic `imp_<sha256_16>_s<baseSeq>`)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;
use xplanner_domain::{
    compute_wbs_outline_keys, DomainCommand, MutationBatch, PlanCoreResponse, Rank, WbsTaskRecord,
};

use crate::cmd_core::guide::{render_bundled_guide, GUIDE_WBS};
use crate::cmd_core::sha256::derive_wbs_import_client_op_id;
use crate::cmd_core::{resolve_file_arg, resolve_wbs_key, CoreExecCtx};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError};

/// Subcommands for `xplan wbs`.
#[derive(Debug, Subcommand)]
pub(crate) enum WbsAction {
    /// List WBS tasks (`GET /api/v2/plans/{plan_id}/core`)
    Ls(WbsLsArgs),
    /// Get a single WBS task (`ULID` or `WBS-1.2`/`customCode`)
    Get {
        /// WBS task ID or Human Key (`WBS-1.2`, `WBS-BE-01`)
        key: String,
    },
    /// Create a new WBS task (`POST /api/v2/plans/{plan_id}/mutations`)
    Create(WbsCreateArgs),
    /// Update WBS task fields (binds resolved `ULID` and `rowVersion`)
    Patch(Box<WbsPatchArgs>),
    /// Move a WBS task in hierarchy or sibling order (`WbsTaskMove`)
    Move(WbsMoveArgs),
    /// Delete a WBS task and its subtree (`WbsTaskDeleteSubtree`, requires `--yes` in non-TTY)
    Rm(WbsRmArgs),
    /// Manage WBS dependencies (`ls`, `add`, `patch`, `rm`)
    Dep {
        #[command(subcommand)]
        action: WbsDepAction,
    },
    /// Release auto-applied constraints (`constraint_auto=1`) (`ReleaseAutoConstraints`)
    ReleaseConstraints(WbsReleaseConstraintsArgs),
    /// Print the bundled WBS execution contract markdown guide (offline)
    Guide,
    /// Generate a cross-platform WBS import file path (`~/.xplanflow/imports/wbs-<slug>-<ts>.json`)
    ImportPath(WbsImportPathArgs),
    /// Bulk import WBS tasks from JSON (defaults to `--dry-run`; `--execute` commits with deterministic `clientOpId`)
    Import(WbsImportArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsLsArgs {
    /// Filter direct children of a parent WBS task (`ULID` or `WBS-1`)
    #[arg(long)]
    pub(crate) parent: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsCreateArgs {
    /// Task name
    #[arg(long)]
    pub(crate) name: String,
    /// Parent WBS task key or ID (omit for root task)
    #[arg(long)]
    pub(crate) parent: Option<String>,
    /// Duration in business days (`0` = milestone, default `1`)
    #[arg(long, default_value_t = 1)]
    pub(crate) duration: u32,
    /// Sibling sort key (auto-computed after the last sibling when omitted)
    #[arg(long)]
    pub(crate) rank: Option<String>,
    /// Optional custom code (e.g. `WBS-BE-01`)
    #[arg(long)]
    pub(crate) custom_code: Option<String>,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsPatchArgs {
    /// Target WBS task ID or Human Key (`WBS-1.2`)
    pub(crate) key: String,
    /// New task name
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Duration in business days (integer >= 0)
    #[arg(long)]
    pub(crate) duration: Option<i64>,
    /// Progress percentage (`0.0`..=`100.0`, `percentComplete`)
    #[arg(long)]
    pub(crate) progress: Option<f64>,
    /// Progress calculation method (`percent` | `0/100` | `50/50` | `milestone`)
    #[arg(long, value_parser = ["percent", "0/100", "50/50", "milestone"])]
    pub(crate) progress_method: Option<String>,
    /// Task weight
    #[arg(long)]
    pub(crate) weight: Option<f64>,
    /// Assigned resource ID
    #[arg(long)]
    pub(crate) assigned_resource_id: Option<String>,
    /// Assignee display label (`assigneeLabel`)
    #[arg(long)]
    pub(crate) assignee: Option<String>,
    /// Planned effort in person-months (`plannedMm`)
    #[arg(long)]
    pub(crate) planned_mm: Option<f64>,
    /// Deliverable description
    #[arg(long)]
    pub(crate) deliverable: Option<String>,
    /// Acceptance criteria
    #[arg(long)]
    pub(crate) acceptance: Option<String>,
    /// Notes (`note`)
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// External reference link or ID (`externalRef`)
    #[arg(long)]
    pub(crate) external_ref: Option<String>,
    /// Deadline (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) deadline: Option<String>,
    /// Schedule constraint type (`SNET` | `MSO`)
    #[arg(long, ignore_case = true, value_parser = ["SNET", "MSO"])]
    pub(crate) constraint_type: Option<String>,
    /// Schedule constraint date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) constraint_date: Option<String>,
    /// Auto-constraint flag (`true` | `false`)
    #[arg(long)]
    pub(crate) constraint_auto: Option<bool>,
    /// Custom code (`customCode`)
    #[arg(long)]
    pub(crate) custom_code: Option<String>,
    /// Additional camelCase patch fields as a JSON object string
    #[arg(long)]
    pub(crate) fields_json: Option<String>,
    /// Explicit optimistic concurrency `rowVersion` override
    #[arg(long)]
    pub(crate) row_version: Option<i64>,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsMoveArgs {
    /// WBS task ID or Human Key to move
    pub(crate) key: String,
    /// New parent WBS task ID or Human Key
    #[arg(long)]
    pub(crate) parent: Option<String>,
    /// Move to top-level root (`new_parent_id = null`)
    #[arg(long, default_value_t = false)]
    pub(crate) root: bool,
    /// Place immediately after the specified sibling task
    #[arg(long)]
    pub(crate) after: Option<String>,
    /// Place immediately before the specified sibling task
    #[arg(long)]
    pub(crate) before: Option<String>,
    /// Explicit new `rank`
    #[arg(long)]
    pub(crate) rank: Option<String>,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsRmArgs {
    /// WBS task ID or Human Key to delete
    pub(crate) key: String,
    /// Skip delete confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

/// Subcommands for `xplan wbs dep`.
#[derive(Debug, Subcommand)]
pub(crate) enum WbsDepAction {
    /// List WBS dependencies
    Ls,
    /// Add a dependency edge (`WbsDepAdd`)
    Add(WbsDepAddArgs),
    /// Update dependency type or lag (`WbsDepUpdate`)
    Patch(WbsDepPatchArgs),
    /// Delete a dependency edge (`WbsDepDelete`, requires `--yes` in non-TTY)
    Rm(WbsDepRmArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsDepAddArgs {
    /// Predecessor task ID or Human Key (`WBS-1.1`)
    #[arg(long)]
    pub(crate) from: String,
    /// Successor task ID or Human Key (`WBS-1.2`)
    #[arg(long)]
    pub(crate) to: String,
    /// Dependency type (`FS` | `SS` | `FF` | `SF`, default `FS`)
    #[arg(
        long = "type",
        default_value = "FS",
        ignore_case = true,
        value_parser = ["FS", "SS", "FF", "SF"]
    )]
    pub(crate) dep_type: String,
    /// Lag/lead in business days (default `0`, negative allowed)
    #[arg(long, default_value_t = 0)]
    pub(crate) lag: i32,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsDepPatchArgs {
    /// Dependency ID to update
    pub(crate) id: String,
    /// New dependency type (`FS` | `SS` | `FF` | `SF`)
    #[arg(long = "type", ignore_case = true, value_parser = ["FS", "SS", "FF", "SF"])]
    pub(crate) dep_type: Option<String>,
    /// New lag/lead in business days
    #[arg(long)]
    pub(crate) lag: Option<i32>,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsDepRmArgs {
    /// Dependency ID to delete
    pub(crate) id: String,
    /// Skip delete confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsReleaseConstraintsArgs {
    /// Comma-separated WBS task keys (omit to release all auto-constraints in the plan)
    #[arg(long)]
    pub(crate) tasks: Option<String>,
    /// Validate without committing (`?dryRun=true`)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsImportPathArgs {
    /// Automatically create `~/.xplanflow/imports` if missing
    #[arg(long, default_value_t = false)]
    pub(crate) mkdir: bool,
    /// Filename slug (normalized to ASCII lowercase, digits, and hyphens; default `plan`)
    #[arg(long)]
    pub(crate) name: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WbsImportArgs {
    /// Path to the WBS JSON file to import (positional)
    pub(crate) file: Option<PathBuf>,
    /// Path to the WBS JSON file to import (`--file` option alias)
    #[arg(long = "file")]
    pub(crate) file_flag: Option<PathBuf>,
    /// Commit the import to the server (defaults to `--dry-run`)
    #[arg(long, default_value_t = false)]
    pub(crate) execute: bool,
    /// Explicitly run dry-run validation only (default behavior)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Explicit base plan sequence (`baseSeq`) override
    #[arg(long)]
    pub(crate) base_seq: Option<i64>,
}

/// Executor for `xplan wbs <action>`.
pub(crate) fn execute_wbs(
    action: &WbsAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        WbsAction::Ls(args) => wbs_ls(args, ctx),
        WbsAction::Get { key } => wbs_get(key, ctx),
        WbsAction::Create(args) => wbs_create(args, ctx),
        WbsAction::Patch(args) => wbs_patch(args, ctx),
        WbsAction::Move(args) => wbs_move(args, ctx),
        WbsAction::Rm(args) => wbs_rm(args, ctx),
        WbsAction::Dep { action } => match action {
            WbsDepAction::Ls => wbs_dep_ls(ctx),
            WbsDepAction::Add(args) => wbs_dep_add(args, ctx),
            WbsDepAction::Patch(args) => wbs_dep_patch(args, ctx),
            WbsDepAction::Rm(args) => wbs_dep_rm(args, ctx),
        },
        WbsAction::ReleaseConstraints(args) => wbs_release_constraints(args, ctx),
        WbsAction::Guide => Ok(render_bundled_guide("wbs", GUIDE_WBS)),
        WbsAction::ImportPath(args) => wbs_import_path(args),
        WbsAction::Import(args) => wbs_import(args, ctx),
    }
}

fn fetch_plan_core(client: &RemoteHttpClient, plan_id: &str) -> Result<PlanCoreResponse, CliError> {
    let val = client.get_json(&format!("/api/v2/plans/{plan_id}/core"))?;
    serde_json::from_value::<PlanCoreResponse>(val)
        .map_err(|err| CliError::api_error(format!("Failed to parse PlanCore response: {err}")))
}

fn active_wbs_tasks(core: &PlanCoreResponse) -> Vec<&WbsTaskRecord> {
    core.tasks
        .iter()
        .filter(|t| t.deleted_seq.is_none())
        .collect()
}

fn outline_map_for_core(core: &PlanCoreResponse) -> HashMap<String, String> {
    let tuples: Vec<(String, Option<String>, String)> = core
        .tasks
        .iter()
        .filter(|t| t.deleted_seq.is_none())
        .map(|t| (t.id.clone(), t.parent_id.clone(), t.rank.clone()))
        .collect();
    compute_wbs_outline_keys(&tuples)
}

fn send_mutation_batch(
    client: &RemoteHttpClient,
    plan_id: &str,
    batch: &MutationBatch,
    dry_run: bool,
) -> Result<Value, CliError> {
    let path = if dry_run {
        format!("/api/v2/plans/{plan_id}/mutations?dryRun=true")
    } else {
        format!("/api/v2/plans/{plan_id}/mutations")
    };
    let body = serde_json::to_value(batch).map_err(|err| {
        CliError::validation_failed(format!("Failed to serialize MutationBatch: {err}"))
    })?;
    let op_id = batch
        .client_op_id
        .clone()
        .unwrap_or_else(|| client.next_client_op_id());
    client.request_json_with_headers("POST", &path, Some(&body), &[("X-Client-Op-Id", &op_id)])
}

fn next_sibling_rank(
    tasks: &[&WbsTaskRecord],
    parent_id: Option<&str>,
) -> Result<String, CliError> {
    let last_rank = tasks
        .iter()
        .filter(|t| t.parent_id.as_deref() == parent_id)
        .map(|t| t.rank.as_str())
        .max();
    Rank::between(last_rank, None)
        .map(Rank::into_string)
        .map_err(|err| CliError::validation_failed(format!("Failed to compute rank: {err}")))
}

fn wbs_ls(args: &WbsLsArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let parent_filter = match args
        .parent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(resolve_wbs_key(&client, &plan_id, raw, true)?.id),
        None => None,
    };

    let core = fetch_plan_core(&client, &plan_id)?;
    let outlines = outline_map_for_core(&core);
    let mut active = active_wbs_tasks(&core);
    active.sort_by(|a, b| {
        let ka = outlines.get(&a.id).map_or("", String::as_str);
        let kb = outlines.get(&b.id).map_or("", String::as_str);
        ka.cmp(kb).then_with(|| a.rank.cmp(&b.rank))
    });

    let filtered: Vec<Value> = active
        .iter()
        .filter(|t| match parent_filter.as_deref() {
            Some(pid) => t.parent_id.as_deref() == Some(pid),
            None => true,
        })
        .filter_map(|t| {
            let mut val = serde_json::to_value(t).ok()?;
            if let Value::Object(ref mut map) = val {
                let hk = t.human_key.clone().or_else(|| outlines.get(&t.id).cloned());
                if let Some(k) = hk {
                    map.insert("humanKey".to_string(), json!(k));
                }
            }
            Some(val)
        })
        .collect();

    let mut lines = vec![format!(
        "WBS tasks ({}, plan={plan_id}, seq={}):",
        filtered.len(),
        core.current_seq
    )];
    for item in &filtered {
        let hk = item.get("humanKey").and_then(Value::as_str).unwrap_or("-");
        let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
        let dur = item.get("duration").and_then(Value::as_i64).unwrap_or(0);
        let pct = item
            .get("percentComplete")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        lines.push(format!("  {hk:<10}  {name}  ({dur}d, {pct:.0}%)"));
    }

    let payload = json!({
        "planId": plan_id,
        "currentSeq": core.current_seq,
        "parentFilter": parent_filter,
        "count": filtered.len(),
        "tasks": filtered,
    });
    Ok((payload, lines.join("\n")))
}

fn wbs_get(raw_key: &str, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_wbs_key(&client, &plan_id, raw_key, true)?;
    let core = fetch_plan_core(&client, &plan_id)?;
    let outlines = outline_map_for_core(&core);

    let Some(task) = core
        .tasks
        .iter()
        .find(|t| t.deleted_seq.is_none() && t.id == resolved.id)
    else {
        return Err(CliError::not_found(format!(
            "WBS task not found: '{raw_key}'"
        )));
    };

    let human_key = resolved
        .human_key
        .or_else(|| task.human_key.clone())
        .or_else(|| outlines.get(&task.id).cloned());

    let mut task_val = serde_json::to_value(task)
        .map_err(|err| CliError::api_error(format!("Failed to serialize WBS task: {err}")))?;
    if let Value::Object(ref mut map) = task_val {
        if let Some(ref hk) = human_key {
            map.insert("humanKey".to_string(), json!(hk));
        }
    }

    let dependencies: Vec<Value> = core
        .dependencies
        .iter()
        .filter(|d| {
            d.deleted_seq.is_none() && (d.predecessor_id == task.id || d.successor_id == task.id)
        })
        .filter_map(|d| serde_json::to_value(d).ok())
        .collect();

    let children: Vec<Value> = core
        .tasks
        .iter()
        .filter(|t| t.deleted_seq.is_none() && t.parent_id.as_deref() == Some(task.id.as_str()))
        .map(|c| {
            json!({
                "id": c.id,
                "humanKey": c.human_key.clone().or_else(|| outlines.get(&c.id).cloned()),
                "name": c.name,
                "duration": c.duration,
                "percentComplete": c.percent_complete,
            })
        })
        .collect();

    let display_key = human_key.as_deref().unwrap_or(task.id.as_str());
    let human = format!(
        "WBS {display_key}: {} (id={}, duration={}d, progress={:.0}%, rowVersion={})",
        task.name, task.id, task.duration, task.percent_complete, task.row_version
    );

    let payload = json!({
        "planId": plan_id,
        "resolvedId": task.id,
        "humanKey": human_key,
        "task": task_val,
        "children": children,
        "dependencies": dependencies,
    });
    Ok((payload, human))
}

fn wbs_create(args: &WbsCreateArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let name = args.name.trim();
    if name.is_empty() {
        return Err(CliError::validation_failed(
            "WBS task name (--name) must not be empty",
        ));
    }
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let parent_id = match args
        .parent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(resolve_wbs_key(&client, &plan_id, raw, true)?.id),
        None => None,
    };

    let core = fetch_plan_core(&client, &plan_id)?;
    let active = active_wbs_tasks(&core);
    let rank = match args
        .rank
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(r) => r.to_string(),
        None => next_sibling_rank(&active, parent_id.as_deref())?,
    };

    let task_id = Uuid::now_v7().to_string();
    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsTaskCreate {
            task_id: task_id.clone(),
            parent_id: parent_id.clone(),
            rank: rank.clone(),
            name: name.to_string(),
            duration: args.duration,
            custom_code: args.custom_code.clone(),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "taskId": task_id,
        "parentId": parent_id,
        "rank": rank,
        "name": name,
        "duration": args.duration,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!(
        "{prefix}WBS task created: {name} (id={task_id}, duration={}d)",
        args.duration
    );
    Ok((payload, human))
}

fn build_wbs_patch_fields(args: &WbsPatchArgs) -> Result<Map<String, Value>, CliError> {
    let mut fields = Map::new();

    if let Some(ref raw_json) = args.fields_json {
        let parsed: Value = serde_json::from_str(raw_json).map_err(|err| {
            CliError::validation_failed(format!("Failed to parse --fields-json: {err}"))
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err(CliError::validation_failed(
                "--fields-json must be a JSON object",
            ));
        };
        for (k, v) in obj {
            fields.insert(k.clone(), v.clone());
        }
    }

    if let Some(ref name) = args.name {
        fields.insert("name".to_string(), json!(name));
    }
    if let Some(duration) = args.duration {
        if duration < 0 {
            return Err(CliError::validation_failed(
                "--duration must be a non-negative integer",
            ));
        }
        fields.insert("duration".to_string(), json!(duration));
    }
    if let Some(progress) = args.progress {
        if !(0.0..=100.0).contains(&progress) {
            return Err(CliError::validation_failed(
                "--progress must be between 0.0 and 100.0",
            ));
        }
        fields.insert("percentComplete".to_string(), json!(progress));
    }
    if let Some(ref method) = args.progress_method {
        if !matches!(method.as_str(), "percent" | "0/100" | "50/50" | "milestone") {
            return Err(CliError::validation_failed(format!(
                "Unsupported --progress-method value: '{method}' (allowed: percent, 0/100, 50/50, milestone)"
            )));
        }
        fields.insert("progressMethod".to_string(), json!(method));
    }
    if let Some(weight) = args.weight {
        fields.insert("weight".to_string(), json!(weight));
    }
    if let Some(ref res_id) = args.assigned_resource_id {
        fields.insert("assignedResourceId".to_string(), json!(res_id));
    }
    if let Some(ref assignee) = args.assignee {
        fields.insert("assigneeLabel".to_string(), json!(assignee));
    }
    if let Some(mm) = args.planned_mm {
        fields.insert("plannedMm".to_string(), json!(mm));
    }
    if let Some(ref deliverable) = args.deliverable {
        fields.insert("deliverable".to_string(), json!(deliverable));
    }
    if let Some(ref acceptance) = args.acceptance {
        fields.insert("acceptance".to_string(), json!(acceptance));
    }
    if let Some(ref note) = args.note {
        fields.insert("note".to_string(), json!(note));
    }
    if let Some(ref external_ref) = args.external_ref {
        fields.insert("externalRef".to_string(), json!(external_ref));
    }
    if let Some(ref deadline) = args.deadline {
        fields.insert("deadline".to_string(), json!(deadline));
    }
    if let Some(ref ct) = args.constraint_type {
        if !matches!(ct.as_str(), "SNET" | "MSO") {
            return Err(CliError::validation_failed(format!(
                "Unsupported --constraint-type value: '{ct}' (allowed: SNET, MSO)"
            )));
        }
        fields.insert("constraintType".to_string(), json!(ct));
    }
    if let Some(ref cd) = args.constraint_date {
        fields.insert("constraintDate".to_string(), json!(cd));
    }
    if let Some(auto) = args.constraint_auto {
        fields.insert("constraintAuto".to_string(), json!(auto));
    }
    if let Some(ref cc) = args.custom_code {
        fields.insert("customCode".to_string(), json!(cc));
    }

    if fields.is_empty() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--name, --duration, --progress, etc.)",
        ));
    }
    Ok(fields)
}

fn wbs_patch(args: &WbsPatchArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let fields = build_wbs_patch_fields(args)?;
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let resolved = resolve_wbs_key(&client, &plan_id, &args.key, true)?;
    let core = fetch_plan_core(&client, &plan_id)?;
    let existing = core
        .tasks
        .iter()
        .find(|t| t.deleted_seq.is_none() && t.id == resolved.id);

    let base_row_version = args
        .row_version
        .or(resolved.row_version)
        .or_else(|| existing.map(|t| t.row_version))
        .unwrap_or(1);
    let task_name = resolved
        .title
        .or_else(|| existing.map(|t| t.name.clone()))
        .unwrap_or_else(|| resolved.id.clone());

    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsTaskPatch {
            task_id: resolved.id.clone(),
            base_row_version,
            fields: Value::Object(fields),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "resolvedId": resolved.id,
        "humanKey": resolved.human_key,
        "name": task_name,
        "baseRowVersion": base_row_version,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!(
        "{prefix}WBS task updated: {task_name} (resolvedId={}, rowVersion={base_row_version})",
        resolved.id
    );
    Ok((payload, human))
}

fn wbs_move(args: &WbsMoveArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if args.root && args.parent.is_some() {
        return Err(CliError::validation_failed(
            "--root and --parent cannot be used together",
        ));
    }
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let resolved = resolve_wbs_key(&client, &plan_id, &args.key, true)?;
    let core = fetch_plan_core(&client, &plan_id)?;
    let existing = core
        .tasks
        .iter()
        .find(|t| t.deleted_seq.is_none() && t.id == resolved.id)
        .ok_or_else(|| {
            CliError::not_found(format!("WBS task to move not found: '{}'", args.key))
        })?;

    let new_parent_id = if args.root {
        None
    } else if let Some(ref raw_parent) = args.parent {
        Some(resolve_wbs_key(&client, &plan_id, raw_parent, true)?.id)
    } else {
        existing.parent_id.clone()
    };

    let active = active_wbs_tasks(&core);
    let new_rank = resolve_move_rank(
        &client,
        &plan_id,
        &active,
        new_parent_id.as_deref(),
        &resolved.id,
        args,
    )?;

    let base_row_version = resolved.row_version.unwrap_or(existing.row_version);
    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsTaskMove {
            task_id: resolved.id.clone(),
            base_row_version,
            new_parent_id: new_parent_id.clone(),
            new_rank: new_rank.clone(),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "resolvedId": resolved.id,
        "newParentId": new_parent_id,
        "newRank": new_rank,
        "baseRowVersion": base_row_version,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!("{prefix}WBS task moved: {} -> rank={new_rank}", resolved.id);
    Ok((payload, human))
}

fn resolve_move_rank(
    client: &RemoteHttpClient,
    plan_id: &str,
    active: &[&WbsTaskRecord],
    new_parent_id: Option<&str>,
    moving_id: &str,
    args: &WbsMoveArgs,
) -> Result<String, CliError> {
    if let Some(ref explicit) = args.rank {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    let mut siblings: Vec<&WbsTaskRecord> = active
        .iter()
        .copied()
        .filter(|t| t.parent_id.as_deref() == new_parent_id && t.id != moving_id)
        .collect();
    siblings.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.id.cmp(&b.id)));

    if let Some(ref after_raw) = args.after {
        let after_id = resolve_wbs_key(client, plan_id, after_raw, true)?.id;
        let idx = siblings
            .iter()
            .position(|s| s.id == after_id)
            .ok_or_else(|| {
                CliError::validation_failed(format!(
                    "--after target ({after_raw}) was not found among siblings of the target parent"
                ))
            })?;
        let prev = Some(siblings[idx].rank.as_str());
        let next = siblings.get(idx + 1).map(|s| s.rank.as_str());
        return Rank::between(prev, next)
            .map(Rank::into_string)
            .map_err(|err| CliError::validation_failed(format!("Failed to compute rank: {err}")));
    }

    if let Some(ref before_raw) = args.before {
        let before_id = resolve_wbs_key(client, plan_id, before_raw, true)?.id;
        let idx = siblings
            .iter()
            .position(|s| s.id == before_id)
            .ok_or_else(|| {
                CliError::validation_failed(format!(
                    "--before target ({before_raw}) was not found among siblings of the target parent"
                ))
            })?;
        let prev = if idx > 0 {
            Some(siblings[idx - 1].rank.as_str())
        } else {
            None
        };
        let next = Some(siblings[idx].rank.as_str());
        return Rank::between(prev, next)
            .map(Rank::into_string)
            .map_err(|err| CliError::validation_failed(format!("Failed to compute rank: {err}")));
    }

    let last = siblings.last().map(|s| s.rank.as_str());
    Rank::between(last, None)
        .map(Rank::into_string)
        .map_err(|err| CliError::validation_failed(format!("Failed to compute rank: {err}")))
}

fn wbs_rm(args: &WbsRmArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if !args.dry_run {
        require_confirmation(
            args.yes,
            ctx.globals.is_interactive(),
            &format!("wbs rm {}", args.key),
            &format!("Confirm deletion with `xplan wbs rm {} --yes`", args.key),
        )?;
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let resolved = resolve_wbs_key(&client, &plan_id, &args.key, true)?;
    let core = fetch_plan_core(&client, &plan_id)?;

    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsTaskDeleteSubtree {
            task_id: resolved.id.clone(),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "deletedTaskId": resolved.id,
        "humanKey": resolved.human_key,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!("{prefix}WBS task subtree deleted: {}", resolved.id);
    Ok((payload, human))
}

fn wbs_dep_ls(ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let core = fetch_plan_core(&client, &plan_id)?;
    let outlines = outline_map_for_core(&core);

    let deps: Vec<Value> = core
        .dependencies
        .iter()
        .filter(|d| d.deleted_seq.is_none())
        .map(|d| {
            json!({
                "id": d.id,
                "predecessorId": d.predecessor_id,
                "predecessorKey": outlines.get(&d.predecessor_id),
                "successorId": d.successor_id,
                "successorKey": outlines.get(&d.successor_id),
                "depType": d.dep_type,
                "lag": d.lag,
                "rowVersion": d.row_version,
            })
        })
        .collect();

    let mut lines = vec![format!(
        "WBS dependencies ({}, plan={plan_id}):",
        deps.len()
    )];
    for dep in &deps {
        let id = dep.get("id").and_then(Value::as_str).unwrap_or("-");
        let pred = dep
            .get("predecessorKey")
            .and_then(Value::as_str)
            .or_else(|| dep.get("predecessorId").and_then(Value::as_str))
            .unwrap_or("-");
        let succ = dep
            .get("successorKey")
            .and_then(Value::as_str)
            .or_else(|| dep.get("successorId").and_then(Value::as_str))
            .unwrap_or("-");
        let dt = dep.get("depType").and_then(Value::as_str).unwrap_or("FS");
        let lag = dep.get("lag").and_then(Value::as_i64).unwrap_or(0);
        lines.push(format!("  {id}  {pred} -> {succ}  [{dt}, lag={lag}]"));
    }

    let payload = json!({
        "planId": plan_id,
        "count": deps.len(),
        "dependencies": deps,
    });
    Ok((payload, lines.join("\n")))
}

fn validate_dep_type(dep_type: &str) -> Result<String, CliError> {
    let upper = dep_type.trim().to_ascii_uppercase();
    if !matches!(upper.as_str(), "FS" | "SS" | "FF" | "SF") {
        return Err(CliError::validation_failed(format!(
            "Unsupported dependency type: '{dep_type}' (allowed: FS, SS, FF, SF)"
        )));
    }
    Ok(upper)
}

fn wbs_dep_add(args: &WbsDepAddArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let dep_type = validate_dep_type(&args.dep_type)?;
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let pred = resolve_wbs_key(&client, &plan_id, &args.from, true)?;
    let succ = resolve_wbs_key(&client, &plan_id, &args.to, true)?;
    let core = fetch_plan_core(&client, &plan_id)?;

    let dep_id = Uuid::now_v7().to_string();
    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsDepAdd {
            dependency_id: dep_id.clone(),
            predecessor_id: pred.id.clone(),
            successor_id: succ.id.clone(),
            dep_type: dep_type.clone(),
            lag: args.lag,
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "dependencyId": dep_id,
        "predecessorId": pred.id,
        "successorId": succ.id,
        "depType": dep_type,
        "lag": args.lag,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!(
        "{prefix}WBS dependency added: {} -> {} [{dep_type}, lag={}] (id={dep_id})",
        pred.id, succ.id, args.lag
    );
    Ok((payload, human))
}

fn wbs_dep_patch(
    args: &WbsDepPatchArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    if args.dep_type.is_none() && args.lag.is_none() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--type or --lag)",
        ));
    }
    let validated_type = match args.dep_type.as_deref() {
        Some(raw) => Some(validate_dep_type(raw)?),
        None => None,
    };

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let core = fetch_plan_core(&client, &plan_id)?;

    let existing = core
        .dependencies
        .iter()
        .find(|d| d.deleted_seq.is_none() && d.id == args.id);

    let dep_type = validated_type
        .or_else(|| existing.map(|d| d.dep_type.clone()))
        .unwrap_or_else(|| "FS".to_string());
    let lag = args.lag.unwrap_or_else(|| {
        existing
            .and_then(|d| i32::try_from(d.lag).ok())
            .unwrap_or(0)
    });

    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsDepUpdate {
            dependency_id: args.id.clone(),
            dep_type: dep_type.clone(),
            lag,
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "dependencyId": args.id,
        "depType": dep_type,
        "lag": lag,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!(
        "{prefix}WBS dependency updated: {} [{dep_type}, lag={lag}]",
        args.id
    );
    Ok((payload, human))
}

fn wbs_dep_rm(args: &WbsDepRmArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if !args.dry_run {
        require_confirmation(
            args.yes,
            ctx.globals.is_interactive(),
            &format!("wbs dep rm {}", args.id),
            &format!("Confirm deletion with `xplan wbs dep rm {} --yes`", args.id),
        )?;
    }

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;
    let core = fetch_plan_core(&client, &plan_id)?;

    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::WbsDepDelete {
            dependency_id: args.id.clone(),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "deletedDependencyId": args.id,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!("{prefix}WBS dependency deleted: {}", args.id);
    Ok((payload, human))
}

fn wbs_release_constraints(
    args: &WbsReleaseConstraintsArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let task_ids = match args
        .tasks
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(csv) => {
            let mut resolved_ids = Vec::new();
            for item in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                resolved_ids.push(resolve_wbs_key(&client, &plan_id, item, true)?.id);
            }
            if resolved_ids.is_empty() {
                None
            } else {
                Some(resolved_ids)
            }
        }
        None => None,
    };

    let core = fetch_plan_core(&client, &plan_id)?;
    let batch = MutationBatch {
        client_op_id: Some(client.next_client_op_id()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq: core.current_seq,
        commands: vec![DomainCommand::ReleaseAutoConstraints {
            task_ids: task_ids.clone(),
        }],
    };

    let result = send_mutation_batch(&client, &plan_id, &batch, args.dry_run)?;
    let payload = json!({
        "planId": plan_id,
        "dryRun": args.dry_run,
        "taskIds": task_ids,
        "result": result,
    });
    let prefix = if args.dry_run { "[DRY-RUN] " } else { "" };
    let human = format!("{prefix}WBS auto-constraints released (plan={plan_id})");
    Ok((payload, human))
}

/// Normalize a slug into a safe ASCII filename segment (strips all path traversal characters).
pub(crate) fn sanitize_import_slug(raw: Option<&str>) -> String {
    let Some(input) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "plan".to_string();
    };
    let mut slug = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "plan".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

/// Pure Rust cross-platform `wbs import-path` generator (no shell commands).
pub(crate) fn build_wbs_import_path(
    home_dir: &Path,
    name: Option<&str>,
    now: DateTime<Utc>,
    mkdir: bool,
) -> Result<(PathBuf, PathBuf, String, bool), CliError> {
    let slug = sanitize_import_slug(name);
    let ts = now.format("%Y%m%dT%H%M%SZ");
    let filename = format!("wbs-{slug}-{ts}.json");
    let dir = home_dir.join(".xplanflow").join("imports");
    let created = if mkdir {
        fs::create_dir_all(&dir).map_err(|err| {
            CliError::config_error(format!(
                "Failed to create import directory ({}): {err}",
                dir.display()
            ))
        })?;
        true
    } else {
        false
    };
    let full_path = dir.join(&filename);
    Ok((full_path, dir, filename, created))
}

fn wbs_import_path(args: &WbsImportPathArgs) -> Result<(Value, String), CliError> {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let (path, dir, filename, created) =
        build_wbs_import_path(&home, args.name.as_deref(), Utc::now(), args.mkdir)?;
    let path_str = path.display().to_string();
    let payload = json!({
        "path": path_str,
        "directory": dir.display().to_string(),
        "filename": filename,
        "created": created,
    });
    Ok((payload, path_str))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FriendlyWbsImportFile {
    #[serde(default)]
    base_seq: Option<i64>,
    #[serde(default)]
    tasks: Vec<FriendlyWbsTask>,
    #[serde(default)]
    dependencies: Vec<FriendlyWbsDep>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FriendlyWbsTask {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    parent_id: Option<String>,
    name: String,
    #[serde(default = "default_wbs_duration")]
    duration: u32,
    #[serde(default)]
    rank: Option<String>,
    #[serde(default)]
    custom_code: Option<String>,
    #[serde(default)]
    percent_complete: Option<f64>,
    #[serde(default)]
    progress_method: Option<String>,
    #[serde(default)]
    weight: Option<f64>,
    #[serde(default)]
    assigned_resource_id: Option<String>,
    #[serde(default)]
    assignee_label: Option<String>,
    #[serde(default)]
    planned_mm: Option<f64>,
    #[serde(default)]
    deliverable: Option<String>,
    #[serde(default)]
    acceptance: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    external_ref: Option<String>,
    #[serde(default)]
    deadline: Option<String>,
    #[serde(default)]
    constraint_type: Option<String>,
    #[serde(default)]
    constraint_date: Option<String>,
    #[serde(default)]
    constraint_auto: Option<bool>,
}

const fn default_wbs_duration() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FriendlyWbsDep {
    #[serde(default)]
    id: Option<String>,
    predecessor_id: String,
    successor_id: String,
    #[serde(default = "default_dep_type")]
    dep_type: String,
    #[serde(default)]
    lag: i32,
}

fn default_dep_type() -> String {
    "FS".to_string()
}

struct ParsedWbsImport {
    file_base_seq: Option<i64>,
    commands: Vec<DomainCommand>,
}

fn parse_wbs_import_payload(raw: &Value) -> Result<ParsedWbsImport, CliError> {
    if let Some(arr) = raw.as_array() {
        let commands: Vec<DomainCommand> = serde_json::from_value(Value::Array(arr.clone()))
            .map_err(|err| {
                CliError::validation_failed(format!("Invalid WBS commands array schema: {err}"))
            })?;
        if commands.is_empty() {
            return Err(CliError::validation_failed(
                "WBS import commands list is empty",
            ));
        }
        return Ok(ParsedWbsImport {
            file_base_seq: None,
            commands,
        });
    }

    if let Some(obj) = raw.as_object() {
        let file_base_seq = obj.get("baseSeq").and_then(Value::as_i64);
        if let Some(cmds_val) = obj.get("commands") {
            let commands: Vec<DomainCommand> =
                serde_json::from_value(cmds_val.clone()).map_err(|err| {
                    CliError::validation_failed(format!("Invalid WBS commands schema: {err}"))
                })?;
            if commands.is_empty() {
                return Err(CliError::validation_failed("WBS commands array is empty"));
            }
            return Ok(ParsedWbsImport {
                file_base_seq,
                commands,
            });
        }

        if obj.contains_key("tasks") {
            let friendly: FriendlyWbsImportFile =
                serde_json::from_value(raw.clone()).map_err(|err| {
                    CliError::validation_failed(format!("Invalid WBS tasks JSON schema: {err}"))
                })?;
            let commands = compile_friendly_wbs_import(&friendly)?;
            return Ok(ParsedWbsImport {
                file_base_seq: friendly.base_seq,
                commands,
            });
        }
    }

    Err(CliError::validation_failed(
        "Unsupported WBS import JSON format (expected a `commands` or `tasks` array)",
    ))
}

fn compile_friendly_wbs_import(
    file: &FriendlyWbsImportFile,
) -> Result<Vec<DomainCommand>, CliError> {
    if file.tasks.is_empty() && file.dependencies.is_empty() {
        return Err(CliError::validation_failed(
            "WBS import contains neither tasks nor dependencies",
        ));
    }

    let mut commands = Vec::with_capacity(file.tasks.len() + file.dependencies.len());
    let mut last_rank_by_parent: HashMap<Option<String>, String> = HashMap::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for task in &file.tasks {
        let name = task.name.trim();
        if name.is_empty() {
            return Err(CliError::validation_failed(
                "WBS task `name` must not be empty",
            ));
        }
        let task_id = task
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| Uuid::now_v7().to_string(), str::to_string);
        if !seen_ids.insert(task_id.clone()) {
            return Err(CliError::validation_failed(format!(
                "Duplicate WBS task ID found in import: '{task_id}'"
            )));
        }

        let rank = if let Some(explicit) = task
            .rank
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            explicit.to_string()
        } else {
            let prev = last_rank_by_parent.get(&task.parent_id).map(String::as_str);
            Rank::between(prev, None)
                .map(Rank::into_string)
                .map_err(|err| {
                    CliError::validation_failed(format!("Failed to generate rank: {err}"))
                })?
        };
        last_rank_by_parent.insert(task.parent_id.clone(), rank.clone());

        commands.push(DomainCommand::WbsTaskCreate {
            task_id: task_id.clone(),
            parent_id: task.parent_id.clone(),
            rank,
            name: name.to_string(),
            duration: task.duration,
            custom_code: task.custom_code.clone(),
        });

        let extra = build_friendly_task_extra_fields(task);
        if !extra.is_empty() {
            commands.push(DomainCommand::WbsTaskPatch {
                task_id,
                base_row_version: 1,
                fields: Value::Object(extra),
            });
        }
    }

    for dep in &file.dependencies {
        let dep_type = validate_dep_type(&dep.dep_type)?;
        let dep_id = dep
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| Uuid::now_v7().to_string(), str::to_string);
        commands.push(DomainCommand::WbsDepAdd {
            dependency_id: dep_id,
            predecessor_id: dep.predecessor_id.clone(),
            successor_id: dep.successor_id.clone(),
            dep_type,
            lag: dep.lag,
        });
    }

    Ok(commands)
}

fn build_friendly_task_extra_fields(task: &FriendlyWbsTask) -> Map<String, Value> {
    let mut fields = Map::new();
    if let Some(v) = task.percent_complete {
        fields.insert("percentComplete".to_string(), json!(v));
    }
    if let Some(ref v) = task.progress_method {
        fields.insert("progressMethod".to_string(), json!(v));
    }
    if let Some(v) = task.weight {
        fields.insert("weight".to_string(), json!(v));
    }
    if let Some(ref v) = task.assigned_resource_id {
        fields.insert("assignedResourceId".to_string(), json!(v));
    }
    if let Some(ref v) = task.assignee_label {
        fields.insert("assigneeLabel".to_string(), json!(v));
    }
    if let Some(v) = task.planned_mm {
        fields.insert("plannedMm".to_string(), json!(v));
    }
    if let Some(ref v) = task.deliverable {
        fields.insert("deliverable".to_string(), json!(v));
    }
    if let Some(ref v) = task.acceptance {
        fields.insert("acceptance".to_string(), json!(v));
    }
    if let Some(ref v) = task.note {
        fields.insert("note".to_string(), json!(v));
    }
    if let Some(ref v) = task.external_ref {
        fields.insert("externalRef".to_string(), json!(v));
    }
    if let Some(ref v) = task.deadline {
        fields.insert("deadline".to_string(), json!(v));
    }
    if let Some(ref v) = task.constraint_type {
        fields.insert("constraintType".to_string(), json!(v));
    }
    if let Some(ref v) = task.constraint_date {
        fields.insert("constraintDate".to_string(), json!(v));
    }
    if let Some(v) = task.constraint_auto {
        fields.insert("constraintAuto".to_string(), json!(v));
    }
    fields
}

fn wbs_import(args: &WbsImportArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if args.execute && args.dry_run {
        return Err(CliError::validation_failed(
            "--dry-run and --execute cannot be used together",
        ));
    }
    let file_path = resolve_file_arg(args.file.as_ref(), args.file_flag.as_ref())?;
    let raw_bytes = fs::read(&file_path).map_err(|err| {
        CliError::validation_failed(format!(
            "Failed to read WBS import file ({}): {err}",
            file_path.display()
        ))
    })?;
    let raw_json: Value = serde_json::from_slice(&raw_bytes).map_err(|err| {
        CliError::validation_failed(format!("Failed to parse WBS import JSON: {err}"))
    })?;
    let parsed = parse_wbs_import_payload(&raw_json)?;

    let rt = ctx.load_runtime()?;
    let plan_id = rt.require_plan_id()?;
    let (client, _) = rt.authenticated_client()?;

    let base_seq = if let Some(explicit) = args.base_seq {
        explicit
    } else if let Some(from_file) = parsed.file_base_seq {
        from_file
    } else {
        fetch_plan_core(&client, &plan_id)?.current_seq
    };

    // Design §5.2 counterexample 1 (`INV-CLI-06`): deterministic clientOpId = imp_<sha256_16>_s<baseSeq>
    let client_op_id = ctx
        .globals
        .client_op_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || derive_wbs_import_client_op_id(&plan_id, base_seq, &raw_bytes),
            str::to_string,
        );

    let command_count = parsed.commands.len();
    let batch = MutationBatch {
        client_op_id: Some(client_op_id.clone()),
        tx_id: Uuid::now_v7().to_string(),
        base_seq,
        commands: parsed.commands,
    };

    let is_dry_run = !args.execute;
    let server_resp = send_mutation_batch(&client, &plan_id, &batch, is_dry_run)?;

    let mut payload = json!({
        "planId": plan_id,
        "dryRun": is_dry_run,
        "file": file_path.display().to_string(),
        "baseSeq": base_seq,
        "clientOpId": client_op_id,
        "commandCount": command_count,
        "result": server_resp,
    });
    if is_dry_run {
        if let Value::Object(ref mut map) = payload {
            map.insert(
                "hint".to_string(),
                json!("Pass --execute to commit after dry-run validation passes"),
            );
        }
    }

    let human = if is_dry_run {
        format!(
            "[DRY-RUN] WBS import validation passed: plan={plan_id}, commands={command_count}, baseSeq={base_seq}, clientOpId={client_op_id}\nPass --execute to commit."
        )
    } else {
        let applied_seq = server_resp
            .get("appliedSeq")
            .and_then(Value::as_i64)
            .unwrap_or(base_seq);
        format!(
            "WBS import committed: plan={plan_id}, commands={command_count}, appliedSeq={applied_seq}, clientOpId={client_op_id}"
        )
    };
    Ok((payload, human))
}
