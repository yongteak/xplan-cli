//! `xplan workspace` and `xplan plan` core domain commands (`BL-CLI-014`).
//!
//! All HTTP routes and JSON payloads match the actual Axum handlers in
//! `xplanner-api` (`lib.rs`, `routes_org.rs`) 1:1.

use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};
use xplanner_domain::ImportPlanInput;

use crate::client_config::{load_client_config, save_client_config, ProfileMeta};
use crate::cmd_core::{
    encode_query_component, resolve_file_arg, validate_no_pat_literal, CoreExecCtx,
};
use crate::cmd_gov::{
    execute_global, execute_history, execute_home, execute_my_tasks, execute_notifications,
    execute_portfolio, execute_profile, execute_snapshot, execute_undo, execute_weekly,
    GlobalAction, GlobalFilterArgs, HistoryAction, HomeArgs, MyTasksArgs, NotificationsAction,
    ProfileArgs, SnapshotAction, UndoArgs, WeeklyAction,
};
use crate::protocol::{env_var_with_fallback, require_confirmation, CliError};

/// Subcommands for `xplan workspace`.
#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceAction {
    /// List accessible workspaces (`GET /api/v2/workspaces`)
    Ls,
    /// Show the active workspace context (from flags, environment, or profile)
    Current,
    /// Set the default workspace ID on the active profile (`~/.config/xplanflow/config.toml`)
    Use {
        /// Workspace ULID to select
        id: String,
    },
    /// Create a new workspace (`POST /api/v2/workspaces`)
    Create(WorkspaceCreateArgs),
    /// Update workspace metadata (`PATCH /api/v2/workspaces/{ws_id}`)
    Patch(WorkspacePatchArgs),
    /// Archive a workspace (`POST /api/v2/workspaces/{ws_id}/archive`)
    Archive {
        /// Target workspace ID (defaults to active workspace)
        id: Option<String>,
    },
    /// Restore an archived workspace (`POST /api/v2/workspaces/{ws_id}/restore`)
    Restore {
        /// Target workspace ID (defaults to active workspace)
        id: Option<String>,
    },
    /// Move a workspace to trash (`POST /api/v2/workspaces/{ws_id}/trash`, requires `--yes` in non-TTY)
    Trash(WorkspaceTrashArgs),
    /// Restore a workspace from trash (`POST /api/v2/workspaces/{ws_id}/restore-trash`)
    RestoreTrash {
        /// Workspace ID to restore
        id: String,
    },
    /// Fetch workspace bootstrap payload (`GET /api/v2/workspaces/{ws_id}/bootstrap`)
    Bootstrap {
        /// Target workspace ID (defaults to active workspace)
        id: Option<String>,
    },
    /// List my tasks across the workspace
    MyTasks(MyTasksArgs),
    /// Show workspace home summary
    Home(HomeArgs),
    /// Show workspace portfolio summary (subject to S4 permissions)
    Portfolio,
    /// List documents across the workspace
    Docs(GlobalFilterArgs),
    /// List attachments across the workspace
    Files(GlobalFilterArgs),
    /// List activity history across the workspace
    Activity(GlobalFilterArgs),
    /// Show detailed profile for a workspace member
    Profile(ProfileArgs),
    /// My notification inbox: list, read, read-all, archive, and in-app preferences
    Notifications {
        #[command(subcommand)]
        action: NotificationsAction,
    },
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WorkspaceCreateArgs {
    /// Workspace name
    #[arg(long)]
    pub(crate) name: String,
    /// Workspace description
    #[arg(long)]
    pub(crate) description: Option<String>,
    /// Icon identifier
    #[arg(long)]
    pub(crate) icon: Option<String>,
    /// Theme color code
    #[arg(long)]
    pub(crate) color: Option<String>,
    /// Cover image URL
    #[arg(long)]
    pub(crate) image_url: Option<String>,
    /// Initial template name (`empty` | `erp` | `robot` | `marketing`)
    #[arg(long, value_parser = ["empty", "erp", "robot", "marketing"])]
    pub(crate) template: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WorkspacePatchArgs {
    /// Target workspace ID (defaults to active workspace)
    pub(crate) id: Option<String>,
    /// New workspace name
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// New workspace description
    #[arg(long)]
    pub(crate) description: Option<String>,
    /// Icon identifier
    #[arg(long)]
    pub(crate) icon: Option<String>,
    /// Theme color code
    #[arg(long)]
    pub(crate) color: Option<String>,
    /// Cover image URL
    #[arg(long)]
    pub(crate) image_url: Option<String>,
    /// Template name (`empty` | `erp` | `robot` | `marketing`)
    #[arg(long, value_parser = ["empty", "erp", "robot", "marketing"])]
    pub(crate) template: Option<String>,
    /// Lifecycle state (`active` | `archived`)
    #[arg(long, value_parser = ["active", "archived"])]
    pub(crate) lifecycle: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct WorkspaceTrashArgs {
    /// Workspace ID to move to trash
    pub(crate) id: String,
    /// Skip destructive confirmation prompt in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
    /// Re-authentication token for high-risk T3 operations (sent via `X-Reauth-Token` header and body)
    #[arg(long, env = "XPLAN_REAUTH_TOKEN")]
    pub(crate) reauth_token: Option<String>,
    /// Reason for moving the workspace to trash
    #[arg(long)]
    pub(crate) reason: Option<String>,
}

/// Subcommands for `xplan plan`.
#[derive(Debug, Subcommand)]
pub(crate) enum PlanAction {
    /// List plans in the active workspace (`GET /api/v2/workspaces/{ws_id}/bootstrap`)
    Ls,
    /// Show the active plan context (from flags, environment, or profile)
    Current,
    /// Set the default plan ID on the active profile (`~/.config/xplanflow/config.toml`)
    Use {
        /// Plan ULID to select
        id: String,
    },
    /// Fetch the full Schedule Core snapshot (`GET /api/v2/plans/{plan_id}/core`)
    Core {
        /// Target plan ID (defaults to active plan)
        id: Option<String>,
    },
    /// Fetch a compact project brief for AI agents (`GET /api/v2/plans/{plan_id}/brief`)
    Brief(PlanBriefArgs),
    /// Create a new plan in the active workspace (`POST /api/v2/workspaces/{ws_id}/plans`)
    Create(PlanCreateArgs),
    /// Update plan metadata (`PATCH /api/v2/plans/{plan_id}`)
    Patch(PlanPatchArgs),
    /// Clone a plan (`POST /api/v2/plans/{plan_id}/clone`)
    Clone(PlanCloneArgs),
    /// Import a plan from a JSON file (defaults to `--dry-run`; pass `--execute` to commit)
    Import(PlanImportArgs),
    /// Fetch incremental changes since a sequence number (`GET /api/v2/plans/{plan_id}/changes`)
    Changes(PlanChangesArgs),
    /// Weekly report drafts, closing, closed history, and bundled guide
    Weekly {
        #[command(subcommand)]
        action: WeeklyAction,
    },
    /// Manage immutable plan snapshots (baseline / checkpoint / `weekly_closed`)
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Inspect plan change history
    History {
        #[command(subcommand)]
        action: HistoryAction,
    },
    /// Undo the latest or specified transaction (requires `--yes` confirmation)
    Undo(UndoArgs),
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanBriefArgs {
    /// Target plan ID (defaults to active plan)
    pub(crate) id: Option<String>,
    /// Maximum token budget (e.g. 4000, max 16000)
    #[arg(long)]
    pub(crate) max_tokens: Option<usize>,
    /// Comma-separated sections to include (e.g. `wbs,tasks,risks,gates,weekly`)
    #[arg(long)]
    pub(crate) include: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanCreateArgs {
    /// Plan name
    #[arg(long)]
    pub(crate) name: String,
    /// Visibility (`workspace` | `private`)
    #[arg(long, value_parser = ["workspace", "private"])]
    pub(crate) visibility: Option<String>,
    /// Start date (`YYYY-MM-DD`, defaults to today in UTC)
    #[arg(long)]
    pub(crate) start_date: Option<String>,
    /// Status date (`YYYY-MM-DD`, defaults to start date)
    #[arg(long)]
    pub(crate) status_date: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanPatchArgs {
    /// Target plan ID (defaults to active plan)
    pub(crate) id: Option<String>,
    /// New plan name
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Lifecycle state (`active` | `done` | `archived` | `trashed`)
    #[arg(long, value_parser = ["active", "done", "archived", "trashed"])]
    pub(crate) lifecycle: Option<String>,
    /// Visibility (`workspace` | `private`)
    #[arg(long, value_parser = ["workspace", "private"])]
    pub(crate) visibility: Option<String>,
    /// Allow viewers to comment
    #[arg(long)]
    pub(crate) viewer_can_comment: Option<bool>,
    /// Manual status override string
    #[arg(long)]
    pub(crate) status_override: Option<String>,
    /// Start date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) start_date: Option<String>,
    /// Status date (`YYYY-MM-DD`)
    #[arg(long)]
    pub(crate) status_date: Option<String>,
    /// Active baseline snapshot ID
    #[arg(long)]
    pub(crate) active_baseline_id: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanCloneArgs {
    /// Source plan ID to clone (defaults to active plan)
    pub(crate) id: Option<String>,
    /// Cloned plan name
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Target workspace ID
    #[arg(long)]
    pub(crate) target_workspace_id: Option<String>,
    /// Include S4 financial data (enforces server `cost.view` check)
    #[arg(long, default_value_t = false)]
    pub(crate) include_financials: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanImportArgs {
    /// Path to the plan JSON file to import (positional)
    pub(crate) file: Option<PathBuf>,
    /// Path to the plan JSON file to import (`--file` option alias)
    #[arg(long = "file")]
    pub(crate) file_flag: Option<PathBuf>,
    /// Commit the import to the server (defaults to `--dry-run` validation only)
    #[arg(long, default_value_t = false)]
    pub(crate) execute: bool,
    /// Explicitly run dry-run validation only (default behavior)
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct PlanChangesArgs {
    /// Target plan ID (defaults to active plan)
    pub(crate) id: Option<String>,
    /// Sequence number to fetch changes after (default 0)
    #[arg(long, default_value_t = 0)]
    pub(crate) since_seq: i64,
}

/// Executor for `xplan workspace <action>`.
pub(crate) fn execute_workspace(
    action: &WorkspaceAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        WorkspaceAction::Ls => workspace_ls(ctx),
        WorkspaceAction::Current => workspace_current(ctx),
        WorkspaceAction::Use { id } => workspace_use(id, ctx),
        WorkspaceAction::Create(args) => workspace_create(args, ctx),
        WorkspaceAction::Patch(args) => workspace_patch(args, ctx),
        WorkspaceAction::Archive { id } => workspace_lifecycle(id.as_deref(), "archive", ctx),
        WorkspaceAction::Restore { id } => workspace_lifecycle(id.as_deref(), "restore", ctx),
        WorkspaceAction::Trash(args) => workspace_trash(args, ctx),
        WorkspaceAction::RestoreTrash { id } => {
            workspace_lifecycle(Some(id.as_str()), "restore-trash", ctx)
        }
        WorkspaceAction::Bootstrap { id } => workspace_bootstrap(id.as_deref(), ctx),
        WorkspaceAction::MyTasks(args) => {
            let rt = ctx.load_runtime()?;
            execute_my_tasks(args, &rt)
        }
        WorkspaceAction::Home(args) => {
            let rt = ctx.load_runtime()?;
            execute_home(args, &rt)
        }
        WorkspaceAction::Portfolio => {
            let rt = ctx.load_runtime()?;
            execute_portfolio(&rt)
        }
        WorkspaceAction::Docs(args) => {
            let rt = ctx.load_runtime()?;
            execute_global(&GlobalAction::Docs(args.clone()), &rt)
        }
        WorkspaceAction::Files(args) => {
            let rt = ctx.load_runtime()?;
            execute_global(&GlobalAction::Files(args.clone()), &rt)
        }
        WorkspaceAction::Activity(args) => {
            let rt = ctx.load_runtime()?;
            execute_global(&GlobalAction::Activity(args.clone()), &rt)
        }
        WorkspaceAction::Profile(args) => {
            let rt = ctx.load_runtime()?;
            execute_profile(args, &rt)
        }
        WorkspaceAction::Notifications { action } => {
            let rt = ctx.load_runtime()?;
            execute_notifications(action, &rt)
        }
    }
}

/// Executor for `xplan plan <action>`.
pub(crate) fn execute_plan(
    action: &PlanAction,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        PlanAction::Ls => plan_ls(ctx),
        PlanAction::Current => plan_current(ctx),
        PlanAction::Use { id } => plan_use(id, ctx),
        PlanAction::Core { id } => plan_core(id.as_deref(), ctx),
        PlanAction::Brief(args) => plan_brief(args, ctx),
        PlanAction::Create(args) => plan_create(args, ctx),
        PlanAction::Patch(args) => plan_patch(args, ctx),
        PlanAction::Clone(args) => plan_clone(args, ctx),
        PlanAction::Import(args) => plan_import(args, ctx),
        PlanAction::Changes(args) => plan_changes(args, ctx),
        PlanAction::Weekly { action } => {
            let rt = ctx.load_runtime()?;
            execute_weekly(action, &rt)
        }
        PlanAction::Snapshot { action } => {
            let rt = ctx.load_runtime()?;
            execute_snapshot(action, &rt)
        }
        PlanAction::History { action } => {
            let rt = ctx.load_runtime()?;
            execute_history(action, &rt)
        }
        PlanAction::Undo(args) => {
            let rt = ctx.load_runtime()?;
            execute_undo(args, &rt)
        }
    }
}

fn workspace_ls(ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let (client, _) = rt.authenticated_client()?;
    let data = client.get_json("/api/v2/workspaces")?;
    let active_ws = rt.resolve_workspace_id();
    let items = data.as_array().cloned().unwrap_or_default();

    let mut lines = vec![format!("Workspaces ({}):", items.len())];
    for ws in &items {
        let id = ws.get("id").and_then(Value::as_str).unwrap_or("-");
        let name = ws.get("name").and_then(Value::as_str).unwrap_or("-");
        let role = ws.get("role").and_then(Value::as_str).unwrap_or("-");
        let marker = if active_ws.as_deref() == Some(id) {
            "*"
        } else {
            " "
        };
        lines.push(format!("  {marker} {id}  {name}  [{role}]"));
    }

    let payload = json!({
        "activeWorkspaceId": active_ws,
        "count": items.len(),
        "workspaces": items,
    });
    Ok((payload, lines.join("\n")))
}

fn workspace_current(ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let profile = rt.active_profile_name().to_string();
    let from_flag = ctx
        .globals
        .workspace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (workspace_id, source) = if let Some(id) = from_flag {
        (Some(id.to_string()), "flag_or_env")
    } else if let Some(id) = rt
        .active_profile_meta()
        .and_then(|m| m.workspace_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (Some(id.to_string()), "profile")
    } else {
        (None, "unset")
    };

    let payload = json!({
        "profile": profile,
        "workspaceId": workspace_id,
        "source": source,
        "host": rt.resolve_host(),
    });
    let human = match workspace_id {
        Some(ref id) => format!("Current workspace: {id} (profile={profile}, source={source})"),
        None => format!(
            "No active workspace configured (profile={profile}). Set one with `xplan workspace use <ID>`."
        ),
    };
    Ok((payload, human))
}

fn workspace_use(raw_id: &str, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let id = raw_id.trim();
    if id.is_empty() {
        return Err(CliError::validation_failed(
            "Workspace ID must not be empty",
        ));
    }
    validate_no_pat_literal(id, "workspaceId")?;

    let mut cfg = load_client_config(ctx.client_config_path)?;
    let profile_name = cfg
        .effective_profile_name(ctx.globals.profile.as_deref())
        .to_string();
    let now = Utc::now().to_rfc3339();

    let mut cleared_plan_id = false;
    if let Some(meta) = cfg.profiles.get_mut(&profile_name) {
        if meta.workspace_id.as_deref() != Some(id) && meta.plan_id.is_some() {
            meta.plan_id = None;
            cleared_plan_id = true;
        }
        meta.workspace_id = Some(id.to_string());
        meta.updated_at = Some(now);
    } else {
        let host = ctx
            .globals
            .host
            .as_deref()
            .map_or("", str::trim)
            .to_string();
        cfg.upsert_profile(
            profile_name.clone(),
            ProfileMeta {
                api_base_url: host,
                workspace_id: Some(id.to_string()),
                updated_at: Some(now),
                ..ProfileMeta::default()
            },
            true,
        );
    }

    save_client_config(ctx.client_config_path, &cfg)?;

    let payload = json!({
        "profile": profile_name,
        "workspaceId": id,
        "clearedPlanId": cleared_plan_id,
        "configPath": ctx.client_config_path.display().to_string(),
    });
    let human = if cleared_plan_id {
        format!("Active workspace set: {id} (profile={profile_name}, previous plan_id cleared)")
    } else {
        format!("Active workspace set: {id} (profile={profile_name})")
    };
    Ok((payload, human))
}

fn workspace_create(
    args: &WorkspaceCreateArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let name = args.name.trim();
    if name.is_empty() {
        return Err(CliError::validation_failed(
            "Workspace name (--name) must not be empty",
        ));
    }
    let rt = ctx.load_runtime()?;
    let (client, _) = rt.authenticated_client()?;

    let mut body = Map::new();
    body.insert("name".to_string(), json!(name));
    if let Some(ref desc) = args.description {
        body.insert("description".to_string(), json!(desc));
    }
    if let Some(ref icon) = args.icon {
        body.insert("icon".to_string(), json!(icon));
    }
    if let Some(ref color) = args.color {
        body.insert("color".to_string(), json!(color));
    }
    if let Some(ref image_url) = args.image_url {
        body.insert("imageUrl".to_string(), json!(image_url));
    }
    if let Some(ref template) = args.template {
        body.insert("template".to_string(), json!(template));
    }

    let created = client.post_json("/api/v2/workspaces", Some(&Value::Object(body)))?;
    let id = created.get("id").and_then(Value::as_str).unwrap_or("-");
    let human = format!("Workspace created: {id} ({name})");
    Ok((created, human))
}

fn workspace_patch(
    args: &WorkspacePatchArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let ws_id = match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_workspace_id()?,
    };

    let mut body = Map::new();
    if let Some(ref name) = args.name {
        body.insert("name".to_string(), json!(name));
    }
    if let Some(ref desc) = args.description {
        body.insert("description".to_string(), json!(desc));
    }
    if let Some(ref icon) = args.icon {
        body.insert("icon".to_string(), json!(icon));
    }
    if let Some(ref color) = args.color {
        body.insert("color".to_string(), json!(color));
    }
    if let Some(ref image_url) = args.image_url {
        body.insert("imageUrl".to_string(), json!(image_url));
    }
    if let Some(ref template) = args.template {
        body.insert("template".to_string(), json!(template));
    }
    if let Some(ref lifecycle) = args.lifecycle {
        body.insert("lifecycle".to_string(), json!(lifecycle));
    }
    if body.is_empty() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--name, --description, etc.)",
        ));
    }

    let (client, _) = rt.authenticated_client()?;
    let path = format!("/api/v2/workspaces/{ws_id}");
    let updated = client.patch_json(&path, &Value::Object(body))?;
    let human = format!("Workspace updated: {ws_id}");
    Ok((updated, human))
}

fn workspace_lifecycle(
    explicit_id: Option<&str>,
    action: &str,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let ws_id = match explicit_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_workspace_id()?,
    };
    let (client, _) = rt.authenticated_client()?;
    let path = format!("/api/v2/workspaces/{ws_id}/{action}");
    let updated = client.post_json(&path, None)?;
    let human = format!("Workspace lifecycle updated ({action}): {ws_id}");
    Ok((updated, human))
}

fn workspace_trash(
    args: &WorkspaceTrashArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let ws_id = args.id.trim();
    if ws_id.is_empty() {
        return Err(CliError::validation_failed(
            "Workspace ID to trash must not be empty",
        ));
    }
    require_confirmation(
        args.yes,
        ctx.globals.is_interactive(),
        &format!("workspace trash {ws_id}"),
        &format!("Confirm with `xplan workspace trash {ws_id} --yes`"),
    )?;

    let rt = ctx.load_runtime()?;
    let (client, _) = rt.authenticated_client()?;
    let path = format!("/api/v2/workspaces/{ws_id}/trash");

    let mut body = Map::new();
    let env_reauth = env_var_with_fallback("XPLAN_REAUTH_TOKEN", "XPLANNER_REAUTH_TOKEN");
    let reauth = args
        .reauth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env_reauth
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(tok) = reauth {
        body.insert("reauthToken".to_string(), json!(tok));
    }
    if let Some(ref reason) = args.reason {
        body.insert("reason".to_string(), json!(reason));
    }

    let op_id = client.next_client_op_id();
    let mut headers: Vec<(&str, &str)> = vec![("X-Client-Op-Id", &op_id)];
    if let Some(tok) = reauth {
        headers.push(("X-Reauth-Token", tok));
    }

    let updated =
        client.request_json_with_headers("POST", &path, Some(&Value::Object(body)), &headers)?;
    let human = format!("Workspace moved to trash: {ws_id}");
    Ok((updated, human))
}

fn workspace_bootstrap(
    explicit_id: Option<&str>,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let ws_id = match explicit_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_workspace_id()?,
    };
    let (client, _) = rt.authenticated_client()?;
    let path = format!("/api/v2/workspaces/{ws_id}/bootstrap");
    let data = client.get_json(&path)?;

    let ws_name = data
        .pointer("/workspace/name")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let plan_count = data
        .get("plans")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let team_count = data
        .get("teams")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let resource_count = data
        .get("resources")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let human = format!(
        "Workspace Bootstrap: {ws_name} ({ws_id})\n  plans={plan_count}, teams={team_count}, resources={resource_count}"
    );
    Ok((data, human))
}

fn plan_ls(ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let ws_id = rt.require_workspace_id()?;
    let active_plan = rt.resolve_plan_id();
    let (client, _) = rt.authenticated_client()?;
    let bootstrap = client.get_json(&format!("/api/v2/workspaces/{ws_id}/bootstrap"))?;
    let plans = bootstrap
        .get("plans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut lines = vec![format!("Plans ({}, workspace={ws_id}):", plans.len())];
    for plan in &plans {
        let id = plan.get("id").and_then(Value::as_str).unwrap_or("-");
        let name = plan.get("name").and_then(Value::as_str).unwrap_or("-");
        let lifecycle = plan.get("lifecycle").and_then(Value::as_str).unwrap_or("-");
        let seq = plan.get("currentSeq").and_then(Value::as_i64).unwrap_or(0);
        let marker = if active_plan.as_deref() == Some(id) {
            "*"
        } else {
            " "
        };
        lines.push(format!("  {marker} {id}  {name}  [{lifecycle}, seq={seq}]"));
    }

    let payload = json!({
        "workspaceId": ws_id,
        "activePlanId": active_plan,
        "count": plans.len(),
        "plans": plans,
    });
    Ok((payload, lines.join("\n")))
}

fn plan_current(ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let profile = rt.active_profile_name().to_string();
    let from_flag = ctx
        .globals
        .plan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (plan_id, source) = if let Some(id) = from_flag {
        (Some(id.to_string()), "flag_or_env")
    } else if let Some(id) = rt
        .active_profile_meta()
        .and_then(|m| m.plan_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (Some(id.to_string()), "profile")
    } else {
        (None, "unset")
    };

    let payload = json!({
        "profile": profile,
        "workspaceId": rt.resolve_workspace_id(),
        "planId": plan_id,
        "source": source,
        "host": rt.resolve_host(),
    });
    let human = match plan_id {
        Some(ref id) => format!("Current plan: {id} (profile={profile}, source={source})"),
        None => format!(
            "No active plan configured (profile={profile}). Set one with `xplan plan use <ID>`."
        ),
    };
    Ok((payload, human))
}

fn plan_use(raw_id: &str, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let id = raw_id.trim();
    if id.is_empty() {
        return Err(CliError::validation_failed("Plan ID must not be empty"));
    }
    validate_no_pat_literal(id, "planId")?;

    let mut cfg = load_client_config(ctx.client_config_path)?;
    let profile_name = cfg
        .effective_profile_name(ctx.globals.profile.as_deref())
        .to_string();
    let now = Utc::now().to_rfc3339();

    if let Some(meta) = cfg.profiles.get_mut(&profile_name) {
        meta.plan_id = Some(id.to_string());
        if meta.workspace_id.is_none() {
            if let Some(ws) = ctx
                .globals
                .workspace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_no_pat_literal(ws, "workspaceId")?;
                meta.workspace_id = Some(ws.to_string());
            }
        }
        meta.updated_at = Some(now);
    } else {
        let host = ctx
            .globals
            .host
            .as_deref()
            .map_or("", str::trim)
            .to_string();
        let workspace_id = ctx
            .globals
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref ws) = workspace_id {
            validate_no_pat_literal(ws, "workspaceId")?;
        }
        cfg.upsert_profile(
            profile_name.clone(),
            ProfileMeta {
                api_base_url: host,
                workspace_id,
                plan_id: Some(id.to_string()),
                updated_at: Some(now),
                ..ProfileMeta::default()
            },
            true,
        );
    }

    save_client_config(ctx.client_config_path, &cfg)?;

    let payload = json!({
        "profile": profile_name,
        "planId": id,
        "configPath": ctx.client_config_path.display().to_string(),
    });
    let human = format!("Active plan set: {id} (profile={profile_name})");
    Ok((payload, human))
}

fn plan_core(
    explicit_id: Option<&str>,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = match explicit_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_plan_id()?,
    };
    let (client, _) = rt.authenticated_client()?;
    let data = client.get_json(&format!("/api/v2/plans/{plan_id}/core"))?;

    let name = data
        .pointer("/plan/name")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let seq = data.get("currentSeq").and_then(Value::as_i64).unwrap_or(0);
    let task_count = data
        .get("tasks")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let dep_count = data
        .get("dependencies")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let human = format!(
        "Plan Core: {name} ({plan_id})\n  currentSeq={seq}, wbsTasks={task_count}, dependencies={dep_count}"
    );
    Ok((data, human))
}

fn plan_brief(args: &PlanBriefArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_plan_id()?,
    };

    let mut params = Vec::new();
    if let Some(max_tokens) = args.max_tokens {
        if max_tokens == 0 {
            return Err(CliError::validation_failed(
                "--max-tokens must be at least 1",
            ));
        }
        params.push(format!("maxTokens={max_tokens}"));
    }
    if let Some(ref include) = args.include {
        let trimmed = include.trim();
        if !trimmed.is_empty() {
            params.push(format!("include={}", encode_query_component(trimmed)));
        }
    }

    let path = if params.is_empty() {
        format!("/api/v2/plans/{plan_id}/brief")
    } else {
        format!("/api/v2/plans/{plan_id}/brief?{}", params.join("&"))
    };

    let (client, _) = rt.authenticated_client()?;
    let data = client.get_json(&path)?;

    let name = data
        .pointer("/plan/name")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let progress = data
        .pointer("/plan/overallProgress")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let total_wbs = data
        .pointer("/plan/totalWbsTasks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let overdue = data
        .pointer("/plan/overdueCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let human = format!(
        "Plan Brief: {name} ({plan_id})\n  progress={progress:.1}%, wbsTasks={total_wbs}, overdue={overdue}"
    );
    Ok((data, human))
}

fn plan_create(args: &PlanCreateArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let name = args.name.trim();
    if name.is_empty() {
        return Err(CliError::validation_failed(
            "Plan name (--name) must not be empty",
        ));
    }
    if let Some(ref vis) = args.visibility {
        if !matches!(vis.as_str(), "workspace" | "private") {
            return Err(CliError::validation_failed(format!(
                "Unsupported visibility value: '{vis}' (allowed: workspace, private)"
            )));
        }
    }

    let today = Utc::now().format("%Y-%m-%d").to_string();
    let start_date = args
        .start_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| today.clone(), str::to_string);
    let status_date = args
        .status_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| start_date.clone(), str::to_string);

    let rt = ctx.load_runtime()?;
    let ws_id = rt.require_workspace_id()?;
    let (client, _) = rt.authenticated_client()?;

    let mut body = Map::new();
    body.insert("name".to_string(), json!(name));
    if let Some(ref vis) = args.visibility {
        body.insert("visibility".to_string(), json!(vis));
    }
    body.insert("startDate".to_string(), json!(start_date));
    body.insert("statusDate".to_string(), json!(status_date));

    let path = format!("/api/v2/workspaces/{ws_id}/plans");
    let created = client.post_json(&path, Some(&Value::Object(body)))?;
    let id = created.get("id").and_then(Value::as_str).unwrap_or("-");
    let human = format!("Plan created: {id} ({name})");
    Ok((created, human))
}

fn plan_patch(args: &PlanPatchArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_plan_id()?,
    };

    let mut body = Map::new();
    if let Some(ref name) = args.name {
        body.insert("name".to_string(), json!(name));
    }
    if let Some(ref lifecycle) = args.lifecycle {
        body.insert("lifecycle".to_string(), json!(lifecycle));
    }
    if let Some(ref visibility) = args.visibility {
        if !matches!(visibility.as_str(), "workspace" | "private") {
            return Err(CliError::validation_failed(format!(
                "Unsupported visibility value: '{visibility}' (allowed: workspace, private)"
            )));
        }
        body.insert("visibility".to_string(), json!(visibility));
    }
    if let Some(vcc) = args.viewer_can_comment {
        body.insert("viewerCanComment".to_string(), json!(vcc));
    }
    if let Some(ref status_override) = args.status_override {
        body.insert("statusOverride".to_string(), json!(status_override));
    }
    if let Some(ref start_date) = args.start_date {
        body.insert("startDate".to_string(), json!(start_date));
    }
    if let Some(ref status_date) = args.status_date {
        body.insert("statusDate".to_string(), json!(status_date));
    }
    if let Some(ref baseline_id) = args.active_baseline_id {
        body.insert("activeBaselineId".to_string(), json!(baseline_id));
    }
    if body.is_empty() {
        return Err(CliError::validation_failed(
            "Specify at least one field to update (--name, --lifecycle, --visibility, etc.)",
        ));
    }

    let (client, _) = rt.authenticated_client()?;
    let updated = client.patch_json(&format!("/api/v2/plans/{plan_id}"), &Value::Object(body))?;
    let human = format!("Plan updated: {plan_id}");
    Ok((updated, human))
}

fn plan_clone(args: &PlanCloneArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    let rt = ctx.load_runtime()?;
    let plan_id = match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_plan_id()?,
    };
    let (client, _) = rt.authenticated_client()?;

    let mut body = Map::new();
    if let Some(ref name) = args.name {
        body.insert("name".to_string(), json!(name));
    }
    if let Some(ref target_ws) = args.target_workspace_id {
        body.insert("targetWorkspaceId".to_string(), json!(target_ws));
    }
    body.insert(
        "includeFinancials".to_string(),
        json!(args.include_financials),
    );

    let cloned = client.post_json(
        &format!("/api/v2/plans/{plan_id}/clone"),
        Some(&Value::Object(body)),
    )?;
    let new_id = cloned.get("id").and_then(Value::as_str).unwrap_or("-");
    let new_name = cloned.get("name").and_then(Value::as_str).unwrap_or("-");
    let human = format!("Plan cloned: {new_id} ({new_name})");
    Ok((cloned, human))
}

fn plan_import(args: &PlanImportArgs, ctx: &CoreExecCtx<'_>) -> Result<(Value, String), CliError> {
    if args.execute && args.dry_run {
        return Err(CliError::validation_failed(
            "--dry-run and --execute cannot be used together",
        ));
    }
    let file_path = resolve_file_arg(args.file.as_ref(), args.file_flag.as_ref())?;
    let raw_text = fs::read_to_string(&file_path).map_err(|err| {
        CliError::validation_failed(format!(
            "Failed to read plan import file ({}): {err}",
            file_path.display()
        ))
    })?;
    let raw_json: Value = serde_json::from_str(&raw_text).map_err(|err| {
        CliError::validation_failed(format!("Failed to parse plan import JSON: {err}"))
    })?;

    // Strictly validate against xplanner-domain::ImportPlanInput schema
    let parsed: ImportPlanInput = serde_json::from_value(raw_json.clone()).map_err(|err| {
        CliError::validation_failed(format!(
            "ImportPlanInput schema validation failed (meta object required): {err}"
        ))
    })?;
    if !parsed.meta.is_object() {
        return Err(CliError::validation_failed(
            "The meta field in the plan import file must be a JSON object",
        ));
    }

    let rt = ctx.load_runtime()?;
    let ws_id = rt.require_workspace_id()?;

    if !args.execute {
        let plan_name = parsed
            .meta
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("(unnamed)");
        let payload = json!({
            "dryRun": true,
            "workspaceId": ws_id,
            "file": file_path.display().to_string(),
            "planId": parsed.plan_id,
            "planName": plan_name,
            "hasBody": !parsed.body.is_null(),
            "hasChrome": parsed.chrome.is_some(),
            "hasFinancial": parsed.financial.is_some(),
            "hint": "Pass --execute to commit the imported plan to the server",
        });
        let human = format!(
            "[DRY-RUN] Plan import preflight passed: {plan_name} (workspace={ws_id})\nPass --execute to commit to the server."
        );
        return Ok((payload, human));
    }

    let (client, _) = rt.authenticated_client()?;
    let path = format!("/api/v2/workspaces/{ws_id}/plans/import");
    let imported = client.post_json(&path, Some(&raw_json))?;
    let imported_id = imported
        .get("planId")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let seq = imported
        .get("currentSeq")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let human = format!("Plan imported: {imported_id} (currentSeq={seq})");
    Ok((imported, human))
}

fn plan_changes(
    args: &PlanChangesArgs,
    ctx: &CoreExecCtx<'_>,
) -> Result<(Value, String), CliError> {
    if args.since_seq < 0 {
        return Err(CliError::validation_failed(
            "--since-seq must be a non-negative integer",
        ));
    }
    let rt = ctx.load_runtime()?;
    let plan_id = match args.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => id.to_string(),
        None => rt.require_plan_id()?,
    };
    let (client, _) = rt.authenticated_client()?;
    let path = format!(
        "/api/v2/plans/{plan_id}/changes?sinceSeq={}",
        args.since_seq
    );
    let data = client.get_json(&path)?;

    let latest_seq = data.get("latestSeq").and_then(Value::as_i64).unwrap_or(0);
    let op_count = data
        .get("opLogs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let human = format!(
        "Plan Changes ({plan_id}): sinceSeq={} -> latestSeq={latest_seq} (opLogs={op_count})",
        args.since_seq
    );
    Ok((data, human))
}
