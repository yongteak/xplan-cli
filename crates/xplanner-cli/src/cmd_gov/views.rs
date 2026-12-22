//! Cross-plan global and personal view commands:
//! `my-tasks`, `home`, `portfolio`, `global {docs, files, activity}`, `profile <user-id>`.

use clap::{Args, Subcommand, ValueEnum};
use serde_json::Value;

use crate::cmd_gov::common::{
    append_query, auth_with_workspace, encode_path_segment, format_human_summary,
};
use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Canonical task status filter (`notStarted` | `inProgress` | `blocked` | `done`), with `snake_case` aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TaskStatusFilter {
    #[value(name = "notStarted", alias = "not_started")]
    NotStarted,
    #[value(name = "inProgress", alias = "in_progress")]
    InProgress,
    Blocked,
    Done,
}

impl TaskStatusFilter {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "notStarted",
            Self::InProgress => "inProgress",
            Self::Blocked => "blocked",
            Self::Done => "done",
        }
    }
}

/// Arguments for `xplan my-tasks` (`GET /api/v2/workspaces/{ws}/tasks`).
#[derive(Debug, Clone, Args)]
pub(crate) struct MyTasksArgs {
    /// Filter by assignee (user ID or name)
    #[arg(long)]
    pub(crate) assignee: Option<String>,
    /// Filter by task status (`notStarted` | `inProgress` | `blocked` | `done`)
    #[arg(long, value_enum)]
    pub(crate) status: Option<TaskStatusFilter>,
    /// Filter by plan ID
    #[arg(long)]
    pub(crate) plan_id: Option<String>,
    /// Search query
    #[arg(long = "query", alias = "q")]
    pub(crate) query: Option<String>,
    /// Maximum number of items to return
    #[arg(long)]
    pub(crate) limit: Option<u32>,
    /// Pagination offset
    #[arg(long)]
    pub(crate) offset: Option<u32>,
}

/// Arguments for `xplan home` (`GET /api/v2/workspaces/{ws}/home`).
#[derive(Debug, Clone, Args)]
pub(crate) struct HomeArgs {
    /// Filter by plan ID
    #[arg(long)]
    pub(crate) plan_id: Option<String>,
    /// Search query
    #[arg(long = "query", alias = "q")]
    pub(crate) query: Option<String>,
    /// Maximum number of items to return
    #[arg(long)]
    pub(crate) limit: Option<u32>,
    /// Pagination offset
    #[arg(long)]
    pub(crate) offset: Option<u32>,
}

/// Common filter arguments for `xplan global {docs, files, activity}`.
#[derive(Debug, Clone, Args)]
pub(crate) struct GlobalFilterArgs {
    /// Filter by plan ID
    #[arg(long)]
    pub(crate) plan_id: Option<String>,
    /// Search query
    #[arg(long = "query", alias = "q")]
    pub(crate) query: Option<String>,
    /// Maximum number of items to return
    #[arg(long)]
    pub(crate) limit: Option<u32>,
    /// Pagination offset
    #[arg(long)]
    pub(crate) offset: Option<u32>,
}

/// Subcommands for `xplan global`.
#[derive(Debug, Subcommand)]
pub(crate) enum GlobalAction {
    /// List workspace-wide documents (`GET /api/v2/workspaces/{ws}/docs`)
    Docs(GlobalFilterArgs),
    /// List workspace-wide attachments (`GET /api/v2/workspaces/{ws}/files`)
    Files(GlobalFilterArgs),
    /// List workspace-wide activity history (`GET /api/v2/workspaces/{ws}/activity`)
    Activity(GlobalFilterArgs),
}

/// Arguments for `xplan profile <user-id>`.
#[derive(Debug, Clone, Args)]
pub(crate) struct ProfileArgs {
    /// Workspace member user ID to inspect
    pub(crate) user_id: String,
}

pub(crate) fn execute_my_tasks(
    args: &MyTasksArgs,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let (client, ws_id) = auth_with_workspace(runtime)?;
    let ws_seg = encode_path_segment(&ws_id)?;
    let path = append_query(
        &format!("/api/v2/workspaces/{ws_seg}/tasks"),
        &[
            ("assignee", args.assignee.clone()),
            ("status", args.status.map(|s| s.as_str().to_string())),
            ("planId", args.plan_id.clone()),
            ("q", args.query.clone()),
            ("limit", args.limit.map(|v| v.to_string())),
            ("offset", args.offset.map(|v| v.to_string())),
        ],
    );
    let resp = client.get_json(&path)?;
    let human = format_human_summary("My tasks", &resp);
    Ok((resp, human))
}

pub(crate) fn execute_home(
    args: &HomeArgs,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let (client, ws_id) = auth_with_workspace(runtime)?;
    let ws_seg = encode_path_segment(&ws_id)?;
    let path = append_query(
        &format!("/api/v2/workspaces/{ws_seg}/home"),
        &[
            ("planId", args.plan_id.clone()),
            ("q", args.query.clone()),
            ("limit", args.limit.map(|v| v.to_string())),
            ("offset", args.offset.map(|v| v.to_string())),
        ],
    );
    let resp = client.get_json(&path)?;
    let human = format_human_summary("Workspace home summary", &resp);
    Ok((resp, human))
}

pub(crate) fn execute_portfolio(runtime: &ClientRuntime<'_>) -> Result<(Value, String), CliError> {
    let (client, ws_id) = auth_with_workspace(runtime)?;
    let ws_seg = encode_path_segment(&ws_id)?;
    let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/portfolio"))?;
    let human = format_human_summary("Workspace portfolio", &resp);
    Ok((resp, human))
}

pub(crate) fn execute_global(
    action: &GlobalAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let (client, ws_id) = auth_with_workspace(runtime)?;
    let ws_seg = encode_path_segment(&ws_id)?;
    let (endpoint, title, args) = match action {
        GlobalAction::Docs(a) => ("docs", "Global documents", a),
        GlobalAction::Files(a) => ("files", "Global attachments", a),
        GlobalAction::Activity(a) => ("activity", "Global activity log", a),
    };
    let path = append_query(
        &format!("/api/v2/workspaces/{ws_seg}/{endpoint}"),
        &[
            ("planId", args.plan_id.clone()),
            ("q", args.query.clone()),
            ("limit", args.limit.map(|v| v.to_string())),
            ("offset", args.offset.map(|v| v.to_string())),
        ],
    );
    let resp = client.get_json(&path)?;
    let human = format_human_summary(title, &resp);
    Ok((resp, human))
}

pub(crate) fn execute_profile(
    args: &ProfileArgs,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let (client, ws_id) = auth_with_workspace(runtime)?;
    let ws_seg = encode_path_segment(&ws_id)?;
    let uid_seg = encode_path_segment(&args.user_id)?;
    let resp = client.get_json(&format!(
        "/api/v2/workspaces/{ws_seg}/members/{uid_seg}/profile"
    ))?;
    let human = format_human_summary("Member profile", &resp);
    Ok((resp, human))
}
