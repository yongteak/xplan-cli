//! Personal notification inbox commands (`BL-NOTIF-001`~`010`):
//! `workspace notifications {ls, read, read-all, archive, prefs}`.
//!
//! Notifications are per-recipient, so every call is scoped to the authenticated user;
//! no workspace or plan context is required.

use std::fmt::Write;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};

use crate::cmd_gov::common::{append_query, encode_path_segment};
use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Notification category accepted by the API (`0003_notifications.sql` CHECK constraint).
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum NotificationCategoryArg {
    Delay,
    Progress,
    Mention,
    Assignment,
    Gate,
    Invite,
    System,
}

impl NotificationCategoryArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Delay => "delay",
            Self::Progress => "progress",
            Self::Mention => "mention",
            Self::Assignment => "assignment",
            Self::Gate => "gate",
            Self::Invite => "invite",
            Self::System => "system",
        }
    }
}

/// Arguments for `xplan workspace notifications ls` (`GET /api/v2/notifications`).
#[derive(Debug, Clone, Args)]
pub(crate) struct NotificationListArgs {
    /// Filter by category
    #[arg(long, value_enum)]
    pub(crate) category: Option<NotificationCategoryArg>,
    /// Show only unread notifications
    #[arg(long, default_value_t = false)]
    pub(crate) unread: bool,
    /// Filter by workspace ID
    #[arg(long)]
    pub(crate) workspace_id: Option<String>,
    /// Maximum number of items per page (1 to 100, default 30)
    #[arg(long)]
    pub(crate) limit: Option<u32>,
    /// Cursor from the previous page (`nextCursor`) to fetch older notifications
    #[arg(long)]
    pub(crate) before: Option<String>,
}

/// Arguments for `xplan workspace notifications read-all`.
#[derive(Debug, Clone, Args)]
pub(crate) struct NotificationReadAllArgs {
    /// Limit to one category
    #[arg(long, value_enum)]
    pub(crate) category: Option<NotificationCategoryArg>,
    /// Limit to one workspace ID
    #[arg(long)]
    pub(crate) workspace_id: Option<String>,
}

/// Arguments for `xplan workspace notifications prefs set`.
#[derive(Debug, Clone, Args)]
pub(crate) struct NotificationPrefsSetArgs {
    /// Category to configure
    #[arg(long, value_enum)]
    pub(crate) category: NotificationCategoryArg,
    /// `true` to receive, `false` to mute
    #[arg(long, action = clap::ArgAction::Set)]
    pub(crate) enabled: bool,
    /// Workspace ID, or `*` (default) for all workspaces
    #[arg(long, default_value = "*")]
    pub(crate) workspace_id: String,
}

/// Subcommands for `xplan workspace notifications prefs`.
#[derive(Debug, Subcommand)]
pub(crate) enum NotificationPrefsAction {
    /// List saved preferences (`GET /api/v2/notifications/preferences`); categories without a row are enabled
    Ls,
    /// Mute or unmute one category (`PUT /api/v2/notifications/preferences`)
    Set(NotificationPrefsSetArgs),
}

/// Subcommands for `xplan workspace notifications`.
#[derive(Debug, Subcommand)]
pub(crate) enum NotificationsAction {
    /// List my notifications with unread count and pagination cursor (`GET /api/v2/notifications`)
    Ls(NotificationListArgs),
    /// Mark one notification as read (`POST /api/v2/notifications/{id}/read`)
    Read {
        /// Notification ID
        id: String,
    },
    /// Mark notifications as read, optionally by category or workspace (`POST /api/v2/notifications/read-all`)
    ReadAll(NotificationReadAllArgs),
    /// Archive (hide) one notification (`POST /api/v2/notifications/{id}/archive`)
    Archive {
        /// Notification ID
        id: String,
    },
    /// Manage in-app notification preferences
    Prefs {
        #[command(subcommand)]
        action: NotificationPrefsAction,
    },
}

fn human_list(resp: &Value) -> String {
    let items = resp
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let unread = resp.get("unreadCount").and_then(Value::as_u64).unwrap_or(0);
    let mut out = format!("Notifications ({} shown, {unread} unread)", items.len());
    for item in items.iter().take(30) {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("-");
        let category = item.get("category").and_then(Value::as_str).unwrap_or("-");
        let event = item.get("eventType").and_then(Value::as_str).unwrap_or("-");
        let mark = if item.get("readAt").is_some_and(Value::is_null) {
            "*"
        } else {
            " "
        };
        let _ = write!(out, "\n{mark} {id}  {category}  {event}");
    }
    if let Some(cursor) = resp.get("nextCursor").and_then(Value::as_str) {
        let _ = write!(out, "\nnext: --before '{cursor}'");
    }
    out
}

pub(crate) fn execute_notifications(
    action: &NotificationsAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    let (client, _) = runtime.authenticated_client()?;
    match action {
        NotificationsAction::Ls(args) => {
            let path = append_query(
                "/api/v2/notifications",
                &[
                    ("category", args.category.map(|c| c.as_str().to_string())),
                    ("unreadOnly", args.unread.then(|| "true".to_string())),
                    ("workspaceId", args.workspace_id.clone()),
                    ("limit", args.limit.map(|v| v.to_string())),
                    ("before", args.before.clone()),
                ],
            );
            let resp = client.get_json(&path)?;
            let human = human_list(&resp);
            Ok((resp, human))
        }
        NotificationsAction::Read { id } => {
            let seg = encode_path_segment(id)?;
            let resp = client.post_json(&format!("/api/v2/notifications/{seg}/read"), None)?;
            let unread = resp.get("unreadCount").and_then(Value::as_u64).unwrap_or(0);
            Ok((resp, format!("Marked as read ({unread} unread left)")))
        }
        NotificationsAction::ReadAll(args) => {
            let body = json!({
                "category": args.category.map(NotificationCategoryArg::as_str),
                "workspaceId": args.workspace_id,
            });
            let resp = client.post_json("/api/v2/notifications/read-all", Some(&body))?;
            let updated = resp
                .get("updatedCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Ok((resp, format!("Marked {updated} notifications as read")))
        }
        NotificationsAction::Archive { id } => {
            let seg = encode_path_segment(id)?;
            let resp = client.post_json(&format!("/api/v2/notifications/{seg}/archive"), None)?;
            Ok((resp, "Archived".to_string()))
        }
        NotificationsAction::Prefs { action } => match action {
            NotificationPrefsAction::Ls => {
                let resp = client.get_json("/api/v2/notifications/preferences")?;
                let count = resp
                    .get("items")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                Ok((resp, format!("Notification preferences ({count} saved)")))
            }
            NotificationPrefsAction::Set(args) => {
                let body = json!({
                    "items": [{
                        "workspaceId": args.workspace_id,
                        "category": args.category.as_str(),
                        "inAppEnabled": args.enabled,
                    }]
                });
                let resp = client.put_json("/api/v2/notifications/preferences", &body)?;
                let state = if args.enabled { "enabled" } else { "muted" };
                Ok((
                    resp,
                    format!(
                        "{} notifications {state} for workspace {}",
                        args.category.as_str(),
                        args.workspace_id
                    ),
                ))
            }
        },
    }
}
