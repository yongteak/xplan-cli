//! Access control and administration commands: `member`, `invite`, `share`, `audit`.

use std::fs;
use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_gov::common::{
    append_query, auth_with_plan, auth_with_workspace, encode_path_segment, ensure_non_empty_patch,
    format_human_summary, guard_destructive, normalize_batch_array, parse_inline_json,
    read_json_input,
};
use crate::http_client::ClientRuntime;
use crate::protocol::{env_var_with_fallback, CliError};

/// Target scope for member and share operations (`workspace` | `plan`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TargetScope {
    Workspace,
    Plan,
}

/// Subcommands for `xplan member`.
#[derive(Debug, Subcommand)]
pub(crate) enum MemberAction {
    /// List workspace or plan members
    Ls {
        /// Query scope (`workspace` or `plan`, default `workspace`)
        #[arg(long, value_enum, default_value_t = TargetScope::Workspace)]
        scope: TargetScope,
    },
    /// Update member role, status, or plan-level capabilities
    Patch {
        /// Target user ID
        user_id: String,
        /// Target scope (`workspace` or `plan`, default `workspace`)
        #[arg(long, value_enum, default_value_t = TargetScope::Workspace)]
        scope: TargetScope,
        /// Role (`guest` | `viewer` | `contributor` | `editor` | `admin` | `owner`)
        #[arg(long, value_parser = ["guest", "viewer", "contributor", "editor", "admin", "owner"])]
        role: Option<String>,
        /// Workspace member status (`active` | `suspended`)
        #[arg(long, value_parser = ["active", "suspended"])]
        status: Option<String>,
        /// [Plan scope] S4 finance view capability (`cost.view`)
        #[arg(long)]
        cap_cost_view: Option<bool>,
        /// [Plan scope] Baseline management capability (`baseline.manage`)
        #[arg(long)]
        cap_baseline_manage: Option<bool>,
        /// [Plan scope] Export capability (`export`)
        #[arg(long)]
        cap_export: Option<bool>,
        /// [Plan scope] External share creation capability (`share.create`)
        #[arg(long)]
        cap_share_create: Option<bool>,
    },
    /// Remove a member from a workspace or plan
    Rm {
        /// Target user ID
        user_id: String,
        /// Target scope (`workspace` or `plan`, default `workspace`)
        #[arg(long, value_enum, default_value_t = TargetScope::Workspace)]
        scope: TargetScope,
        /// Skip removal confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Inspect removal impact for a member (`GET /api/v2/workspaces/{ws}/members/{user_id}/impact`)
    Impact {
        /// Target user ID
        user_id: String,
    },
    /// Transfer workspace or plan ownership (requires T3 reauth token and `--yes`)
    TransferOwnership {
        /// New owner user ID
        target_user_id: String,
        /// T3 reauthentication token issued by `xplan auth reauth`
        #[arg(long, env = "XPLAN_REAUTH_TOKEN")]
        reauth_token: Option<String>,
        /// Target scope (`workspace` or `plan`, default `workspace`)
        #[arg(long, value_enum, default_value_t = TargetScope::Workspace)]
        scope: TargetScope,
        /// Skip transfer confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Grant emergency temporary break-glass access to a private plan (`POST /api/v2/plans/{plan}/break-glass`)
    BreakGlass {
        /// Reason for emergency access (recorded in audit log)
        #[arg(long)]
        reason: String,
        /// Temporary access duration in hours
        #[arg(long)]
        duration_hours: Option<u32>,
    },
}

/// Subcommands for `xplan invite link`.
#[derive(Debug, Subcommand)]
pub(crate) enum InviteLinkAction {
    /// View workspace public invite link (`GET /api/v2/workspaces/{ws}/invite-link`)
    Ls,
    /// Enable and configure workspace public invite link (`PUT /api/v2/workspaces/{ws}/invite-link`)
    Create {
        /// Default role granted (`viewer` | `editor`)
        #[arg(long, value_parser = ["viewer", "editor"])]
        default_role: Option<String>,
        /// Require admin approval (`true` | `false`)
        #[arg(long)]
        require_approval: Option<bool>,
        /// Allowed email domains (repeatable)
        #[arg(long = "allowed-domain")]
        allowed_domains: Vec<String>,
        /// Maximum number of uses
        #[arg(long)]
        max_uses: Option<i64>,
    },
    /// Rotate workspace public invite link token immediately (`POST /api/v2/workspaces/{ws}/invite-link/rotate`)
    Rotate,
    /// Disable workspace public invite link (`PUT /api/v2/workspaces/{ws}/invite-link` `enabled=false`)
    Revoke {
        /// Skip revocation confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan invite requests`.
#[derive(Debug, Subcommand)]
pub(crate) enum InviteRequestAction {
    /// List workspace access requests (`GET /api/v2/workspaces/{ws}/access-requests`)
    Ls,
    /// Approve an access request (`POST /api/v2/workspaces/{ws}/access-requests/{id}/approve`)
    Approve {
        /// Access request ID
        id: String,
        /// Role to assign on approval (`guest` | `viewer` | `editor` | `admin`)
        #[arg(long, value_parser = ["guest", "viewer", "editor", "admin"])]
        role: Option<String>,
    },
    /// Reject an access request (`POST /api/v2/workspaces/{ws}/access-requests/{id}/reject`)
    Reject {
        /// Access request ID
        id: String,
        /// Rejection reason
        #[arg(long)]
        reason: Option<String>,
        /// Block future re-requests
        #[arg(long, default_value_t = false)]
        block: bool,
        /// Block scope (`email` | `domain` | `user`)
        #[arg(long, value_parser = ["email", "domain", "user"])]
        block_scope: Option<String>,
    },
}

/// Subcommands for `xplan invite`.
#[derive(Debug, Subcommand)]
pub(crate) enum InviteAction {
    /// List direct invitations (`GET /api/v2/workspaces/{ws}/invites`)
    Ls {
        /// Filter by plan ID
        #[arg(long)]
        plan_id: Option<String>,
        /// Filter by status (`pending` | `accepted` | `declined` | `revoked` | `expired` | `requested` | `approved` | `rejected`)
        #[arg(long, value_parser = ["pending", "accepted", "declined", "revoked", "expired", "requested", "approved", "rejected"])]
        status: Option<String>,
    },
    /// Create direct invitations (`POST /api/v2/workspaces/{ws}/invites`)
    Create {
        /// Target email address (single-invite mode)
        #[arg(long)]
        email: Option<String>,
        /// Role to assign (single-invite mode: `guest` | `viewer` | `contributor` | `editor` | `admin` | `owner`)
        #[arg(long, value_parser = ["guest", "viewer", "contributor", "editor", "admin", "owner"])]
        role: Option<String>,
        /// Plan ID (creates a plan invitation when specified)
        #[arg(long)]
        plan_id: Option<String>,
        /// Member type (`member` | `guest`)
        #[arg(long, value_parser = ["member", "guest"])]
        member_type: Option<String>,
        /// Grant S4 finance view capability
        #[arg(long, default_value_t = false)]
        cap_cost_view: bool,
        /// Grant external share creation capability
        #[arg(long, default_value_t = false)]
        cap_share_create: bool,
        /// Grant export capability
        #[arg(long, default_value_t = false)]
        cap_export: bool,
        /// Grant baseline management capability
        #[arg(long, default_value_t = false)]
        cap_baseline_manage: bool,
        /// Expiration in days
        #[arg(long)]
        expires_in_days: Option<u32>,
        /// Bulk invite JSON file path (`{"invites": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Bulk invite inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// Update permissions on a pending invitation (`PATCH /api/v2/invites/{id}`)
    Patch {
        /// Invitation ID
        id: String,
        /// Role (`guest` | `viewer` | `contributor` | `editor` | `admin` | `owner`)
        #[arg(long, value_parser = ["guest", "viewer", "contributor", "editor", "admin", "owner"])]
        role: Option<String>,
        /// Member type (`member` | `guest`)
        #[arg(long, value_parser = ["member", "guest"])]
        member_type: Option<String>,
        /// S4 finance view capability
        #[arg(long)]
        cap_cost_view: Option<bool>,
        /// External share creation capability
        #[arg(long)]
        cap_share_create: Option<bool>,
        /// Export capability
        #[arg(long)]
        cap_export: Option<bool>,
        /// Baseline management capability
        #[arg(long)]
        cap_baseline_manage: Option<bool>,
    },
    /// Revoke an invitation (`DELETE /api/v2/invites/{id}`)
    Revoke {
        /// Invitation ID
        id: String,
        /// Skip revocation confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Resend an invitation and reissue its token (`POST /api/v2/invites/{id}/resend`)
    Resend {
        /// Invitation ID
        id: String,
    },
    /// Manage workspace public invite link
    Link {
        #[command(subcommand)]
        action: InviteLinkAction,
    },
    /// Manage workspace access requests
    Requests {
        #[command(subcommand)]
        action: InviteRequestAction,
    },
}

/// Subcommands for `xplan share`.
#[derive(Debug, Subcommand)]
pub(crate) enum ShareAction {
    /// List external share links (plan or workspace scope)
    Ls {
        /// Query scope (`plan` or `workspace`; auto-selected from `--plan` when omitted)
        #[arg(long, value_enum)]
        scope: Option<TargetScope>,
    },
    /// Create a plan external share link (`POST /api/v2/plans/{plan}/shares`)
    Create {
        /// Share link label
        #[arg(long, default_value = "")]
        label: String,
        /// Share mode (`live` | `snapshot`)
        #[arg(long, value_parser = ["live", "snapshot"])]
        mode: Option<String>,
        /// Access mode (`link` | `password` | `workspace`)
        #[arg(long, value_parser = ["link", "password", "workspace"])]
        access_mode: Option<String>,
        /// Password for password-protected shares
        #[arg(long)]
        password: Option<String>,
        /// Permissions JSON object
        #[arg(long)]
        permissions: Option<String>,
        /// Allowed screen keys to expose (repeatable)
        #[arg(long = "screen")]
        screens: Vec<String>,
        /// Expiration timestamp (UTC RFC3339)
        #[arg(long)]
        expires_at: Option<String>,
        /// Maximum view count
        #[arg(long)]
        max_views: Option<i64>,
        /// Include workspace shortcut
        #[arg(long, default_value_t = false)]
        include_ws_shortcut: bool,
    },
    /// Update an external share link (`PATCH /api/v2/shares/{id}`)
    Patch {
        /// Share link ID
        id: String,
        /// Label
        #[arg(long)]
        label: Option<String>,
        /// Paused state (`true` | `false`)
        #[arg(long)]
        paused: Option<bool>,
        /// Expiration timestamp (UTC RFC3339)
        #[arg(long)]
        expires_at: Option<String>,
        /// Clear expiration timestamp (never expires)
        #[arg(long, default_value_t = false)]
        clear_expires_at: bool,
        /// Maximum view count
        #[arg(long)]
        max_views: Option<i64>,
        /// Clear maximum view count limit
        #[arg(long, default_value_t = false)]
        clear_max_views: bool,
    },
    /// Rotate an external share link token immediately (`POST /api/v2/shares/{id}/rotate`)
    Rotate {
        /// Share link ID
        id: String,
    },
    /// Permanently revoke an external share link (`DELETE /api/v2/shares/{id}`)
    Revoke {
        /// Share link ID
        id: String,
        /// Skip revocation confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Pause all external share links in the workspace (`POST /api/v2/workspaces/{ws}/shares/bulk-pause`)
    BulkPause,
    /// Transfer external share ownership (`PATCH /api/v2/shares/{id}` `ownerUserId`)
    Transfer {
        /// Share link ID
        id: String,
        /// New owner user ID (active workspace member)
        #[arg(long)]
        owner_user_id: String,
    },
}

/// Subcommands for `xplan audit`.
#[derive(Debug, Subcommand)]
pub(crate) enum AuditAction {
    /// Query workspace audit logs or export as CSV (`GET /api/v2/workspaces/{ws}/audit-logs`)
    Ls {
        /// Filter by action (e.g., `share.created`, `member.removed`)
        #[arg(long)]
        action: Option<String>,
        /// Filter by actor user ID
        #[arg(long)]
        actor_id: Option<String>,
        /// Filter by target type
        #[arg(long)]
        target_type: Option<String>,
        /// Start timestamp filter (UTC RFC3339)
        #[arg(long)]
        from: Option<String>,
        /// End timestamp filter (UTC RFC3339)
        #[arg(long)]
        to: Option<String>,
        /// Maximum number of items to return
        #[arg(long)]
        limit: Option<u32>,
        /// Pagination offset
        #[arg(long)]
        offset: Option<u32>,
        /// Fetch as server CSV export stream (`format=csv`)
        #[arg(long, default_value_t = false)]
        csv: bool,
        /// Output file path for `--csv` export
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_member(
    action: &MemberAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        MemberAction::Ls { scope } => match scope {
            TargetScope::Workspace => {
                let (client, ws_id) = auth_with_workspace(runtime)?;
                let ws_seg = encode_path_segment(&ws_id)?;
                let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/members"))?;
                let human = format_human_summary("Workspace members", &resp);
                Ok((resp, human))
            }
            TargetScope::Plan => {
                let (client, plan_id) = auth_with_plan(runtime)?;
                let plan_seg = encode_path_segment(&plan_id)?;
                let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/members"))?;
                let human = format_human_summary("Plan members", &resp);
                Ok((resp, human))
            }
        },
        MemberAction::Patch {
            user_id,
            scope,
            role,
            status,
            cap_cost_view,
            cap_baseline_manage,
            cap_export,
            cap_share_create,
        } => {
            let uid_seg = encode_path_segment(user_id)?;
            match scope {
                TargetScope::Workspace => {
                    let (client, ws_id) = auth_with_workspace(runtime)?;
                    let ws_seg = encode_path_segment(&ws_id)?;
                    let mut body = Map::new();
                    if let Some(v) = role {
                        body.insert("role".to_string(), json!(v));
                    }
                    if let Some(v) = status {
                        body.insert("status".to_string(), json!(v));
                    }
                    ensure_non_empty_patch(&body, "member patch")?;
                    let resp = client.patch_json(
                        &format!("/api/v2/workspaces/{ws_seg}/members/{uid_seg}"),
                        &Value::Object(body),
                    )?;
                    let human = format_human_summary("Workspace member updated", &resp);
                    Ok((resp, human))
                }
                TargetScope::Plan => {
                    let (client, plan_id) = auth_with_plan(runtime)?;
                    let plan_seg = encode_path_segment(&plan_id)?;
                    let mut body = Map::new();
                    if let Some(v) = role {
                        body.insert("role".to_string(), json!(v));
                    }
                    if let Some(v) = cap_cost_view {
                        body.insert("capCostView".to_string(), json!(v));
                    }
                    if let Some(v) = cap_baseline_manage {
                        body.insert("capBaselineApprove".to_string(), json!(v));
                    }
                    if let Some(v) = cap_export {
                        body.insert("capExport".to_string(), json!(v));
                    }
                    if let Some(v) = cap_share_create {
                        body.insert("capShareCreate".to_string(), json!(v));
                    }
                    ensure_non_empty_patch(&body, "member patch --scope plan")?;
                    let resp = client.patch_json(
                        &format!("/api/v2/plans/{plan_seg}/members/{uid_seg}"),
                        &Value::Object(body),
                    )?;
                    let human = format_human_summary("Plan member permissions updated", &resp);
                    Ok((resp, human))
                }
            }
        }
        MemberAction::Rm {
            user_id,
            scope,
            yes,
        } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("member rm {user_id}"),
                &format!("Confirm removal with: xplan member rm {user_id} --yes"),
            )?;
            let uid_seg = encode_path_segment(user_id)?;
            match scope {
                TargetScope::Workspace => {
                    let (client, ws_id) = auth_with_workspace(runtime)?;
                    let ws_seg = encode_path_segment(&ws_id)?;
                    let resp = client
                        .delete_json(&format!("/api/v2/workspaces/{ws_seg}/members/{uid_seg}"))?;
                    let human = format_human_summary("Workspace member removed", &resp);
                    Ok((resp, human))
                }
                TargetScope::Plan => {
                    let (client, plan_id) = auth_with_plan(runtime)?;
                    let plan_seg = encode_path_segment(&plan_id)?;
                    let resp = client
                        .delete_json(&format!("/api/v2/plans/{plan_seg}/members/{uid_seg}"))?;
                    let human = format_human_summary("Plan member removed", &resp);
                    Ok((resp, human))
                }
            }
        }
        MemberAction::Impact { user_id } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let uid_seg = encode_path_segment(user_id)?;
            let resp = client.get_json(&format!(
                "/api/v2/workspaces/{ws_seg}/members/{uid_seg}/impact"
            ))?;
            let human = format_human_summary("Member removal impact", &resp);
            Ok((resp, human))
        }
        MemberAction::TransferOwnership {
            target_user_id,
            reauth_token,
            scope,
            yes,
        } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("member transfer-ownership {target_user_id}"),
                &format!(
                    "Confirm ownership transfer with: xplan member transfer-ownership {target_user_id} --reauth-token <TOKEN> --yes"
                ),
            )?;
            let env_reauth = env_var_with_fallback("XPLAN_REAUTH_TOKEN", "XPLANNER_REAUTH_TOKEN");
            let resolved_reauth = reauth_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    env_reauth
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| {
                    CliError::validation_failed(
                        "--reauth-token or the XPLAN_REAUTH_TOKEN environment variable is required",
                    )
                    .with_hint("Run `xplan auth reauth` to obtain a short-lived T3 reauth token")
                })?;
            let body = json!({
                "targetUserId": target_user_id,
                "reauthToken": resolved_reauth,
            });
            match scope {
                TargetScope::Workspace => {
                    let (client, ws_id) = auth_with_workspace(runtime)?;
                    let ws_seg = encode_path_segment(&ws_id)?;
                    let resp = client.post_json(
                        &format!("/api/v2/workspaces/{ws_seg}/transfer-ownership"),
                        Some(&body),
                    )?;
                    let human = format_human_summary("Workspace ownership transferred", &resp);
                    Ok((resp, human))
                }
                TargetScope::Plan => {
                    let (client, plan_id) = auth_with_plan(runtime)?;
                    let plan_seg = encode_path_segment(&plan_id)?;
                    let resp = client.post_json(
                        &format!("/api/v2/plans/{plan_seg}/transfer-ownership"),
                        Some(&body),
                    )?;
                    let human = format_human_summary("Plan ownership transferred", &resp);
                    Ok((resp, human))
                }
            }
        }
        MemberAction::BreakGlass {
            reason,
            duration_hours,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("reason".to_string(), json!(reason));
            if let Some(hours) = duration_hours {
                body.insert("durationHours".to_string(), json!(hours));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/break-glass"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Break-glass access granted", &resp);
            Ok((resp, human))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_invite(
    action: &InviteAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        InviteAction::Ls { plan_id, status } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let path = append_query(
                &format!("/api/v2/workspaces/{ws_seg}/invites"),
                &[("planId", plan_id.clone()), ("status", status.clone())],
            );
            let resp = client.get_json(&path)?;
            let human = format_human_summary("Invitations", &resp);
            Ok((resp, human))
        }
        InviteAction::Create {
            email,
            role,
            plan_id,
            member_type,
            cap_cost_view,
            cap_share_create,
            cap_export,
            cap_baseline_manage,
            expires_in_days,
            file,
            data,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let body = if file.is_some() || data.is_some() {
                let raw = read_json_input(file.as_deref(), data.as_deref(), "invite create")?;
                normalize_batch_array(raw, "invites", "invite create")?
            } else {
                let target_email = email
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CliError::validation_failed(
                            "invite create: either --email or --file/--data is required",
                        )
                    })?;
                let target_role = role
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CliError::validation_failed(
                            "invite create: --role is required for single-invite mode",
                        )
                    })?;
                let mut item = Map::new();
                item.insert("email".to_string(), json!(target_email));
                item.insert("role".to_string(), json!(target_role));
                if let Some(v) = plan_id {
                    item.insert("planId".to_string(), json!(v));
                }
                if let Some(v) = member_type {
                    item.insert("memberType".to_string(), json!(v));
                }
                item.insert("capCostView".to_string(), json!(cap_cost_view));
                item.insert("capShareCreate".to_string(), json!(cap_share_create));
                item.insert("capExport".to_string(), json!(cap_export));
                item.insert("capBaselineManage".to_string(), json!(cap_baseline_manage));
                if let Some(days) = expires_in_days {
                    item.insert("expiresInDays".to_string(), json!(days));
                }
                json!({ "invites": [Value::Object(item)] })
            };
            let resp =
                client.post_json(&format!("/api/v2/workspaces/{ws_seg}/invites"), Some(&body))?;
            let human = format_human_summary("Invitation created", &resp);
            Ok((resp, human))
        }
        InviteAction::Patch {
            id,
            role,
            member_type,
            cap_cost_view,
            cap_share_create,
            cap_export,
            cap_baseline_manage,
        } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = role {
                body.insert("role".to_string(), json!(v));
            }
            if let Some(v) = member_type {
                body.insert("memberType".to_string(), json!(v));
            }
            if let Some(v) = cap_cost_view {
                body.insert("capCostView".to_string(), json!(v));
            }
            if let Some(v) = cap_share_create {
                body.insert("capShareCreate".to_string(), json!(v));
            }
            if let Some(v) = cap_export {
                body.insert("capExport".to_string(), json!(v));
            }
            if let Some(v) = cap_baseline_manage {
                body.insert("capBaselineManage".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "invite patch")?;
            let resp =
                client.patch_json(&format!("/api/v2/invites/{id_seg}"), &Value::Object(body))?;
            let human = format_human_summary("Invitation updated", &resp);
            Ok((resp, human))
        }
        InviteAction::Revoke { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("invite revoke {id}"),
                &format!("Confirm revocation with: xplan invite revoke {id} --yes"),
            )?;
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!("/api/v2/invites/{id_seg}"))?;
            let human = format_human_summary("Invitation revoked", &resp);
            Ok((resp, human))
        }
        InviteAction::Resend { id } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.post_json(&format!("/api/v2/invites/{id_seg}/resend"), None)?;
            let human = format_human_summary("Invitation resent", &resp);
            Ok((resp, human))
        }
        InviteAction::Link { action } => execute_invite_link(action, runtime),
        InviteAction::Requests { action } => execute_invite_requests(action, runtime),
    }
}

fn execute_invite_link(
    action: &InviteLinkAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        InviteLinkAction::Ls => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/invite-link"))?;
            let human = format_human_summary("Public invite link", &resp);
            Ok((resp, human))
        }
        InviteLinkAction::Create {
            default_role,
            require_approval,
            allowed_domains,
            max_uses,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let mut body = Map::new();
            body.insert("enabled".to_string(), json!(true));
            if let Some(v) = default_role {
                body.insert("defaultRole".to_string(), json!(v));
            }
            if let Some(v) = require_approval {
                body.insert("requireApproval".to_string(), json!(v));
            }
            if !allowed_domains.is_empty() {
                body.insert("allowedDomains".to_string(), json!(allowed_domains));
            }
            if let Some(v) = max_uses {
                body.insert("maxUses".to_string(), json!(v));
            }
            let resp = client.put_json(
                &format!("/api/v2/workspaces/{ws_seg}/invite-link"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Public invite link enabled", &resp);
            Ok((resp, human))
        }
        InviteLinkAction::Rotate => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/invite-link/rotate"),
                None,
            )?;
            let human = format_human_summary("Public invite link token rotated", &resp);
            Ok((resp, human))
        }
        InviteLinkAction::Revoke { yes } => {
            guard_destructive(
                runtime,
                *yes,
                "invite link revoke",
                "Confirm disabling the public invite link with: xplan invite link revoke --yes",
            )?;
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let body = json!({ "enabled": false });
            let resp =
                client.put_json(&format!("/api/v2/workspaces/{ws_seg}/invite-link"), &body)?;
            let human = format_human_summary("Public invite link disabled", &resp);
            Ok((resp, human))
        }
    }
}

fn execute_invite_requests(
    action: &InviteRequestAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        InviteRequestAction::Ls => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/access-requests"))?;
            let human = format_human_summary("Access requests", &resp);
            Ok((resp, human))
        }
        InviteRequestAction::Approve { id, role } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = role {
                body.insert("role".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/access-requests/{id_seg}/approve"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Access request approved", &resp);
            Ok((resp, human))
        }
        InviteRequestAction::Reject {
            id,
            reason,
            block,
            block_scope,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = reason {
                body.insert("reason".to_string(), json!(v));
            }
            body.insert("block".to_string(), json!(block));
            if let Some(v) = block_scope {
                body.insert("blockScope".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/access-requests/{id_seg}/reject"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Access request rejected", &resp);
            Ok((resp, human))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_share(
    action: &ShareAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        ShareAction::Ls { scope } => {
            let resolved_scope = match scope {
                Some(s) => *s,
                None => {
                    if runtime.resolve_plan_id().is_some() {
                        TargetScope::Plan
                    } else {
                        TargetScope::Workspace
                    }
                }
            };
            match resolved_scope {
                TargetScope::Plan => {
                    let (client, plan_id) = auth_with_plan(runtime)?;
                    let plan_seg = encode_path_segment(&plan_id)?;
                    let resp = client.get_json(&format!("/api/v2/plans/{plan_seg}/shares"))?;
                    let human = format_human_summary("Plan external shares", &resp);
                    Ok((resp, human))
                }
                TargetScope::Workspace => {
                    let (client, ws_id) = auth_with_workspace(runtime)?;
                    let ws_seg = encode_path_segment(&ws_id)?;
                    let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/shares"))?;
                    let human = format_human_summary("Workspace external shares", &resp);
                    Ok((resp, human))
                }
            }
        }
        ShareAction::Create {
            label,
            mode,
            access_mode,
            password,
            permissions,
            screens,
            expires_at,
            max_views,
            include_ws_shortcut,
        } => {
            let (client, plan_id) = auth_with_plan(runtime)?;
            let plan_seg = encode_path_segment(&plan_id)?;
            let mut body = Map::new();
            body.insert("label".to_string(), json!(label));
            if let Some(v) = mode {
                body.insert("mode".to_string(), json!(v));
            }
            if let Some(v) = access_mode {
                body.insert("accessMode".to_string(), json!(v));
            }
            if let Some(v) = password {
                body.insert("password".to_string(), json!(v));
            }
            if let Some(raw) = permissions {
                body.insert(
                    "permissions".to_string(),
                    parse_inline_json(raw, "--permissions")?,
                );
            }
            if !screens.is_empty() {
                body.insert("screens".to_string(), json!(screens));
            }
            if let Some(v) = expires_at {
                body.insert("expiresAt".to_string(), json!(v));
            }
            if let Some(v) = max_views {
                body.insert("maxViews".to_string(), json!(v));
            }
            body.insert("includeWsShortcut".to_string(), json!(include_ws_shortcut));
            let resp = client.post_json(
                &format!("/api/v2/plans/{plan_seg}/shares"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("External share link created", &resp);
            Ok((resp, human))
        }
        ShareAction::Patch {
            id,
            label,
            paused,
            expires_at,
            clear_expires_at,
            max_views,
            clear_max_views,
        } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = label {
                body.insert("label".to_string(), json!(v));
            }
            if let Some(v) = paused {
                body.insert("paused".to_string(), json!(v));
            }
            if *clear_expires_at {
                body.insert("expiresAt".to_string(), Value::Null);
            } else if let Some(v) = expires_at {
                body.insert("expiresAt".to_string(), json!(v));
            }
            if *clear_max_views {
                body.insert("maxViews".to_string(), Value::Null);
            } else if let Some(v) = max_views {
                body.insert("maxViews".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "share patch")?;
            let resp =
                client.patch_json(&format!("/api/v2/shares/{id_seg}"), &Value::Object(body))?;
            let human = format_human_summary("External share updated", &resp);
            Ok((resp, human))
        }
        ShareAction::Rotate { id } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.post_json(&format!("/api/v2/shares/{id_seg}/rotate"), None)?;
            let human = format_human_summary("External share token rotated", &resp);
            Ok((resp, human))
        }
        ShareAction::Revoke { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("share revoke {id}"),
                &format!("Confirm revocation with: xplan share revoke {id} --yes"),
            )?;
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!("/api/v2/shares/{id_seg}"))?;
            let human = format_human_summary("External share revoked", &resp);
            Ok((resp, human))
        }
        ShareAction::BulkPause => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/shares/bulk-pause"),
                None,
            )?;
            let human = format_human_summary("All external shares paused", &resp);
            Ok((resp, human))
        }
        ShareAction::Transfer { id, owner_user_id } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let body = json!({ "ownerUserId": owner_user_id });
            let resp = client.patch_json(&format!("/api/v2/shares/{id_seg}"), &body)?;
            let human = format_human_summary("External share ownership transferred", &resp);
            Ok((resp, human))
        }
    }
}

pub(crate) fn execute_audit(
    action: &AuditAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        AuditAction::Ls {
            action: action_filter,
            actor_id,
            target_type,
            from,
            to,
            limit,
            offset,
            csv,
            out,
        } => {
            if !csv && out.is_some() {
                return Err(CliError::validation_failed(
                    "audit ls: --out must be used together with --csv",
                ));
            }
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let path = append_query(
                &format!("/api/v2/workspaces/{ws_seg}/audit-logs"),
                &[
                    ("action", action_filter.clone()),
                    ("actorId", actor_id.clone()),
                    ("targetType", target_type.clone()),
                    ("from", from.clone()),
                    ("to", to.clone()),
                    ("limit", limit.map(|v| v.to_string())),
                    ("offset", offset.map(|v| v.to_string())),
                    ("format", (*csv).then(|| "csv".to_string())),
                ],
            );

            if *csv {
                let binary = client.get_bytes(&path)?;
                let csv_text = String::from_utf8_lossy(&binary.bytes).into_owned();
                let line_count = csv_text.lines().count();
                let row_count = line_count.saturating_sub(1);

                if let Some(out_path) = out {
                    if let Some(parent) = out_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(out_path, &binary.bytes)?;
                    let payload = json!({
                        "format": "csv",
                        "out": out_path.display().to_string(),
                        "bytes": binary.bytes.len(),
                        "rowCount": row_count,
                        "contentType": binary.content_type,
                    });
                    let human = format!(
                        "Audit log CSV saved: {} ({} bytes, {} rows)",
                        out_path.display(),
                        binary.bytes.len(),
                        row_count
                    );
                    return Ok((payload, human));
                }

                let payload = json!({
                    "format": "csv",
                    "contentType": binary.content_type.unwrap_or_else(|| "text/csv; charset=utf-8".to_string()),
                    "bytes": binary.bytes.len(),
                    "rowCount": row_count,
                    "csv": csv_text,
                });
                return Ok((payload, csv_text));
            }

            let resp = client.get_json(&path)?;
            let human = format_human_summary("Audit logs", &resp);
            Ok((resp, human))
        }
    }
}
