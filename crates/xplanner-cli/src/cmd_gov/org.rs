//! Organization and resource management commands: `team`, `resource`, `resource rates` (S4).

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::{json, Map, Value};

use crate::cmd_gov::common::{
    auth_with_workspace, encode_path_segment, ensure_non_empty_patch, format_human_summary,
    guard_destructive, normalize_batch_array, read_json_input,
};
use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Subcommands for `xplan team`.
#[derive(Debug, Subcommand)]
pub(crate) enum TeamAction {
    /// List workspace teams (`GET /api/v2/workspaces/{ws}/teams`)
    Ls,
    /// Create a team (`POST /api/v2/workspaces/{ws}/teams`)
    Create {
        /// Team name
        #[arg(long)]
        name: String,
        /// Optional team identifier (ULID)
        #[arg(long)]
        id: Option<String>,
        /// Team description
        #[arg(long)]
        description: Option<String>,
        /// Team leader resource ID
        #[arg(long)]
        leader_resource_id: Option<String>,
        /// Color code
        #[arg(long)]
        color: Option<String>,
        /// Icon key
        #[arg(long)]
        icon: Option<String>,
    },
    /// Update team details (`PATCH /api/v2/teams/{id}`)
    Patch {
        /// Team ID
        id: String,
        /// Team name
        #[arg(long)]
        name: Option<String>,
        /// Team description
        #[arg(long)]
        description: Option<String>,
        /// Clear team description
        #[arg(long, default_value_t = false)]
        clear_description: bool,
        /// Team leader resource ID
        #[arg(long)]
        leader_resource_id: Option<String>,
        /// Clear team leader
        #[arg(long, default_value_t = false)]
        clear_leader: bool,
        /// Color code
        #[arg(long)]
        color: Option<String>,
        /// Icon key
        #[arg(long)]
        icon: Option<String>,
    },
    /// Delete a team (`DELETE /api/v2/teams/{id}`)
    Rm {
        /// Team ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Replace all resources assigned to a team (`POST /api/v2/teams/{id}/members`)
    MembersSet {
        /// Team ID
        id: String,
        /// Resource IDs to include in the team (repeatable)
        #[arg(long = "resource-id")]
        resource_ids: Vec<String>,
        /// Remove all resources from the team
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
}

/// Subcommands for `xplan resource rates` (S4 sensitive).
#[derive(Debug, Subcommand)]
pub(crate) enum ResourceRateAction {
    /// List workspace resource billing rates (`GET /api/v2/workspaces/{ws}/resource-rates`)
    Ls,
    /// Get billing rate for a resource (`GET /api/v2/workspaces/{ws}/resource-rates/{resource_id}`)
    Get {
        /// Resource ID
        resource_id: String,
    },
    /// Create or update a resource billing rate (`PUT /api/v2/workspaces/{ws}/resource-rates/{resource_id}`)
    Set {
        /// Resource ID
        resource_id: String,
        /// Default monthly rate
        #[arg(long)]
        monthly_rate: Option<i64>,
        /// Default daily rate
        #[arg(long)]
        daily_rate: Option<i64>,
        /// Currency code (e.g., KRW, USD)
        #[arg(long)]
        currency: Option<String>,
    },
    /// Delete a resource billing rate (`DELETE /api/v2/workspaces/{ws}/resource-rates/{resource_id}`)
    Rm {
        /// Resource ID
        resource_id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Subcommands for `xplan resource`.
#[derive(Debug, Subcommand)]
pub(crate) enum ResourceAction {
    /// List workspace resources (`GET /api/v2/workspaces/{ws}/resources`)
    Ls,
    /// Create a resource (`POST /api/v2/workspaces/{ws}/resources`)
    Create {
        /// Display name
        #[arg(long)]
        name: String,
        /// Optional resource ID
        #[arg(long)]
        id: Option<String>,
        /// Team ID
        #[arg(long)]
        team_id: Option<String>,
        /// Linked user ID
        #[arg(long)]
        linked_user_id: Option<String>,
        /// Email address
        #[arg(long)]
        email: Option<String>,
        /// Job role title
        #[arg(long)]
        role: Option<String>,
        /// Employment type (`permanent` | `freelance` | `contract` | `partner`)
        #[arg(long, value_parser = ["permanent", "freelance", "contract", "partner"])]
        employment_type: Option<String>,
        /// Grade or seniority level (`principal` | `senior` | `mid` | `junior` | `specialist`)
        #[arg(
            long,
            ignore_case = true,
            value_parser = ["principal", "senior", "mid", "junior", "specialist"]
        )]
        grade: Option<String>,
        /// Skill tags (repeatable)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// Notes
        #[arg(long)]
        notes: Option<String>,
        /// Active status (`true` | `false`)
        #[arg(long)]
        active: Option<bool>,
    },
    /// Update a resource (`PATCH /api/v2/resources/{id}`)
    Patch {
        /// Resource ID
        id: String,
        /// Display name
        #[arg(long)]
        name: Option<String>,
        /// Team ID
        #[arg(long)]
        team_id: Option<String>,
        /// Clear team assignment
        #[arg(long, default_value_t = false)]
        clear_team_id: bool,
        /// Linked user ID
        #[arg(long)]
        linked_user_id: Option<String>,
        /// Unlink user
        #[arg(long, default_value_t = false)]
        clear_linked_user_id: bool,
        /// Email address
        #[arg(long)]
        email: Option<String>,
        /// Job role title
        #[arg(long)]
        role: Option<String>,
        /// Employment type (`permanent` | `freelance` | `contract` | `partner`)
        #[arg(long, value_parser = ["permanent", "freelance", "contract", "partner"])]
        employment_type: Option<String>,
        /// Grade or seniority level (`principal` | `senior` | `mid` | `junior` | `specialist`)
        #[arg(
            long,
            ignore_case = true,
            value_parser = ["principal", "senior", "mid", "junior", "specialist"]
        )]
        grade: Option<String>,
        /// Skill tags (replaces entire list when specified)
        #[arg(long = "skill")]
        skills: Option<Vec<String>>,
        /// Notes
        #[arg(long)]
        notes: Option<String>,
        /// Active status (`true` | `false`)
        #[arg(long)]
        active: Option<bool>,
    },
    /// Delete a resource (`DELETE /api/v2/resources/{id}`)
    Rm {
        /// Resource ID
        id: String,
        /// Skip delete confirmation in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Bulk upsert resources (`POST /api/v2/workspaces/{ws}/resources/bulk-upsert`)
    BulkUpsert {
        /// Input JSON file path (`{"resources": [...]}` or `[...]`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Inline JSON string
        #[arg(long)]
        data: Option<String>,
    },
    /// [S4] Manage resource billing rates (`/api/v2/workspaces/{ws}/resource-rates`)
    Rates {
        #[command(subcommand)]
        action: ResourceRateAction,
    },
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_team(
    action: &TeamAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        TeamAction::Ls => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/teams"))?;
            let human = format_human_summary("Teams", &resp);
            Ok((resp, human))
        }
        TeamAction::Create {
            name,
            id,
            description,
            leader_resource_id,
            color,
            icon,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let mut body = Map::new();
            body.insert("name".to_string(), json!(name));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = description {
                body.insert("description".to_string(), json!(v));
            }
            if let Some(v) = leader_resource_id {
                body.insert("leaderResourceId".to_string(), json!(v));
            }
            if let Some(v) = color {
                body.insert("color".to_string(), json!(v));
            }
            if let Some(v) = icon {
                body.insert("icon".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/teams"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Team created", &resp);
            Ok((resp, human))
        }
        TeamAction::Patch {
            id,
            name,
            description,
            clear_description,
            leader_resource_id,
            clear_leader,
            color,
            icon,
        } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = name {
                body.insert("name".to_string(), json!(v));
            }
            if *clear_description {
                body.insert("description".to_string(), Value::Null);
            } else if let Some(v) = description {
                body.insert("description".to_string(), json!(v));
            }
            if *clear_leader {
                body.insert("leaderResourceId".to_string(), Value::Null);
            } else if let Some(v) = leader_resource_id {
                body.insert("leaderResourceId".to_string(), json!(v));
            }
            if let Some(v) = color {
                body.insert("color".to_string(), json!(v));
            }
            if let Some(v) = icon {
                body.insert("icon".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "team patch")?;
            let resp =
                client.patch_json(&format!("/api/v2/teams/{id_seg}"), &Value::Object(body))?;
            let human = format_human_summary("Team updated", &resp);
            Ok((resp, human))
        }
        TeamAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("team rm {id}"),
                &format!("Confirm deletion with: xplan team rm {id} --yes"),
            )?;
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!("/api/v2/teams/{id_seg}"))?;
            let human = format_human_summary("Team deleted", &resp);
            Ok((resp, human))
        }
        TeamAction::MembersSet {
            id,
            resource_ids,
            clear,
        } => {
            if !clear && resource_ids.is_empty() {
                return Err(CliError::validation_failed(
                    "team members-set: specify at least one --resource-id or use --clear",
                ));
            }
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let ids: Vec<String> = if *clear {
                Vec::new()
            } else {
                resource_ids.clone()
            };
            let body = json!({ "resourceIds": ids });
            let resp = client.post_json(&format!("/api/v2/teams/{id_seg}/members"), Some(&body))?;
            let human = format_human_summary("Team members updated", &resp);
            Ok((resp, human))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn execute_resource(
    action: &ResourceAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        ResourceAction::Ls => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/resources"))?;
            let human = format_human_summary("Resources", &resp);
            Ok((resp, human))
        }
        ResourceAction::Create {
            name,
            id,
            team_id,
            linked_user_id,
            email,
            role,
            employment_type,
            grade,
            skills,
            notes,
            active,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let mut body = Map::new();
            body.insert("displayName".to_string(), json!(name));
            if let Some(v) = id {
                body.insert("id".to_string(), json!(v));
            }
            if let Some(v) = team_id {
                body.insert("teamId".to_string(), json!(v));
            }
            if let Some(v) = linked_user_id {
                body.insert("linkedUserId".to_string(), json!(v));
            }
            if let Some(v) = email {
                body.insert("email".to_string(), json!(v));
            }
            if let Some(v) = role {
                body.insert("roleTitle".to_string(), json!(v));
            }
            if let Some(v) = employment_type {
                body.insert("employmentType".to_string(), json!(v));
            }
            if let Some(v) = grade {
                body.insert("grade".to_string(), json!(v.to_ascii_lowercase()));
            }
            if !skills.is_empty() {
                body.insert("skills".to_string(), json!(skills));
            }
            if let Some(v) = notes {
                body.insert("notes".to_string(), json!(v));
            }
            if let Some(v) = active {
                body.insert("isActive".to_string(), json!(v));
            }
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/resources"),
                Some(&Value::Object(body)),
            )?;
            let human = format_human_summary("Resource created", &resp);
            Ok((resp, human))
        }
        ResourceAction::Patch {
            id,
            name,
            team_id,
            clear_team_id,
            linked_user_id,
            clear_linked_user_id,
            email,
            role,
            employment_type,
            grade,
            skills,
            notes,
            active,
        } => {
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let mut body = Map::new();
            if let Some(v) = name {
                body.insert("displayName".to_string(), json!(v));
            }
            if *clear_team_id {
                body.insert("teamId".to_string(), Value::Null);
            } else if let Some(v) = team_id {
                body.insert("teamId".to_string(), json!(v));
            }
            if *clear_linked_user_id {
                body.insert("linkedUserId".to_string(), Value::Null);
            } else if let Some(v) = linked_user_id {
                body.insert("linkedUserId".to_string(), json!(v));
            }
            if let Some(v) = email {
                body.insert("email".to_string(), json!(v));
            }
            if let Some(v) = role {
                body.insert("roleTitle".to_string(), json!(v));
            }
            if let Some(v) = employment_type {
                body.insert("employmentType".to_string(), json!(v));
            }
            if let Some(v) = grade {
                body.insert("grade".to_string(), json!(v.to_ascii_lowercase()));
            }
            if let Some(v) = skills {
                body.insert("skills".to_string(), json!(v));
            }
            if let Some(v) = notes {
                body.insert("notes".to_string(), json!(v));
            }
            if let Some(v) = active {
                body.insert("isActive".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "resource patch")?;
            let resp =
                client.patch_json(&format!("/api/v2/resources/{id_seg}"), &Value::Object(body))?;
            let human = format_human_summary("Resource updated", &resp);
            Ok((resp, human))
        }
        ResourceAction::Rm { id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("resource rm {id}"),
                &format!("Confirm deletion with: xplan resource rm {id} --yes"),
            )?;
            let (client, _) = runtime.authenticated_client()?;
            let id_seg = encode_path_segment(id)?;
            let resp = client.delete_json(&format!("/api/v2/resources/{id_seg}"))?;
            let human = format_human_summary("Resource deleted", &resp);
            Ok((resp, human))
        }
        ResourceAction::BulkUpsert { file, data } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let raw = read_json_input(file.as_deref(), data.as_deref(), "resource bulk-upsert")?;
            let body = normalize_batch_array(raw, "resources", "resource bulk-upsert")?;
            let resp = client.post_json(
                &format!("/api/v2/workspaces/{ws_seg}/resources/bulk-upsert"),
                Some(&body),
            )?;
            let human = format_human_summary("Resources bulk upserted", &resp);
            Ok((resp, human))
        }
        ResourceAction::Rates { action } => execute_resource_rates(action, runtime),
    }
}

fn execute_resource_rates(
    action: &ResourceRateAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        ResourceRateAction::Ls => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let resp = client.get_json(&format!("/api/v2/workspaces/{ws_seg}/resource-rates"))?;
            let human = format_human_summary("Resource rates (S4)", &resp);
            Ok((resp, human))
        }
        ResourceRateAction::Get { resource_id } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let res_seg = encode_path_segment(resource_id)?;
            let resp = client.get_json(&format!(
                "/api/v2/workspaces/{ws_seg}/resource-rates/{res_seg}"
            ))?;
            let human = format_human_summary("Resource rate (S4)", &resp);
            Ok((resp, human))
        }
        ResourceRateAction::Set {
            resource_id,
            monthly_rate,
            daily_rate,
            currency,
        } => {
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let res_seg = encode_path_segment(resource_id)?;
            let mut body = Map::new();
            if let Some(v) = monthly_rate {
                body.insert("defaultMonthlyRate".to_string(), json!(v));
            }
            if let Some(v) = daily_rate {
                body.insert("defaultDailyRate".to_string(), json!(v));
            }
            if let Some(v) = currency {
                body.insert("currency".to_string(), json!(v));
            }
            ensure_non_empty_patch(&body, "resource rates set")?;
            let resp = client.put_json(
                &format!("/api/v2/workspaces/{ws_seg}/resource-rates/{res_seg}"),
                &Value::Object(body),
            )?;
            let human = format_human_summary("Resource rate saved (S4)", &resp);
            Ok((resp, human))
        }
        ResourceRateAction::Rm { resource_id, yes } => {
            guard_destructive(
                runtime,
                *yes,
                &format!("resource rates rm {resource_id}"),
                &format!("Confirm deletion with: xplan resource rates rm {resource_id} --yes"),
            )?;
            let (client, ws_id) = auth_with_workspace(runtime)?;
            let ws_seg = encode_path_segment(&ws_id)?;
            let res_seg = encode_path_segment(resource_id)?;
            let resp = client.delete_json(&format!(
                "/api/v2/workspaces/{ws_seg}/resource-rates/{res_seg}"
            ))?;
            let human = format_human_summary("Resource rate deleted (S4)", &resp);
            Ok((resp, human))
        }
    }
}
