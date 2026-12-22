//! `xplan comment`, `xplan link`, `xplan assignee`, and `xplan label` collaboration and relation commands (`BL-CLI-015`).

use std::path::Path;

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_work::{
    build_plan_client, json_str, parse_json_arg, percent_encode, resolve_entity_key,
};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

// =============================================================================
// 1. comment (`/plans/{id}/entities/{entity_type}/{entity_id}/comments`, `/plans/{id}/comments/{id}`)
// =============================================================================

/// Target entity type for comments (`comments.entity_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CommentEntityType {
    #[value(name = "wbs_task", alias = "wbs")]
    WbsTask,
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    Record,
    Intake,
    #[value(name = "document", alias = "doc")]
    Document,
}

impl CommentEntityType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::WbsTask => "wbs_task",
            Self::ExecutionTask => "execution_task",
            Self::Record => "record",
            Self::Intake => "intake",
            Self::Document => "document",
        }
    }
}

/// Subcommands for `xplan comment`.
#[derive(Debug, Subcommand)]
pub(crate) enum CommentAction {
    /// List threaded comments for a target entity
    Ls {
        /// Target entity type (`wbs_task` | `execution_task` | `record` | `intake` | `document`)
        #[arg(value_enum)]
        entity_type: CommentEntityType,
        /// Target entity ID or Human Key (e.g. `TASK-12`, `RISK-3`, `DOC-3`)
        key: String,
    },
    /// Post a comment on a target entity
    Create {
        /// Target entity type (`wbs_task` | `execution_task` | `record` | `intake` | `document`)
        #[arg(value_enum)]
        entity_type: CommentEntityType,
        /// Target entity ID or Human Key
        key: String,
        /// Comment body text
        #[arg(long)]
        body: String,
        /// Parent comment ID when posting a reply
        #[arg(long)]
        parent_id: Option<String>,
    },
    /// Edit a comment body
    Patch {
        /// Comment ID
        id: String,
        /// Updated comment body text
        #[arg(long)]
        body: String,
    },
    /// Delete a comment (soft delete)
    Rm {
        /// Comment ID
        id: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

pub(crate) fn execute_comment(
    action: &CommentAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_comment_with_client(action, &client, &plan_id, globals)
}

pub(crate) fn execute_comment_with_client(
    action: &CommentAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        CommentAction::Ls { entity_type, key } => {
            let resolved_id = resolve_entity_key(client, plan_id, key, Some(entity_type.as_str()))?;
            let encoded_id = percent_encode(&resolved_id);
            let path = format!(
                "/api/v2/plans/{encoded_plan}/entities/{}/{encoded_id}/comments",
                entity_type.as_str()
            );
            let resp = client.get_json(&path)?;
            let items = resp.as_array().cloned().unwrap_or_default();
            let human = format_comments_human(&items);
            Ok((resp, human))
        }
        CommentAction::Create {
            entity_type,
            key,
            body,
            parent_id,
        } => {
            if body.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Comment body (--body) must not be empty",
                ));
            }
            let resolved_id = resolve_entity_key(client, plan_id, key, Some(entity_type.as_str()))?;
            let encoded_id = percent_encode(&resolved_id);
            let mut payload = Map::new();
            payload.insert("body".to_string(), json!(body));
            if let Some(pid) = parent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload.insert("parentCommentId".to_string(), json!(pid));
            }
            let path = format!(
                "/api/v2/plans/{encoded_plan}/entities/{}/{encoded_id}/comments",
                entity_type.as_str()
            );
            let resp = client.post_json(&path, Some(&Value::Object(payload)))?;
            let human = format!("Comment created: {}", json_str(&resp, "id"));
            Ok((resp, human))
        }
        CommentAction::Patch { id, body } => {
            if body.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Comment body (--body) must not be empty",
                ));
            }
            let encoded_id = percent_encode(id.trim());
            let resp = client.patch_json(
                &format!("/api/v2/plans/{encoded_plan}/comments/{encoded_id}"),
                &json!({ "body": body }),
            )?;
            let human = format!("Comment updated: {}", json_str(&resp, "id"));
            Ok((resp, human))
        }
        CommentAction::Rm { id, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "comment rm",
                "Pass --yes to delete a comment in non-interactive mode",
            )?;
            let encoded_id = percent_encode(id.trim());
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/comments/{encoded_id}"
            ))?;
            let human = format!("Comment deleted: {id}");
            Ok((resp, human))
        }
    }
}

fn format_comments_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No comments found.".to_string();
    }
    let mut lines = vec![format!("Comments ({}):", items.len())];
    for c in items {
        lines.push(format!(
            "  {} [{}] {}",
            json_str(c, "id"),
            json_str(c, "createdAt"),
            json_str(c, "body")
        ));
    }
    lines.join("\n")
}

// =============================================================================
// 2. link (`/plans/{id}/entity-links`)
// =============================================================================

/// Source entity type for entity links (`entity_links.source_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum LinkSourceType {
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    Record,
    #[value(name = "document", alias = "doc")]
    Document,
    Intake,
}

impl LinkSourceType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionTask => "execution_task",
            Self::Record => "record",
            Self::Document => "document",
            Self::Intake => "intake",
        }
    }
}

/// Target entity type for entity links (`entity_links.target_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum LinkTargetType {
    #[value(name = "wbs_task", alias = "wbs")]
    WbsTask,
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    Record,
    Intake,
}

impl LinkTargetType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::WbsTask => "wbs_task",
            Self::ExecutionTask => "execution_task",
            Self::Record => "record",
            Self::Intake => "intake",
        }
    }
}

/// Subcommands for `xplan link`.
#[derive(Debug, Subcommand)]
pub(crate) enum LinkAction {
    /// List entity links within the plan
    Ls {
        /// Filter by source entity type (`execution_task` | `record` | `document` | `intake`)
        #[arg(long, value_enum)]
        source_type: Option<LinkSourceType>,
        /// Filter by source entity ID or Human Key
        #[arg(long)]
        source_id: Option<String>,
        /// Filter by target entity type (`wbs_task` | `execution_task` | `record` | `intake`)
        #[arg(long, value_enum)]
        target_type: Option<LinkTargetType>,
        /// Filter by target entity ID or Human Key
        #[arg(long)]
        target_id: Option<String>,
        /// Filter by relation type (e.g. `schedule_link`, `intake_source`, `doc_mention`, `related`)
        #[arg(long)]
        relation: Option<String>,
    },
    /// Create a link between two entities
    Create {
        /// Source entity type (`execution_task` | `record` | `document` | `intake`)
        #[arg(long, value_enum)]
        source_type: LinkSourceType,
        /// Source entity ID or Human Key
        #[arg(long)]
        source_id: String,
        /// Target entity type (`wbs_task` | `execution_task` | `record` | `intake`)
        #[arg(long, value_enum)]
        target_type: LinkTargetType,
        /// Target entity ID or Human Key
        #[arg(long)]
        target_id: String,
        /// Relation type (e.g. `schedule_link`, `intake_source`, `doc_mention`, `related`)
        #[arg(long, alias = "relation-type")]
        relation: Option<String>,
        /// Additional metadata as a JSON object string or `@<file_path>`
        #[arg(long)]
        meta: Option<String>,
    },
    /// Delete an entity link
    Rm {
        /// Link ID to delete
        id: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

pub(crate) fn execute_link(
    action: &LinkAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_link_with_client(action, &client, &plan_id, globals)
}

#[expect(
    clippy::too_many_lines,
    reason = "handles link ls/create/rm with optional entity key resolution and filtering"
)]
pub(crate) fn execute_link_with_client(
    action: &LinkAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        LinkAction::Ls {
            source_type,
            source_id,
            target_type,
            target_id,
            relation,
        } => {
            let resolved_source = match source_id.as_deref() {
                Some(raw) => Some(resolve_entity_key(
                    client,
                    plan_id,
                    raw,
                    source_type.map(LinkSourceType::as_str),
                )?),
                None => None,
            };
            let resolved_target = match target_id.as_deref() {
                Some(raw) => Some(resolve_entity_key(
                    client,
                    plan_id,
                    raw,
                    target_type.map(LinkTargetType::as_str),
                )?),
                None => None,
            };
            let raw = client.get_json(&format!("/api/v2/plans/{encoded_plan}/entity-links"))?;
            let items: Vec<Value> = raw
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|item| {
                    source_type.is_none_or(|t| {
                        item.get("sourceType").and_then(Value::as_str) == Some(t.as_str())
                    })
                })
                .filter(|item| {
                    resolved_source
                        .as_deref()
                        .is_none_or(|id| item.get("sourceId").and_then(Value::as_str) == Some(id))
                })
                .filter(|item| {
                    target_type.is_none_or(|t| {
                        item.get("targetType").and_then(Value::as_str) == Some(t.as_str())
                    })
                })
                .filter(|item| {
                    resolved_target
                        .as_deref()
                        .is_none_or(|id| item.get("targetId").and_then(Value::as_str) == Some(id))
                })
                .filter(|item| {
                    relation.as_deref().is_none_or(|r| {
                        item.get("relationType").and_then(Value::as_str) == Some(r.trim())
                    })
                })
                .collect();
            let human = format_links_human(&items);
            Ok((Value::Array(items), human))
        }
        LinkAction::Create {
            source_type,
            source_id,
            target_type,
            target_id,
            relation,
            meta,
        } => {
            let resolved_source =
                resolve_entity_key(client, plan_id, source_id, Some(source_type.as_str()))?;
            let resolved_target =
                resolve_entity_key(client, plan_id, target_id, Some(target_type.as_str()))?;
            let mut body = Map::new();
            body.insert("sourceType".to_string(), json!(source_type.as_str()));
            body.insert("sourceId".to_string(), json!(resolved_source));
            body.insert("targetType".to_string(), json!(target_type.as_str()));
            body.insert("targetId".to_string(), json!(resolved_target));
            if let Some(rel) = relation.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("relationType".to_string(), json!(rel));
            }
            if let Some(raw_meta) = meta.as_deref() {
                body.insert("meta".to_string(), parse_json_arg(raw_meta, "meta")?);
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/entity-links"),
                Some(&Value::Object(body)),
            )?;
            let human = format!(
                "Link created: {} ({}:{} -> {}:{})",
                json_str(&resp, "id"),
                json_str(&resp, "sourceType"),
                json_str(&resp, "sourceId"),
                json_str(&resp, "targetType"),
                json_str(&resp, "targetId")
            );
            Ok((resp, human))
        }
        LinkAction::Rm { id, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "link rm",
                "Pass --yes to delete a link in non-interactive mode",
            )?;
            let encoded_id = percent_encode(id.trim());
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/entity-links/{encoded_id}"
            ))?;
            let human = format!("Link deleted: {id}");
            Ok((resp, human))
        }
    }
}

fn format_links_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No entity links found.".to_string();
    }
    let mut lines = vec![format!("Entity links ({}):", items.len())];
    for item in items {
        lines.push(format!(
            "  {} [{}:{} --({})--> {}:{}]",
            json_str(item, "id"),
            json_str(item, "sourceType"),
            json_str(item, "sourceId"),
            json_str(item, "relationType"),
            json_str(item, "targetType"),
            json_str(item, "targetId")
        ));
    }
    lines.join("\n")
}

// =============================================================================
// 3. assignee & label (`/plans/{id}/entity-assignees`, `/plans/{id}/entity-labels`)
// =============================================================================

/// Target entity type for assignees and labels (`entity_assignees.entity_type`, `entity_labels.entity_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TagTargetEntityType {
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    Record,
}

impl TagTargetEntityType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionTask => "execution_task",
            Self::Record => "record",
        }
    }
}

/// Subcommands for `xplan assignee`.
#[derive(Debug, Subcommand)]
pub(crate) enum AssigneeAction {
    /// List entity assignees
    Ls {
        /// Filter by target entity type (`execution_task` | `record`)
        #[arg(long, value_enum)]
        entity_type: Option<TagTargetEntityType>,
        /// Filter by target entity ID or Human Key (e.g. `TASK-12`, `RISK-3`)
        #[arg(long)]
        entity_id: Option<String>,
    },
    /// Replace the assignee set for an entity (`PUT /api/v2/plans/{id}/entity-assignees`)
    Set {
        /// Target entity type (`execution_task` | `record`)
        #[arg(long, value_enum)]
        entity_type: TagTargetEntityType,
        /// Target entity ID or Human Key (e.g. `TASK-12`, `RISK-3`)
        #[arg(long)]
        entity_id: String,
        /// Assignee IDs to assign (comma-separated or repeatable)
        #[arg(long = "assignees", alias = "assignee", value_delimiter = ',')]
        assignees: Vec<String>,
        /// Clear all assignees (`[]`)
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
}

pub(crate) fn execute_assignee(
    action: &AssigneeAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_assignee_with_client(action, &client, &plan_id)
}

pub(crate) fn execute_assignee_with_client(
    action: &AssigneeAction,
    client: &RemoteHttpClient,
    plan_id: &str,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        AssigneeAction::Ls {
            entity_type,
            entity_id,
        } => {
            let query = build_entity_filter_query(
                client,
                plan_id,
                entity_type.map(TagTargetEntityType::as_str),
                entity_id.as_deref(),
            )?;
            let resp = client.get_json(&format!(
                "/api/v2/plans/{encoded_plan}/entity-assignees{query}"
            ))?;
            let items = resp.as_array().cloned().unwrap_or_default();
            let human = format_assignees_human(&items);
            Ok((resp, human))
        }
        AssigneeAction::Set {
            entity_type,
            entity_id,
            assignees,
            clear,
        } => {
            let list: Vec<String> = if *clear {
                Vec::new()
            } else {
                let cleaned: Vec<String> = assignees
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if cleaned.is_empty() {
                    return Err(CliError::validation_failed(
                        "Specify --assignees <ID,...> or pass --clear to remove all assignees",
                    ));
                }
                cleaned
            };
            let resolved_id =
                resolve_entity_key(client, plan_id, entity_id, Some(entity_type.as_str()))?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{encoded_plan}/entity-assignees"),
                &json!({
                    "entityType": entity_type.as_str(),
                    "entityId": resolved_id,
                    "assignees": list,
                }),
            )?;
            let count = resp.as_array().map_or(0, Vec::len);
            let human = format!(
                "Assignees updated: {}:{} ({count} assigned)",
                entity_type.as_str(),
                resolved_id
            );
            Ok((resp, human))
        }
    }
}

fn format_assignees_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No assignees found.".to_string();
    }
    let mut lines = vec![format!("Assignees ({}):", items.len())];
    for item in items {
        lines.push(format!(
            "  {}:{} -> {}",
            json_str(item, "entityType"),
            json_str(item, "entityId"),
            json_str(item, "assigneeRef")
        ));
    }
    lines.join("\n")
}

/// Subcommands for `xplan label`.
#[derive(Debug, Subcommand)]
pub(crate) enum LabelAction {
    /// List entity labels
    Ls {
        /// Filter by target entity type (`execution_task` | `record`)
        #[arg(long, value_enum)]
        entity_type: Option<TagTargetEntityType>,
        /// Filter by target entity ID or Human Key (e.g. `TASK-12`, `RISK-3`)
        #[arg(long)]
        entity_id: Option<String>,
    },
    /// Replace the label set for an entity (`PUT /api/v2/plans/{id}/entity-labels`)
    Set {
        /// Target entity type (`execution_task` | `record`)
        #[arg(long, value_enum)]
        entity_type: TagTargetEntityType,
        /// Target entity ID or Human Key (e.g. `TASK-12`, `RISK-3`)
        #[arg(long)]
        entity_id: String,
        /// Label IDs to apply (comma-separated or repeatable)
        #[arg(long = "labels", alias = "label-ids", value_delimiter = ',')]
        label_ids: Vec<String>,
        /// Clear all labels (`[]`)
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
}

pub(crate) fn execute_label(
    action: &LabelAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_label_with_client(action, &client, &plan_id)
}

pub(crate) fn execute_label_with_client(
    action: &LabelAction,
    client: &RemoteHttpClient,
    plan_id: &str,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        LabelAction::Ls {
            entity_type,
            entity_id,
        } => {
            let query = build_entity_filter_query(
                client,
                plan_id,
                entity_type.map(TagTargetEntityType::as_str),
                entity_id.as_deref(),
            )?;
            let resp = client.get_json(&format!(
                "/api/v2/plans/{encoded_plan}/entity-labels{query}"
            ))?;
            let items = resp.as_array().cloned().unwrap_or_default();
            let human = format_labels_human(&items);
            Ok((resp, human))
        }
        LabelAction::Set {
            entity_type,
            entity_id,
            label_ids,
            clear,
        } => {
            let list: Vec<String> = if *clear {
                Vec::new()
            } else {
                let cleaned: Vec<String> = label_ids
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if cleaned.is_empty() {
                    return Err(CliError::validation_failed(
                        "Specify --labels <ID,...> or pass --clear to remove all labels",
                    ));
                }
                cleaned
            };
            let resolved_id =
                resolve_entity_key(client, plan_id, entity_id, Some(entity_type.as_str()))?;
            let resp = client.put_json(
                &format!("/api/v2/plans/{encoded_plan}/entity-labels"),
                &json!({
                    "entityType": entity_type.as_str(),
                    "entityId": resolved_id,
                    "labelIds": list,
                }),
            )?;
            let count = resp.as_array().map_or(0, Vec::len);
            let human = format!(
                "Labels updated: {}:{} ({count} applied)",
                entity_type.as_str(),
                resolved_id
            );
            Ok((resp, human))
        }
    }
}

fn format_labels_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No labels found.".to_string();
    }
    let mut lines = vec![format!("Entity labels ({}):", items.len())];
    for item in items {
        lines.push(format!(
            "  {}:{} -> {}",
            json_str(item, "entityType"),
            json_str(item, "entityId"),
            json_str(item, "labelId")
        ));
    }
    lines.join("\n")
}

/// Build an `EntityFilterQuery` (`camelCase`: `entityType`, `entityId`) query string.
fn build_entity_filter_query(
    client: &RemoteHttpClient,
    plan_id: &str,
    entity_type: Option<&str>,
    entity_id: Option<&str>,
) -> Result<String, CliError> {
    let mut params = Vec::new();
    if let Some(et) = entity_type {
        params.push(format!("entityType={}", percent_encode(et)));
    }
    if let Some(raw_id) = entity_id.map(str::trim).filter(|s| !s.is_empty()) {
        let resolved = resolve_entity_key(client, plan_id, raw_id, entity_type)?;
        params.push(format!("entityId={}", percent_encode(&resolved)));
    }
    if params.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("?{}", params.join("&")))
    }
}
