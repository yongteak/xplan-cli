//! `xplan doc` document commands (`BL-CLI-015`).

use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Map, Value};

use crate::cmd_work::file::{execute_file, execute_file_with_client, FileAction};
use crate::cmd_work::record::RecordKind;
use crate::cmd_work::{
    build_plan_client, json_str, percent_encode, resolve_doc_body_inputs, resolve_entity_key,
};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

const DOC_GUIDE_MD: &str = include_str!("../../guides/doc.md");

/// Document kind (`documents.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DocKind {
    Meeting,
    Memo,
    Material,
}

impl DocKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Meeting => "meeting",
            Self::Memo => "memo",
            Self::Material => "material",
        }
    }
}

/// Document visibility (`documents.visibility`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DocVisibility {
    Private,
    Plan,
}

impl DocVisibility {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Plan => "plan",
        }
    }
}

/// Derived work item type for `doc create-work`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DocWorkType {
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    Record,
}

impl DocWorkType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionTask => "execution_task",
            Self::Record => "record",
        }
    }
}

/// Subcommands for `xplan doc`.
#[derive(Debug, Subcommand)]
pub(crate) enum DocAction {
    /// List document summaries (lightweight metadata without body)
    Ls {
        /// Filter by document kind (`meeting` | `memo` | `material`)
        #[arg(long, value_enum)]
        kind: Option<DocKind>,
        /// Filter by visibility (`private` | `plan`)
        #[arg(long, value_enum)]
        visibility: Option<DocVisibility>,
    },
    /// Get full document details including body (ULID or `DOC-3`)
    Get {
        /// Document ID or Human Key (e.g. `DOC-3`)
        key: String,
    },
    /// Create a new document
    Create {
        /// Document title
        #[arg(long)]
        title: String,
        /// Document kind (`meeting` | `memo` | `material`)
        #[arg(long, value_enum)]
        kind: Option<DocKind>,
        /// Visibility (`private` | `plan`)
        #[arg(long, value_enum)]
        visibility: Option<DocVisibility>,
        /// `BlockNote` block tree JSON or `@<file_path>`
        #[arg(long)]
        blocks: Option<String>,
        /// Markdown file path to convert into `BlockNote` blocks and plain text
        #[arg(long)]
        markdown_file: Option<PathBuf>,
        /// Plain-text body
        #[arg(long)]
        plain_text: Option<String>,
        /// File path containing plain-text body
        #[arg(long)]
        plain_text_file: Option<PathBuf>,
        /// Meeting date (`YYYY-MM-DD`)
        #[arg(long)]
        held_at: Option<String>,
    },
    /// Update a document
    Patch {
        /// Document ID or Human Key (e.g. `DOC-3`)
        key: String,
        /// New title
        #[arg(long)]
        title: Option<String>,
        /// New visibility (`private` | `plan`)
        #[arg(long, value_enum)]
        visibility: Option<DocVisibility>,
        /// New `BlockNote` block tree JSON or `@<file_path>`
        #[arg(long)]
        blocks: Option<String>,
        /// Markdown file path to convert into `BlockNote` blocks and plain text
        #[arg(long)]
        markdown_file: Option<PathBuf>,
        /// New plain-text body
        #[arg(long)]
        plain_text: Option<String>,
        /// File path containing plain-text body
        #[arg(long)]
        plain_text_file: Option<PathBuf>,
    },
    /// Delete a document (soft delete)
    Rm {
        /// Document ID or Human Key (e.g. `DOC-3`)
        key: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Restore a soft-deleted document
    Restore {
        /// Document ID or Human Key to restore
        key: String,
    },
    /// Permanently purge a document (irreversible, requires `admin` or higher)
    Purge {
        /// Document ID or Human Key to purge permanently
        key: String,
        /// Skip purge confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Atomically create an execution task or RAID record from a document with a `doc_mention` link
    CreateWork {
        /// Document ID or Human Key (e.g. `DOC-3`)
        key: String,
        /// Title for the created task or record
        #[arg(long)]
        title: String,
        /// Derived work type (`execution_task` | `record`, default `execution_task`)
        #[arg(long, value_enum)]
        work_type: Option<DocWorkType>,
        /// RAID record kind when `--work-type record` is selected
        #[arg(long, value_enum)]
        kind: Option<RecordKind>,
        /// Priority when `--work-type execution_task` is selected (`urgent` | `important` | `medium` | `low`)
        #[arg(long, value_parser = ["urgent", "important", "medium", "low"])]
        priority: Option<String>,
        /// Due or target date (`YYYY-MM-DD`)
        #[arg(long)]
        due_date: Option<String>,
    },
    /// Print the bundled `doc` execution contract guide (offline)
    Guide,
    /// Manage attachments: metadata, multipart upload, safe download, and deletion
    File {
        #[command(subcommand)]
        action: FileAction,
    },
}

/// Entrypoint for `xplan doc`.
pub(crate) fn execute_doc(
    action: &DocAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    if matches!(action, DocAction::Guide) {
        return Ok(render_doc_guide());
    }
    if let DocAction::File { action } = action {
        return execute_file(action, globals, client_config_path, env_pat, secret_store);
    }
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    execute_doc_with_client(action, &client, &plan_id, globals)
}

pub(crate) fn render_doc_guide() -> (Value, String) {
    let payload = json!({
        "domain": "doc",
        "content": DOC_GUIDE_MD,
    });
    (payload, DOC_GUIDE_MD.to_string())
}

/// Shared `doc` execution implementation used by production and mock HTTP tests.
#[expect(
    clippy::too_many_lines,
    reason = "dispatches all 9 document subcommands cleanly with explicit field validation"
)]
pub(crate) fn execute_doc_with_client(
    action: &DocAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        DocAction::Guide => Ok(render_doc_guide()),
        DocAction::Ls { kind, visibility } => {
            let raw = client.get_json(&format!("/api/v2/plans/{encoded_plan}/documents"))?;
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
                    visibility.is_none_or(|v| {
                        item.get("visibility").and_then(Value::as_str) == Some(v.as_str())
                    })
                })
                .collect();
            let human = format_docs_human(&items);
            Ok((Value::Array(items), human))
        }
        DocAction::Get { key } => {
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.get_json(&format!(
                "/api/v2/plans/{encoded_plan}/documents/{encoded_id}"
            ))?;
            let human = format_doc_detail_human(&resp);
            Ok((resp, human))
        }
        DocAction::Create {
            title,
            kind,
            visibility,
            blocks,
            markdown_file,
            plain_text,
            plain_text_file,
            held_at,
        } => {
            if title.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Document title (--title) must not be empty",
                ));
            }
            let (resolved_blocks, resolved_text) = resolve_doc_body_inputs(
                blocks.as_deref(),
                markdown_file.as_deref(),
                plain_text.as_deref(),
                plain_text_file.as_deref(),
            )?;
            let mut body = Map::new();
            body.insert("title".to_string(), json!(title.trim()));
            if let Some(k) = kind {
                body.insert("kind".to_string(), json!(k.as_str()));
            }
            if let Some(vis) = visibility {
                body.insert("visibility".to_string(), json!(vis.as_str()));
            }
            if let Some(blk) = resolved_blocks {
                body.insert("blocks".to_string(), blk);
            }
            if let Some(pt) = resolved_text {
                body.insert("plainText".to_string(), json!(pt));
            }
            if let Some(ha) = held_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("heldAt".to_string(), json!(ha));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/documents"),
                Some(&Value::Object(body)),
            )?;
            let summary = resp.get("summary").unwrap_or(&resp);
            let human = format!("Document created: {}", format_doc_brief(summary));
            Ok((resp, human))
        }
        DocAction::Patch {
            key,
            title,
            visibility,
            blocks,
            markdown_file,
            plain_text,
            plain_text_file,
        } => {
            let (resolved_blocks, resolved_text) = resolve_doc_body_inputs(
                blocks.as_deref(),
                markdown_file.as_deref(),
                plain_text.as_deref(),
                plain_text_file.as_deref(),
            )?;
            let mut body = Map::new();
            if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("title".to_string(), json!(t));
            }
            if let Some(vis) = visibility {
                body.insert("visibility".to_string(), json!(vis.as_str()));
            }
            if let Some(blk) = resolved_blocks {
                body.insert("blocks".to_string(), blk);
            }
            if let Some(pt) = resolved_text {
                body.insert("plainText".to_string(), json!(pt));
            }
            if body.is_empty() {
                return Err(CliError::validation_failed(
                    "Specify at least one field to update (--title, --visibility, --blocks, --markdown-file, --plain-text)",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.patch_json(
                &format!("/api/v2/plans/{encoded_plan}/documents/{encoded_id}"),
                &Value::Object(body),
            )?;
            let summary = resp.get("summary").unwrap_or(&resp);
            let human = format!("Document updated: {}", format_doc_brief(summary));
            Ok((resp, human))
        }
        DocAction::Rm { key, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "doc rm",
                "Pass --yes to delete a document in non-interactive mode",
            )?;
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/documents/{encoded_id}"
            ))?;
            let human = format!("Document deleted: {key} ({id})");
            Ok((resp, human))
        }
        DocAction::Restore { key } => {
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/documents/{encoded_id}/restore"),
                None,
            )?;
            let summary = resp.get("summary").unwrap_or(&resp);
            let human = format!("Document restored: {}", format_doc_brief(summary));
            Ok((resp, human))
        }
        DocAction::Purge { key, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "doc purge",
                "Irreversible document purge (`doc purge`) requires --yes in non-interactive mode",
            )?;
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/documents/{encoded_id}/purge"),
                None,
            )?;
            let human = format!("Document permanently purged: {key} ({id})");
            Ok((resp, human))
        }
        DocAction::CreateWork {
            key,
            title,
            work_type,
            kind,
            priority,
            due_date,
        } => {
            if title.trim().is_empty() {
                return Err(CliError::validation_failed(
                    "Work item title (--title) must not be empty",
                ));
            }
            let id = resolve_entity_key(client, plan_id, key, Some("document"))?;
            let encoded_id = percent_encode(&id);
            let mut body = Map::new();
            body.insert("title".to_string(), json!(title.trim()));
            if let Some(wt) = work_type {
                body.insert("workType".to_string(), json!(wt.as_str()));
            }
            if let Some(k) = kind {
                body.insert("kind".to_string(), json!(k.as_str()));
            }
            if let Some(p) = priority.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("priority".to_string(), json!(p));
            }
            if let Some(dd) = due_date.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body.insert("dueDate".to_string(), json!(dd));
            }
            let resp = client.post_json(
                &format!("/api/v2/plans/{encoded_plan}/documents/{encoded_id}/create-work"),
                Some(&Value::Object(body)),
            )?;
            let created_key = resp
                .get("humanKey")
                .and_then(Value::as_str)
                .unwrap_or_else(|| json_str(&resp, "id"));
            let human = format!(
                "Derived work created from document ({key}): {created_key} ({})",
                json_str(&resp, "workType")
            );
            Ok((resp, human))
        }
        DocAction::File { action } => {
            execute_file_with_client(action, client, plan_id, globals, Path::new("."))
        }
    }
}

fn format_doc_brief(summary: &Value) -> String {
    let key = summary
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(summary, "id"));
    format!(
        "{key} [{} / {}] {}",
        json_str(summary, "kind"),
        json_str(summary, "visibility"),
        json_str(summary, "title")
    )
}

fn format_docs_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No documents found.".to_string();
    }
    let mut lines = vec![format!("Documents ({}):", items.len())];
    for item in items {
        lines.push(format!("  {}", format_doc_brief(item)));
    }
    lines.join("\n")
}

fn format_doc_detail_human(detail: &Value) -> String {
    let summary = detail.get("summary").unwrap_or(detail);
    let key = summary
        .get("humanKey")
        .and_then(Value::as_str)
        .unwrap_or_else(|| json_str(summary, "id"));
    let plain = detail
        .get("plainText")
        .and_then(Value::as_str)
        .unwrap_or("");
    let preview = if plain.is_empty() {
        "(no content)"
    } else {
        plain
    };
    format!(
        "{key} ({})\n  Kind       : {}\n  Visibility : {}\n  Title      : {}\n---\n{preview}",
        json_str(summary, "id"),
        json_str(summary, "kind"),
        json_str(summary, "visibility"),
        json_str(summary, "title")
    )
}
