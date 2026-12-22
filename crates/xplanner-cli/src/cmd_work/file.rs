//! `xplan file` attachment upload, query, safe download, and deletion commands (`BL-CLI-015`).
//!
//! Architectural invariant boundaries:
//! - No DB BLOBs: all file transfers go through `POST/GET /api/v2/plans/{id}/attachments` multipart and binary APIs.
//! - Path traversal guard: reject `..`, `/`, `\`, NUL bytes, and drive prefixes in `Content-Disposition` filenames.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use serde_json::{json, Value};

use crate::cmd_work::file_download::{
    build_download_path, build_fallback_download_name, resolve_download_target_path_with_fallback,
};
#[cfg(test)]
pub(crate) use crate::cmd_work::file_download::{
    parse_content_disposition_filename, resolve_download_target_path, sanitize_download_filename,
};
pub(crate) use crate::cmd_work::file_download::{
    DownloadMode, DownloadVariant, ThumbFitMode, ThumbWidth,
};
use crate::cmd_work::{build_plan_client, json_str, percent_encode, resolve_entity_key};
use crate::http_client::RemoteHttpClient;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

/// Target entity type for attachments (`attachments.entity_type`, aligned with `xplanner_domain::AttachmentEntityType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FileEntityType {
    #[value(name = "execution_task", alias = "task")]
    ExecutionTask,
    #[value(name = "gate_tag", alias = "gate")]
    GateTag,
    Record,
    Intake,
    #[value(name = "document", alias = "doc")]
    Document,
    Comment,
    Plan,
}

impl FileEntityType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionTask => "execution_task",
            Self::GateTag => "gate_tag",
            Self::Record => "record",
            Self::Intake => "intake",
            Self::Document => "document",
            Self::Comment => "comment",
            Self::Plan => "plan",
        }
    }

    /// Return the entity type string if supported by `/resolve`.
    pub(crate) const fn resolvable_entity_type(self) -> Option<&'static str> {
        match self {
            Self::ExecutionTask => Some("execution_task"),
            Self::Record => Some("record"),
            Self::Intake => Some("intake"),
            Self::Document => Some("document"),
            Self::GateTag | Self::Comment | Self::Plan => None,
        }
    }
}

/// Subcommands for `xplan file`.
#[derive(Debug, Subcommand)]
pub(crate) enum FileAction {
    /// List attachment metadata in the plan
    Ls {
        /// Filter by target entity type
        #[arg(long, value_enum)]
        entity_type: Option<FileEntityType>,
        /// Filter by target entity ID or Human Key
        #[arg(long)]
        entity_id: Option<String>,
    },
    /// Get metadata for a single attachment
    Get {
        /// Attachment ID
        id: String,
    },
    /// Upload a local file via multipart to remote storage (local/s3)
    Upload {
        /// Local file path to upload
        path: PathBuf,
        /// Target entity type (`execution_task` | `gate_tag` | `record` | `intake` | `document` | `comment` | `plan`)
        #[arg(long, value_enum)]
        entity_type: FileEntityType,
        /// Target entity ID or Human Key (defaults to active plan ID when `--entity-type plan`)
        #[arg(long)]
        entity_id: Option<String>,
        /// Explicit MIME type override (inferred from extension when omitted)
        #[arg(long)]
        mime_type: Option<String>,
    },
    /// Download attachment binary or thumbnail (blocks path traversal and respects `Content-Disposition` filename)
    Download {
        /// Attachment ID
        id: String,
        /// Output file path or directory (defaults to current directory with sanitized filename)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Download variant (`original` | `thumb`)
        #[arg(long, value_enum)]
        variant: Option<DownloadVariant>,
        /// Thumbnail width in pixels (`160` | `320` | `480` | `640` | `960` | `1280`)
        #[arg(long, alias = "w", value_enum)]
        width: Option<ThumbWidth>,
        /// Thumbnail fit mode (`scale-down` | `cover`)
        #[arg(long, value_enum)]
        fit: Option<ThumbFitMode>,
        /// Delivery mode (`stream` | `redirect` | `json`)
        #[arg(long, value_enum)]
        mode: Option<DownloadMode>,
    },
    /// Delete an attachment (soft delete)
    Rm {
        /// Attachment ID
        id: String,
        /// Skip delete confirmation prompt in non-interactive mode
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Entrypoint for `xplan file`.
pub(crate) fn execute_file(
    action: &FileAction,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let (client, plan_id) = build_plan_client(globals, client_config_path, env_pat, secret_store)?;
    let cwd = std::env::current_dir()?;
    execute_file_with_client(action, &client, &plan_id, globals, &cwd)
}

/// Shared `file` execution implementation used by production and mock HTTP tests.
#[expect(
    clippy::too_many_lines,
    reason = "handles file ls/get/upload/download/rm with multipart upload and safe binary write"
)]
pub(crate) fn execute_file_with_client(
    action: &FileAction,
    client: &RemoteHttpClient,
    plan_id: &str,
    globals: &GlobalOpts,
    base_dir: &Path,
) -> Result<(Value, String), CliError> {
    let encoded_plan = percent_encode(plan_id);
    match action {
        FileAction::Ls {
            entity_type,
            entity_id,
        } => {
            let resolved_eid = match entity_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => {
                    let expected = entity_type.and_then(FileEntityType::resolvable_entity_type);
                    Some(resolve_entity_key(client, plan_id, raw, expected)?)
                }
                None => None,
            };
            let raw = client.get_json(&format!("/api/v2/plans/{encoded_plan}/attachments"))?;
            let items: Vec<Value> = raw
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|item| {
                    entity_type.is_none_or(|t| {
                        item.get("entityType").and_then(Value::as_str) == Some(t.as_str())
                    })
                })
                .filter(|item| {
                    resolved_eid
                        .as_deref()
                        .is_none_or(|eid| item.get("entityId").and_then(Value::as_str) == Some(eid))
                })
                .collect();
            let human = format_files_human(&items);
            Ok((Value::Array(items), human))
        }
        FileAction::Get { id } => {
            let encoded_id = percent_encode(id.trim());
            let resp = client.get_json(&format!(
                "/api/v2/plans/{encoded_plan}/attachments/{encoded_id}"
            ))?;
            let human = format_file_detail_human(&resp);
            Ok((resp, human))
        }
        FileAction::Upload {
            path,
            entity_type,
            entity_id,
            mime_type,
        } => {
            if !path.exists() {
                return Err(CliError::validation_failed(format!(
                    "Upload file does not exist: {}",
                    path.display()
                )));
            }
            if !path.is_file() {
                return Err(CliError::validation_failed(format!(
                    "Upload path is not a regular file: {}",
                    path.display()
                )));
            }
            let target_entity_id = match entity_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => {
                    if let Some(expected) = entity_type.resolvable_entity_type() {
                        resolve_entity_key(client, plan_id, raw, Some(expected))?
                    } else {
                        raw.to_string()
                    }
                }
                None if *entity_type == FileEntityType::Plan => plan_id.to_string(),
                None => {
                    return Err(CliError::validation_failed(format!(
                        "--entity-id is required when uploading with --entity-type {}",
                        entity_type.as_str()
                    )));
                }
            };

            let file_bytes = fs::read(path).map_err(|err| {
                CliError::validation_failed(format!(
                    "Failed to read upload file ({}): {err}",
                    path.display()
                ))
            })?;
            let filename = path
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unnamed.bin");
            let content_type = mime_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| infer_mime_type(path));

            // Matches Axum `upload_attachment` handler multipart field names: entityType, entityId, file
            let resp = client.post_multipart(
                &format!("/api/v2/plans/{encoded_plan}/attachments"),
                &[
                    ("entityType", entity_type.as_str()),
                    ("entityId", &target_entity_id),
                ],
                "file",
                filename,
                content_type,
                &file_bytes,
            )?;
            let human = format!(
                "File uploaded: {} ({} / {} bytes)",
                json_str(&resp, "id"),
                json_str(&resp, "originalName"),
                resp.get("byteSize").and_then(Value::as_u64).unwrap_or(0)
            );
            Ok((resp, human))
        }
        FileAction::Download {
            id,
            out,
            variant,
            width,
            fit,
            mode,
        } => {
            let trimmed_id = id.trim();
            if trimmed_id.is_empty() {
                return Err(CliError::validation_failed(
                    "Attachment ID to download must not be empty",
                ));
            }
            let encoded_id = percent_encode(trimmed_id);
            let download_path =
                build_download_path(&encoded_plan, &encoded_id, *variant, *width, *fit, *mode);

            if *mode == Some(DownloadMode::Json) {
                let resp = client.get_json(&download_path)?;
                let url = resp.get("url").and_then(Value::as_str).unwrap_or("-");
                let human = format!("Signed media URL ({trimmed_id}): {url}");
                return Ok((resp, human));
            }

            let binary = client.get_bytes(&download_path)?;
            let fallback_name = build_fallback_download_name(
                trimmed_id,
                *variant,
                *width,
                binary.content_type.as_deref(),
            );
            let (target_path, filename) = resolve_download_target_path_with_fallback(
                out.as_deref(),
                binary.content_disposition.as_deref(),
                &fallback_name,
                base_dir,
            )?;

            let file = File::create(&target_path).map_err(|err| {
                CliError::config_error(format!(
                    "Failed to create download file ({}): {err}",
                    target_path.display()
                ))
            })?;
            let mut writer = BufWriter::new(file);
            writer.write_all(&binary.bytes).map_err(|err| {
                CliError::config_error(format!(
                    "Failed to write download file ({}): {err}",
                    target_path.display()
                ))
            })?;
            writer.flush().map_err(|err| {
                CliError::config_error(format!(
                    "Failed to flush download file ({}): {err}",
                    target_path.display()
                ))
            })?;

            let payload = json!({
                "attachmentId": trimmed_id,
                "savedPath": target_path.to_string_lossy(),
                "filename": filename,
                "byteSize": binary.bytes.len(),
                "contentType": binary.content_type,
                "transform": binary.transform,
                "etag": binary.etag,
                "variant": variant.map_or("original", DownloadVariant::as_str),
            });
            let human = match binary.transform.as_deref() {
                Some(tf) => format!(
                    "File downloaded: {} ({} bytes, transform={tf})",
                    target_path.display(),
                    binary.bytes.len()
                ),
                None => format!(
                    "File downloaded: {} ({} bytes)",
                    target_path.display(),
                    binary.bytes.len()
                ),
            };
            Ok((payload, human))
        }
        FileAction::Rm { id, yes } => {
            require_confirmation(
                *yes,
                globals.is_interactive(),
                "file rm",
                "Pass --yes to delete an attachment in non-interactive mode",
            )?;
            let encoded_id = percent_encode(id.trim());
            let resp = client.delete_json(&format!(
                "/api/v2/plans/{encoded_plan}/attachments/{encoded_id}"
            ))?;
            let human = format!("Attachment deleted: {id}");
            Ok((resp, human))
        }
    }
}

fn infer_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("zip") => "application/zip",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => "application/octet-stream",
    }
}

fn format_files_human(items: &[Value]) -> String {
    if items.is_empty() {
        return "No attachments found.".to_string();
    }
    let mut lines = vec![format!("Attachments ({}):", items.len())];
    for item in items {
        lines.push(format!(
            "  {} [{}:{}] {} ({} bytes)",
            json_str(item, "id"),
            json_str(item, "entityType"),
            json_str(item, "entityId"),
            json_str(item, "originalName"),
            item.get("byteSize").and_then(Value::as_u64).unwrap_or(0)
        ));
    }
    lines.join("\n")
}

fn format_file_detail_human(meta: &Value) -> String {
    format!(
        "{}\n  Filename : {}\n  Target   : {}:{}\n  MIME     : {}\n  Size     : {} bytes\n  Storage  : {}",
        json_str(meta, "id"),
        json_str(meta, "originalName"),
        json_str(meta, "entityType"),
        json_str(meta, "entityId"),
        json_str(meta, "mimeType"),
        meta.get("byteSize").and_then(Value::as_u64).unwrap_or(0),
        json_str(meta, "storageProvider")
    )
}
