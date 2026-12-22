//! Wave 2 extended work domain CLI commands (`BL-CLI-015`):
//! `record`, `intake`, `doc`, `comment`, `file`, `link`, `assignee`, `label`, plus bundled `record`/`doc` guides.

pub(crate) mod collab;
pub(crate) mod doc;
pub(crate) mod file;
pub(crate) mod file_download;
pub(crate) mod intake;
pub(crate) mod markdown_blocks;
pub(crate) mod record;

#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::Value;
use uuid::Uuid;
use xplanner_domain::parse_human_key;

use crate::http_client::{ClientRuntime, RemoteHttpClient};
use crate::protocol::{CliError, GlobalOpts};
use crate::secret_store::SecretStore;

pub(crate) use collab::{
    execute_assignee, execute_comment, execute_label, execute_link, AssigneeAction, CommentAction,
    LabelAction, LinkAction,
};
pub(crate) use doc::{execute_doc, DocAction};
pub(crate) use file::{execute_file, FileAction};
pub(crate) use intake::{execute_intake, IntakeAction};
pub(crate) use record::{execute_record, RecordAction};

/// Consistently resolve the remote HTTP client and target plan ID.
pub(crate) fn build_plan_client(
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(RemoteHttpClient, String), CliError> {
    let runtime = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;
    let plan_id = runtime.require_plan_id()?;
    let (client, _token) = runtime.authenticated_client()?;
    Ok((client, plan_id))
}

/// Percent-encode all bytes except RFC 3986 unreserved characters.
pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Determine whether the raw input looks like a Human Key (or invalid bare numeric key).
pub(crate) fn is_human_key_candidate(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if Uuid::parse_str(trimmed).is_ok() {
        return false;
    }
    if trimmed.len() == 26 && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return true;
    }
    if let Some((prefix, _)) = trimmed.split_once('-') {
        let upper = prefix.to_ascii_uppercase();
        return matches!(
            upper.as_str(),
            "TASK" | "ISSUE" | "RISK" | "DEC" | "POL" | "CHG" | "ASM" | "INTAKE" | "DOC" | "WBS"
        );
    }
    false
}

/// Resolve a ULID/UUID or Human Key (`RISK-3`, `INTAKE-7`, `DOC-3`, `TASK-12`, `WBS-1.2`) to an entity ID.
///
/// For Human Keys, validates syntax first via `xplanner_domain::parse_human_key` and then calls
/// `GET /api/v2/plans/{plan_id}/resolve?key=...[&entityType=...]`.
pub(crate) fn resolve_entity_key(
    client: &RemoteHttpClient,
    plan_id: &str,
    raw_key: &str,
    expected_entity_type: Option<&str>,
) -> Result<String, CliError> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed(
            "Entity key or ID must not be empty",
        ));
    }

    if !is_human_key_candidate(trimmed) {
        return Ok(trimmed.to_string());
    }

    let parsed =
        parse_human_key(trimmed).map_err(|err| CliError::validation_failed(err.to_string()))?;
    if let Some(expected) = expected_entity_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if parsed.entity_type() != expected {
            return Err(CliError::validation_failed(format!(
                "Key '{trimmed}' has entity type '{}', which does not match expected type '{expected}'",
                parsed.entity_type()
            )));
        }
    }

    let encoded_plan = percent_encode(plan_id);
    let encoded_key = percent_encode(trimmed);
    let path = match expected_entity_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(entity_type) => {
            let encoded_type = percent_encode(entity_type);
            format!(
                "/api/v2/plans/{encoded_plan}/resolve?key={encoded_key}&entityType={encoded_type}"
            )
        }
        None => format!("/api/v2/plans/{encoded_plan}/resolve?key={encoded_key}"),
    };

    let resp = client.get_json(&path)?;
    resp.get("entityId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            CliError::api_error(format!(
                "Key resolve response did not include entityId for '{trimmed}'"
            ))
        })
}

/// Parse a JSON value from an inline JSON string or `@<file_path>`.
pub(crate) fn parse_json_arg(raw: &str, field_name: &str) -> Result<Value, CliError> {
    let trimmed = raw.trim();
    let content = if let Some(file_path) = trimmed.strip_prefix('@') {
        if file_path.trim().is_empty() {
            return Err(CliError::validation_failed(format!(
                "{field_name} file path must not be empty"
            )));
        }
        fs::read_to_string(file_path).map_err(|err| {
            CliError::validation_failed(format!(
                "Failed to read {field_name} JSON file ({file_path}): {err}"
            ))
        })?
    } else {
        trimmed.to_string()
    };

    serde_json::from_str::<Value>(&content).map_err(|err| {
        CliError::validation_failed(format!("Failed to parse {field_name} JSON: {err}"))
    })
}

/// Read optional text from either an inline option or a file path option.
pub(crate) fn load_optional_text(
    inline: Option<&str>,
    file_path: Option<&Path>,
    field_name: &str,
) -> Result<Option<String>, CliError> {
    match (inline, file_path) {
        (Some(_), Some(_)) => Err(CliError::validation_failed(format!(
            "{field_name} cannot specify both an inline value and a file option"
        ))),
        (Some(text), None) => Ok(Some(text.to_string())),
        (None, Some(path)) => fs::read_to_string(path).map(Some).map_err(|err| {
            CliError::validation_failed(format!(
                "Failed to read {field_name} file ({}): {err}",
                path.display()
            ))
        }),
        (None, None) => Ok(None),
    }
}

/// Safely extract a string field from a JSON object, defaulting to `"-"`.
pub(crate) fn json_str<'a>(val: &'a Value, key: &str) -> &'a str {
    val.get(key).and_then(Value::as_str).unwrap_or("-")
}

/// Find an item with a matching `id` in a JSON array response.
pub(crate) fn find_by_id(list: &Value, id: &str) -> Option<Value> {
    list.as_array()?
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
        .cloned()
}

/// Resolves document `blocks` and `plainText` inputs from `--blocks`, `--markdown-file`, and `--plain-text`/`--plain-text-file`.
pub(crate) fn resolve_doc_body_inputs(
    blocks: Option<&str>,
    markdown_file: Option<&Path>,
    plain_text: Option<&str>,
    plain_text_file: Option<&Path>,
) -> Result<(Option<Value>, Option<String>), CliError> {
    if blocks.is_some() && markdown_file.is_some() {
        return Err(CliError::validation_failed(
            "Specify either --markdown-file or --blocks, not both",
        ));
    }
    let explicit_text = load_optional_text(plain_text, plain_text_file, "plainText")?;

    if let Some(md_path) = markdown_file {
        let raw_md = fs::read_to_string(md_path).map_err(|err| {
            CliError::validation_failed(format!(
                "Failed to read markdown file ({}): {err}",
                md_path.display()
            ))
        })?;
        let converted = markdown_blocks::markdown_to_blocknote(&raw_md);
        let final_text = explicit_text.or(Some(converted.plain_text));
        return Ok((Some(Value::Array(converted.blocks)), final_text));
    }

    if let Some(raw_blocks) = blocks {
        let parsed = parse_json_arg(raw_blocks, "blocks")?;
        return Ok((Some(parsed), explicit_text));
    }

    if let Some(pt) = explicit_text {
        let wrapped = markdown_blocks::plain_text_to_blocks(&pt);
        let auto_blocks = (!wrapped.is_empty()).then_some(Value::Array(wrapped));
        return Ok((auto_blocks, Some(pt)));
    }

    Ok((None, None))
}
