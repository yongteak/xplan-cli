//! Shared `cmd_gov` utilities (query encoding, JSON input loading, destructive action confirmation, human summary formatting).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde_json::{Map, Value};

use crate::http_client::{ClientRuntime, RemoteHttpClient};
use crate::protocol::{require_confirmation, CliError};

/// RFC 3986 percent-encoding for URI query components.
pub(crate) fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Percent-encoding for path segments (safely escapes slashes and special characters).
pub(crate) fn encode_path_segment(input: &str) -> Result<String, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed("Identifier (ID) is empty"));
    }
    Ok(encode_query_component(trimmed))
}

/// Serializes optional query parameters into a `?k=v&...` query string.
pub(crate) fn append_query(base_path: &str, params: &[(&str, Option<String>)]) -> String {
    let mut query = String::new();
    for (key, value) in params {
        if let Some(raw) = value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if query.is_empty() {
                query.push('?');
            } else {
                query.push('&');
            }
            query.push_str(key);
            query.push('=');
            query.push_str(&encode_query_component(raw));
        }
    }
    format!("{base_path}{query}")
}

/// Reads and parses a JSON value from `--file` or `--data`.
pub(crate) fn read_json_input(
    file: Option<&Path>,
    data: Option<&str>,
    context_label: &str,
) -> Result<Value, CliError> {
    match (file, data) {
        (Some(_), Some(_)) => Err(CliError::validation_failed(format!(
            "{context_label}: cannot specify both --file and --data"
        ))),
        (Some(path), None) => {
            let content = fs::read_to_string(path).map_err(|err| {
                CliError::validation_failed(format!(
                    "{context_label}: failed to read JSON file ({}): {err}",
                    path.display()
                ))
            })?;
            serde_json::from_str::<Value>(&content).map_err(|err| {
                CliError::validation_failed(format!(
                    "{context_label}: failed to parse JSON file ({}): {err}",
                    path.display()
                ))
            })
        }
        (None, Some(raw)) => serde_json::from_str::<Value>(raw).map_err(|err| {
            CliError::validation_failed(format!(
                "{context_label}: failed to parse --data JSON: {err}"
            ))
        }),
        (None, None) => Err(CliError::validation_failed(format!(
            "{context_label}: either --file <PATH> or --data <JSON> is required"
        ))),
    }
}

/// Parses an optional JSON value from `--file` or `--data` (returns `Ok(None)` if neither is given).
pub(crate) fn read_optional_json_input(
    file: Option<&Path>,
    data: Option<&str>,
    context_label: &str,
) -> Result<Option<Value>, CliError> {
    if file.is_none() && data.is_none() {
        return Ok(None);
    }
    read_json_input(file, data, context_label).map(Some)
}

/// Parses an inline JSON string option.
pub(crate) fn parse_inline_json(raw: &str, flag_name: &str) -> Result<Value, CliError> {
    serde_json::from_str::<Value>(raw).map_err(|err| {
        CliError::validation_failed(format!("Failed to parse {flag_name} JSON: {err}"))
    })
}

/// Normalizes a JSON array or an object containing the wrapper array key into a request body.
pub(crate) fn normalize_batch_array(
    value: Value,
    wrapper_key: &str,
    context_label: &str,
) -> Result<Value, CliError> {
    match value {
        Value::Array(items) => {
            let mut map = Map::new();
            map.insert(wrapper_key.to_string(), Value::Array(items));
            Ok(Value::Object(map))
        }
        Value::Object(map) => {
            if map.get(wrapper_key).is_some_and(Value::is_array) {
                Ok(Value::Object(map))
            } else {
                Err(CliError::validation_failed(format!(
                    "{context_label}: expected a JSON array or an object containing a '{wrapper_key}' array field"
                )))
            }
        }
        _ => Err(CliError::validation_failed(format!(
            "{context_label}: expected a JSON array or object"
        ))),
    }
}

/// Normalizes a JSON object or an object containing the wrapper map key into a request body.
pub(crate) fn normalize_batch_map(
    value: Value,
    wrapper_key: &str,
    context_label: &str,
) -> Result<Value, CliError> {
    match value {
        Value::Object(map) => {
            if map.get(wrapper_key).is_some_and(Value::is_object) {
                Ok(Value::Object(map))
            } else {
                let mut outer = Map::new();
                outer.insert(wrapper_key.to_string(), Value::Object(map));
                Ok(Value::Object(outer))
            }
        }
        _ => Err(CliError::validation_failed(format!(
            "{context_label}: expected a JSON object"
        ))),
    }
}

/// Enforces the `--yes` confirmation flag for destructive operations in non-interactive mode.
pub(crate) fn guard_destructive(
    runtime: &ClientRuntime<'_>,
    yes: bool,
    action_description: &str,
    hint: &str,
) -> Result<(), CliError> {
    require_confirmation(
        yes,
        runtime.globals.is_interactive(),
        action_description,
        hint,
    )
}

/// Resolves an authenticated HTTP client together with the active workspace ID.
pub(crate) fn auth_with_workspace(
    runtime: &ClientRuntime<'_>,
) -> Result<(RemoteHttpClient, String), CliError> {
    let ws_id = runtime.require_workspace_id()?;
    let (client, _) = runtime.authenticated_client()?;
    Ok((client, ws_id))
}

/// Resolves an authenticated HTTP client together with the active plan ID.
pub(crate) fn auth_with_plan(
    runtime: &ClientRuntime<'_>,
) -> Result<(RemoteHttpClient, String), CliError> {
    let plan_id = runtime.require_plan_id()?;
    let (client, _) = runtime.authenticated_client()?;
    Ok((client, plan_id))
}

/// Ensures that a patch payload contains at least one field to update.
pub(crate) fn ensure_non_empty_patch(
    map: &Map<String, Value>,
    command_label: &str,
) -> Result<(), CliError> {
    if map.is_empty() {
        return Err(CliError::validation_failed(format!(
            "{command_label}: at least one field to update must be specified"
        )));
    }
    Ok(())
}

/// Renders a JSON value as a concise human-readable summary.
pub(crate) fn format_human_summary(title: &str, value: &Value) -> String {
    match value {
        Value::Array(items) => {
            let mut out = format!("{title} ({} items)", items.len());
            for item in items.iter().take(20) {
                let id = item
                    .get("id")
                    .or_else(|| item.get("resourceId"))
                    .or_else(|| item.get("assignmentId"))
                    .or_else(|| item.get("wbsTaskId"))
                    .or_else(|| item.get("userId"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let label = item
                    .get("name")
                    .or_else(|| item.get("displayName"))
                    .or_else(|| item.get("title"))
                    .or_else(|| item.get("label"))
                    .or_else(|| item.get("email"))
                    .or_else(|| item.get("action"))
                    .or_else(|| item.get("letter"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if label.is_empty() {
                    let _ = write!(out, "\n  - {id}");
                } else {
                    let _ = write!(out, "\n  - {id} | {label}");
                }
            }
            if items.len() > 20 {
                let _ = write!(out, "\n  ... and {} more", items.len() - 20);
            }
            out
        }
        Value::Object(map) => {
            if let Some(items) = map.get("items").and_then(Value::as_array) {
                let total = map
                    .get("total")
                    .and_then(Value::as_u64)
                    .map_or(items.len(), |n| usize::try_from(n).unwrap_or(items.len()));
                return format!("{title} (showing {} / {total} total)", items.len());
            }
            if let Some(id) = map
                .get("id")
                .or_else(|| map.get("planId"))
                .or_else(|| map.get("resourceId"))
                .or_else(|| map.get("assignmentId"))
                .or_else(|| map.get("wbsTaskId"))
                .or_else(|| map.get("userId"))
                .and_then(Value::as_str)
            {
                return format!("{title}: {id}");
            }
            let pretty = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
            format!("{title}\n{pretty}")
        }
        Value::Null => format!("{title}: none"),
        other => format!("{title}: {other}"),
    }
}
