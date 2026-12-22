//! Wave 2 core domain CLI commands (`BL-CLI-014`).
//!
//! Supported commands:
//! - `guide [topic]`
//! - `workspace {ls,current,use,create,patch,archive,restore,trash,restore-trash,bootstrap}`
//! - `plan {ls,current,use,core,brief,create,patch,clone,import,changes}`
//! - `wbs {ls,get,create,patch,move,rm,dep,release-constraints,guide,import-path,import}`
//! - `task {ls,get,create,patch,rm,spawn-recurrence,guide}`
//! - `gate {ls,create,patch,rm}`
//! - `checklist {ls,create,patch,rm,convert-to-task}`

pub(crate) mod guide;
pub(crate) mod sha256;
pub(crate) mod task_gate_checklist;
pub(crate) mod wbs;
pub(crate) mod workspace_plan;

#[cfg(test)]
mod tests;

use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use uuid::Uuid;
use xplanner_domain::ResolveKeyResponse;

use crate::http_client::{ClientRuntime, RemoteHttpClient};
use crate::protocol::{CliError, ErrorCode, GlobalOpts};
use crate::secret_store::SecretStore;

pub(crate) use guide::{execute_guide, GuideArgs};
pub(crate) use task_gate_checklist::{
    execute_checklist, execute_gate, execute_task, ChecklistAction, GateAction, TaskAction,
};
pub(crate) use wbs::{execute_wbs, WbsAction};
pub(crate) use workspace_plan::{execute_plan, execute_workspace, PlanAction, WorkspaceAction};

/// Shared execution context for core domain commands.
pub(crate) struct CoreExecCtx<'a> {
    pub(crate) globals: &'a GlobalOpts,
    pub(crate) client_config_path: &'a Path,
    pub(crate) env_pat: Option<&'a str>,
    pub(crate) secret_store: &'a dyn SecretStore,
}

impl fmt::Debug for CoreExecCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreExecCtx")
            .field("client_config_path", &self.client_config_path)
            .field("env_pat_present", &self.env_pat.is_some())
            .field("secret_store", &self.secret_store.backend_name())
            .finish_non_exhaustive()
    }
}

impl<'a> CoreExecCtx<'a> {
    pub(crate) fn new(
        globals: &'a GlobalOpts,
        client_config_path: &'a Path,
        env_pat: Option<&'a str>,
        secret_store: &'a dyn SecretStore,
    ) -> Self {
        Self {
            globals,
            client_config_path,
            env_pat,
            secret_store,
        }
    }

    pub(crate) fn load_runtime(&self) -> Result<ClientRuntime<'a>, CliError> {
        ClientRuntime::load(
            self.globals,
            self.client_config_path.to_path_buf(),
            self.env_pat.map(str::to_string),
            self.secret_store,
        )
    }
}

/// Resolved entity key result (`ULID` or `Human Key`).
#[derive(Debug, Clone)]
pub(crate) struct ResolvedEntityKey {
    pub(crate) id: String,
    pub(crate) human_key: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) row_version: Option<i64>,
}

/// Percent-encode a URL query component (encodes all bytes except RFC 3986 unreserved characters).
pub(crate) fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hi = byte >> 4;
            let lo = byte & 0x0f;
            out.push(hex_upper_digit(hi));
            out.push(hex_upper_digit(lo));
        }
    }
    out
}

const fn hex_upper_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

/// Reject raw `xp_pat_` token literals before persisting local configuration fields (`INV-CLI-01`).
pub(crate) fn validate_no_pat_literal(value: &str, field_name: &str) -> Result<(), CliError> {
    if value.contains("xp_pat_") {
        return Err(CliError::validation_failed(format!(
            "{field_name} must not contain a PAT token literal"
        )));
    }
    Ok(())
}

/// Resolve a file path from either positional `<file>` or `--file <path>`.
pub(crate) fn resolve_file_arg(
    positional: Option<&PathBuf>,
    flag: Option<&PathBuf>,
) -> Result<PathBuf, CliError> {
    match (positional, flag) {
        (Some(p), Some(f)) if p != f => Err(CliError::validation_failed(
            "Positional file path and --file cannot specify different paths",
        )),
        (Some(p), _) => Ok(p.clone()),
        (None, Some(f)) => Ok(f.clone()),
        (None, None) => Err(CliError::validation_failed(
            "Input JSON file path is required (positional argument or --file <PATH>)",
        )),
    }
}

/// Return true if the string is formatted as a `ULID` or `UUID`.
pub(crate) fn is_ulid_or_uuid(raw: &str) -> bool {
    let trimmed = raw.trim();
    if Uuid::parse_str(trimmed).is_ok() {
        return true;
    }
    is_ulid(trimmed)
}

fn is_ulid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 26 {
        return false;
    }
    if !matches!(bytes[0], b'0'..=b'7') {
        return false;
    }
    bytes.iter().all(u8::is_ascii_alphanumeric)
}

fn has_reserved_human_key_prefix(raw: &str) -> bool {
    let Some((prefix, _)) = raw.trim().split_once('-') else {
        return false;
    };
    matches!(
        prefix.to_ascii_uppercase().as_str(),
        "WBS" | "TASK" | "ISSUE" | "RISK" | "DEC" | "POL" | "CHG" | "ASM" | "INTAKE" | "DOC"
    )
}

fn is_bare_digits_or_dots(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// Call `GET /api/v2/plans/{plan_id}/resolve?key=...&entityType=...`.
pub(crate) fn call_resolve_endpoint(
    client: &RemoteHttpClient,
    plan_id: &str,
    raw_key: &str,
    expected_entity_type: &str,
) -> Result<ResolveKeyResponse, CliError> {
    let path = format!(
        "/api/v2/plans/{plan_id}/resolve?key={}&entityType={}",
        encode_query_component(raw_key.trim()),
        encode_query_component(expected_entity_type)
    );
    let val = client.get_json(&path)?;
    serde_json::from_value::<ResolveKeyResponse>(val)
        .map_err(|err| CliError::api_error(format!("Failed to parse key resolve response: {err}")))
}

/// Resolve a WBS task key (`ULID`/`UUID` or `WBS-1.2`/`customCode`).
///
/// - `ULID`/`UUID` values pass through directly without calling `/resolve`.
/// - `WBS-*`, reserved prefixes, or bare numeric keys always call `/resolve?entityType=wbs_task`.
/// - Other identifiers try `/resolve?entityType=wbs_task` first and fall back to the raw ID
///   only on `not_found` when `fallback_direct_id` is true (for synthetic test IDs).
pub(crate) fn resolve_wbs_key(
    client: &RemoteHttpClient,
    plan_id: &str,
    raw_key: &str,
    fallback_direct_id: bool,
) -> Result<ResolvedEntityKey, CliError> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed(
            "WBS task key or ID must not be empty",
        ));
    }
    if is_ulid_or_uuid(trimmed) {
        return Ok(ResolvedEntityKey {
            id: trimmed.to_string(),
            human_key: None,
            title: None,
            row_version: None,
        });
    }

    let must_use_resolve =
        has_reserved_human_key_prefix(trimmed) || is_bare_digits_or_dots(trimmed);

    match call_resolve_endpoint(client, plan_id, trimmed, "wbs_task") {
        Ok(res) => Ok(ResolvedEntityKey {
            id: res.entity_id,
            human_key: Some(res.human_key),
            title: Some(res.title),
            row_version: res.row_version,
        }),
        Err(err) if !must_use_resolve && fallback_direct_id && err.code == ErrorCode::NotFound => {
            Ok(ResolvedEntityKey {
                id: trimmed.to_string(),
                human_key: None,
                title: None,
                row_version: None,
            })
        }
        Err(err) => Err(err),
    }
}

/// Resolve an execution task key (`ULID`/`UUID` or `TASK-12`).
pub(crate) fn resolve_execution_task_key(
    client: &RemoteHttpClient,
    plan_id: &str,
    raw_key: &str,
) -> Result<ResolvedEntityKey, CliError> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed(
            "Execution task key or ID must not be empty",
        ));
    }
    if is_ulid_or_uuid(trimmed) {
        return Ok(ResolvedEntityKey {
            id: trimmed.to_string(),
            human_key: None,
            title: None,
            row_version: None,
        });
    }
    if has_reserved_human_key_prefix(trimmed) || is_bare_digits_or_dots(trimmed) {
        let res = call_resolve_endpoint(client, plan_id, trimmed, "execution_task")?;
        return Ok(ResolvedEntityKey {
            id: res.entity_id,
            human_key: Some(res.human_key),
            title: Some(res.title),
            row_version: res.row_version,
        });
    }
    Ok(ResolvedEntityKey {
        id: trimmed.to_string(),
        human_key: None,
        title: None,
        row_version: None,
    })
}

/// Safely extract a string field from a JSON value, defaulting to `"-"`.
pub(crate) fn str_field<'a>(val: &'a Value, key: &str) -> &'a str {
    val.get(key).and_then(Value::as_str).unwrap_or("-")
}
