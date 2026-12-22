//! Reusable remote v2 HTTP API client (`ureq`/rustls) and runtime context (`BL-CLI-011`).
//!
//! Shared across Wave 1 (`login`/`logout`/`whoami`/`auth`/`doctor`) and Wave 2 domain commands
//! (`cmd_core`/`cmd_work`/`cmd_gov`) to enforce Bearer authentication, `clientOpId` idempotency,
//! stable error mapping, English error normalization (`INV-CLI-EN`), and `xp_pat_` redaction.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::client_config::{load_client_config, ClientConfig, ProfileMeta};
use crate::protocol::{
    contains_hangul, resolve_client_op_id, sanitize_pat, CliError, ErrorCode, GlobalOpts,
};
use crate::secret_store::{resolve_auth_token, ResolvedAuthToken, SecretStore};

/// Default HTTP timeout in seconds.
pub(crate) const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 20;

/// Idle timeout per socket read/write for file transfers. A total deadline would cut off
/// large uploads/downloads on slow links, so transfers only fail when the connection stalls.
const TRANSFER_IDLE_TIMEOUT_SECS: u64 = 60;

/// Body cap for binary downloads. ureq defaults to 10 MB, below the server's attachment limit.
const MAX_BINARY_BODY_BYTES: u64 = 512 * 1024 * 1024;

fn with_transfer_timeouts<B>(req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
    req.config()
        .timeout_global(None)
        .timeout_connect(Some(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS)))
        .timeout_per_read(Some(Duration::from_secs(TRANSFER_IDLE_TIMEOUT_SECS)))
        .timeout_per_write(Some(Duration::from_secs(TRANSFER_IDLE_TIMEOUT_SECS)))
        .build()
}

/// Binary download response (used by `doc file download`).
#[derive(Debug, Clone)]
pub(crate) struct BinaryResponse {
    pub(crate) bytes: Vec<u8>,
    pub(crate) content_type: Option<String>,
    pub(crate) content_disposition: Option<String>,
    pub(crate) etag: Option<String>,
    pub(crate) transform: Option<String>,
}

/// Remote `XPlanFlow` v2 HTTP API client.
#[derive(Clone)]
pub(crate) struct RemoteHttpClient {
    base_url: String,
    pat: Option<String>,
    client_op_id: Option<String>,
    locale: Option<String>,
    agent: ureq::Agent,
}

impl fmt::Debug for RemoteHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteHttpClient")
            .field("base_url", &self.base_url)
            .field("pat_configured", &self.pat.is_some())
            .field("client_op_id", &self.client_op_id)
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

impl RemoteHttpClient {
    pub(crate) fn new(base_url: impl Into<String>, pat: Option<String>) -> Self {
        let normalized_url = base_url.into().trim().trim_end_matches('/').to_string();
        let clean_pat = pat.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS)))
            .http_status_as_error(false)
            .build();
        Self {
            base_url: normalized_url,
            pat: clean_pat,
            client_op_id: None,
            locale: None,
            agent: ureq::Agent::new_with_config(cfg),
        }
    }

    pub(crate) fn with_client_op_id(mut self, client_op_id: Option<String>) -> Self {
        self.client_op_id = client_op_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub(crate) fn with_locale(mut self, locale: Option<String>) -> Self {
        self.locale = locale
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    #[allow(dead_code)]
    pub(crate) fn with_timeout(mut self, timeout: Duration) -> Self {
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build();
        self.agent = ureq::Agent::new_with_config(cfg);
        self
    }

    #[allow(dead_code)]
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the `clientOpId` for the current request (auto-generates `UUIDv7` if unset).
    pub(crate) fn next_client_op_id(&self) -> String {
        resolve_client_op_id(self.client_op_id.as_deref())
    }

    /// Injects `clientOpId` into a JSON object body if not already present.
    #[allow(dead_code)]
    pub(crate) fn attach_client_op_id(&self, body: &mut Value) -> String {
        let op_id = self.next_client_op_id();
        if let Value::Object(map) = body {
            map.entry("clientOpId".to_string())
                .or_insert_with(|| Value::String(op_id.clone()));
        }
        op_id
    }

    fn redact(&self, raw: &str) -> String {
        let first = match self.pat.as_deref() {
            Some(secret) if !secret.is_empty() => raw.replace(secret, "xp_pat_***"),
            _ => raw.to_string(),
        };
        sanitize_pat(&first)
    }

    fn require_auth_header(&self) -> Result<String, CliError> {
        let Some(token) = self.pat.as_deref() else {
            return Err(CliError::auth_required(
                "Authentication token is not configured",
            ));
        };
        Ok(format!("Bearer {token}"))
    }

    fn full_url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        }
    }

    pub(crate) fn get_json(&self, path: &str) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        self.send_json("GET", path, Some(&auth), None, &[])
    }

    pub(crate) fn get_json_unauthenticated(&self, path: &str) -> Result<Value, CliError> {
        self.send_json("GET", path, None, None, &[])
    }

    pub(crate) fn post_json(&self, path: &str, body: Option<&Value>) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        let op_id = self.next_client_op_id();
        self.send_json(
            "POST",
            path,
            Some(&auth),
            body,
            &[("X-Client-Op-Id", &op_id)],
        )
    }

    pub(crate) fn post_json_unauthenticated(
        &self,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CliError> {
        self.send_json("POST", path, None, body, &[])
    }

    #[allow(dead_code)]
    pub(crate) fn patch_json(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        let op_id = self.next_client_op_id();
        self.send_json(
            "PATCH",
            path,
            Some(&auth),
            Some(body),
            &[("X-Client-Op-Id", &op_id)],
        )
    }

    #[allow(dead_code)]
    pub(crate) fn put_json(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        let op_id = self.next_client_op_id();
        self.send_json(
            "PUT",
            path,
            Some(&auth),
            Some(body),
            &[("X-Client-Op-Id", &op_id)],
        )
    }

    pub(crate) fn delete_json(&self, path: &str) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        self.send_json("DELETE", path, Some(&auth), None, &[])
    }

    /// Authenticated JSON request with extra headers (e.g. `X-Reauth-Token` for T3 commands).
    #[allow(dead_code)]
    pub(crate) fn request_json_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        self.send_json(method, path, Some(&auth), body, extra_headers)
    }

    /// Unauthenticated JSON request with extra headers (e.g. `xplan api GET /healthz`).
    pub(crate) fn request_json_unauthenticated_with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, CliError> {
        self.send_json(method, path, None, body, extra_headers)
    }

    /// Binary download helper (used by `doc file download`).
    #[allow(dead_code)]
    pub(crate) fn get_bytes(&self, path: &str) -> Result<BinaryResponse, CliError> {
        let auth = self.require_auth_header()?;
        let url = self.full_url(path);
        let mut req = with_transfer_timeouts(self.agent.get(&url)).header("Authorization", &auth);
        if let Some(locale) = self.locale.as_deref() {
            req = req.header("Accept-Language", locale);
        }
        let mut resp = req.call().map_err(|err| {
            CliError::api_error(self.redact(&format!("Failed to connect to remote server: {err}")))
                .with_hint("Check network connectivity and the --host URL")
        })?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_disposition = resp
            .headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let transform = resp
            .headers()
            .get("x-xplanflow-transform")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let retry_after = extract_retry_after(&resp);

        if !(200..300).contains(&status) {
            let body_text = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(self.map_http_error(status, &body_text, retry_after));
        }

        let bytes = resp
            .body_mut()
            .with_config()
            .limit(MAX_BINARY_BODY_BYTES)
            .read_to_vec()
            .map_err(|err| {
                CliError::api_error(
                    self.redact(&format!("Failed to read binary response body: {err}")),
                )
                .with_http_status(status)
            })?;
        Ok(BinaryResponse {
            bytes,
            content_type,
            content_disposition,
            etag,
            transform,
        })
    }

    /// Multipart file upload helper (used by `doc file upload`; adheres to no-DB-BLOB boundary).
    #[allow(dead_code)]
    pub(crate) fn post_multipart(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        file_field: &str,
        filename: &str,
        content_type: &str,
        file_bytes: &[u8],
    ) -> Result<Value, CliError> {
        let auth = self.require_auth_header()?;
        let url = self.full_url(path);
        let boundary = format!("----xplanflow-boundary-{}", Uuid::now_v7().simple());
        let body = build_multipart_body(
            &boundary,
            fields,
            file_field,
            filename,
            content_type,
            file_bytes,
        );
        let op_id = self.next_client_op_id();
        let mut req = with_transfer_timeouts(self.agent.post(&url))
            .header("Accept", "application/json")
            .header("Authorization", &auth)
            .header("X-Client-Op-Id", &op_id)
            .header(
                "Content-Type",
                &format!("multipart/form-data; boundary={boundary}"),
            );
        if let Some(locale) = self.locale.as_deref() {
            req = req.header("Accept-Language", locale);
        }

        let mut resp = req.send(&body[..]).map_err(|err| {
            CliError::api_error(self.redact(&format!("File upload request failed: {err}")))
                .with_hint("Check network connectivity and the server file size limit")
        })?;
        let status = resp.status().as_u16();
        let retry_after = extract_retry_after(&resp);
        let text = self.read_text_body(&mut resp, status)?;
        self.parse_json_response(status, &text, retry_after)
    }

    fn send_json(
        &self,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, CliError> {
        let url = self.full_url(path);
        let result = match method {
            "GET" => {
                let mut req = self.agent.get(&url).header("Accept", "application/json");
                if let Some(auth) = auth_header {
                    req = req.header("Authorization", auth);
                }
                if let Some(locale) = self.locale.as_deref() {
                    req = req.header("Accept-Language", locale);
                }
                for (k, v) in extra_headers {
                    req = req.header(*k, *v);
                }
                req.call()
            }
            "DELETE" => {
                let mut req = self.agent.delete(&url).header("Accept", "application/json");
                if let Some(auth) = auth_header {
                    req = req.header("Authorization", auth);
                }
                if let Some(locale) = self.locale.as_deref() {
                    req = req.header("Accept-Language", locale);
                }
                for (k, v) in extra_headers {
                    req = req.header(*k, *v);
                }
                req.call()
            }
            "POST" | "PATCH" | "PUT" => {
                let payload = match body {
                    Some(v) => serde_json::to_vec(v).map_err(|err| {
                        CliError::validation_failed(format!(
                            "Failed to serialize request JSON: {err}"
                        ))
                    })?,
                    None => b"{}".to_vec(),
                };
                let mut req = match method {
                    "POST" => self.agent.post(&url),
                    "PATCH" => self.agent.patch(&url),
                    _ => self.agent.put(&url),
                }
                .header("Accept", "application/json")
                .header("Content-Type", "application/json");
                if let Some(auth) = auth_header {
                    req = req.header("Authorization", auth);
                }
                if let Some(locale) = self.locale.as_deref() {
                    req = req.header("Accept-Language", locale);
                }
                for (k, v) in extra_headers {
                    req = req.header(*k, *v);
                }
                req.send(&payload[..])
            }
            other => {
                return Err(CliError::api_error(format!(
                    "Unsupported HTTP method: {other}"
                )));
            }
        };

        let mut resp = result.map_err(|err| {
            CliError::api_error(
                self.redact(&format!("Failed to connect to remote API ({url}): {err}")),
            )
            .with_hint("Verify server availability and your --host / XPLAN_API_URL settings")
        })?;
        let status = resp.status().as_u16();
        let retry_after = extract_retry_after(&resp);
        let text = self.read_text_body(&mut resp, status)?;
        self.parse_json_response(status, &text, retry_after)
    }

    fn read_text_body(
        &self,
        resp: &mut ureq::http::Response<ureq::Body>,
        status: u16,
    ) -> Result<String, CliError> {
        match resp.body_mut().read_to_string() {
            Ok(text) => Ok(text),
            // An unreadable error body still maps to a useful status-based error.
            Err(_) if !(200..300).contains(&status) => Ok(String::new()),
            Err(err) => Err(CliError::api_error(
                self.redact(&format!("Failed to read response body: {err}")),
            )
            .with_http_status(status)),
        }
    }

    fn parse_json_response(
        &self,
        status: u16,
        body: &str,
        retry_after: Option<u64>,
    ) -> Result<Value, CliError> {
        if (200..300).contains(&status) {
            if body.trim().is_empty() {
                return Ok(json!({}));
            }
            return serde_json::from_str::<Value>(body).map_err(|err| {
                CliError::api_error(
                    self.redact(&format!("Failed to parse server JSON response: {err}")),
                )
                .with_http_status(status)
            });
        }
        Err(self.map_http_error(status, body, retry_after))
    }

    fn map_http_error(&self, status: u16, body: &str, retry_after_header: Option<u64>) -> CliError {
        let parsed = serde_json::from_str::<Value>(body).ok();
        let server_code = parsed
            .as_ref()
            .and_then(|v| {
                v.get("code")
                    .and_then(Value::as_str)
                    .or_else(|| v.pointer("/error/code").and_then(Value::as_str))
            })
            .map_or("", str::trim);

        let raw_message = parsed
            .as_ref()
            .and_then(|v| {
                v.get("message")
                    .and_then(Value::as_str)
                    .or_else(|| v.pointer("/error/message").and_then(Value::as_str))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let raw_hint = parsed
            .as_ref()
            .and_then(|v| {
                v.get("hint")
                    .and_then(Value::as_str)
                    .or_else(|| v.pointer("/error/hint").and_then(Value::as_str))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (code, canonical_message, default_hint) =
            canonical_http_error(status, server_code, raw_message);

        let mut details_map = extract_structured_details(parsed.as_ref());
        let synthesized_message = synthesize_structured_error_message(status, &details_map);

        // Preserve actionable English server messages verbatim; normalize Hangul or missing messages
        // using structured details (`field`, `allowedValues`, `reason`) before falling back (`INV-CLI-EN`).
        let (message, normalized) = match raw_message {
            Some(msg) => {
                let redacted = self.redact(msg);
                if contains_hangul(&redacted) {
                    (
                        synthesized_message.unwrap_or_else(|| canonical_message.clone()),
                        true,
                    )
                } else {
                    (redacted, false)
                }
            }
            None => (
                synthesized_message.unwrap_or_else(|| canonical_message.clone()),
                true,
            ),
        };

        let structured_hint = synthesize_structured_hint(&details_map);
        let resolved_hint = raw_hint
            .map(|h| self.redact(h))
            .filter(|h| !contains_hangul(h))
            .or(structured_hint)
            .or_else(|| default_hint.map(str::to_string));

        if code == ErrorCode::RateLimited {
            let retry_secs = retry_after_header.or_else(|| {
                parsed
                    .as_ref()
                    .and_then(|v| v.get("retryAfterSecs").and_then(Value::as_u64))
            });
            if let Some(secs) = retry_secs {
                details_map.insert("retryAfterSecs".to_string(), json!(secs));
            }
        }
        if normalized || !details_map.is_empty() {
            if !server_code.is_empty() {
                details_map
                    .entry("serverCode".to_string())
                    .or_insert_with(|| Value::String(server_code.to_string()));
            }
            details_map
                .entry("httpStatus".to_string())
                .or_insert_with(|| json!(status));
        }

        let mut err = CliError::new(code, message).with_http_status(status);
        if let Some(hint) = resolved_hint {
            err = err.with_hint(hint);
        }
        if !details_map.is_empty() {
            let sanitized = sanitize_details_value(
                &Value::Object(details_map),
                &canonical_message,
                default_hint,
            );
            err = err.with_details(&sanitized);
        }
        err
    }
}

fn canonical_http_error(
    status: u16,
    server_code: &str,
    raw_message: Option<&str>,
) -> (ErrorCode, String, Option<&'static str>) {
    match status {
        400 => {
            let msg = if server_code.is_empty()
                || matches!(server_code, "validation_error" | "validation_failed")
            {
                "Request validation failed (HTTP 400)".to_string()
            } else {
                format!("Request validation failed ({server_code}) (HTTP 400)")
            };
            (
                ErrorCode::ValidationFailed,
                msg,
                Some("Verify command arguments and JSON payload using `xplan schema <command>`"),
            )
        }
        413 => (
            ErrorCode::ValidationFailed,
            "Request payload exceeds the server size limit (HTTP 413)".to_string(),
            Some("Reduce the payload or attachment file size and retry"),
        ),
        401 => canonical_auth_error(server_code),
        403 => {
            let lower_code = server_code.to_ascii_lowercase();
            let lower_raw = raw_message.unwrap_or("").to_ascii_lowercase();
            let msg = if lower_raw.contains("cost.edit") {
                "Access denied: S4 financial permission (cost.edit) is required (HTTP 403)"
                    .to_string()
            } else if lower_code.contains("cost")
                || lower_code.contains("s4")
                || lower_raw.contains("cost.view")
            {
                "Access denied: S4 financial permission (cost.view) is required (HTTP 403)"
                    .to_string()
            } else {
                "Access denied: insufficient permissions or token scope (HTTP 403)".to_string()
            };
            (
                ErrorCode::Forbidden,
                msg,
                Some("Check workspace/plan permissions, PAT scopes, or S4 cost.view access"),
            )
        }
        404 => (
            ErrorCode::NotFound,
            "Requested resource was not found (HTTP 404)".to_string(),
            Some("Verify the workspace, plan, or resource ID and try again"),
        ),
        409 => canonical_conflict_error(server_code),
        410 => (
            ErrorCode::NotFound,
            "Requested resource is no longer available (HTTP 410)".to_string(),
            Some("The share link, invite, or token has expired or been revoked"),
        ),
        429 => (
            ErrorCode::RateLimited,
            "Rate limit exceeded (HTTP 429)".to_string(),
            Some("Too many requests. Wait before retrying"),
        ),
        500..=599 => (
            ErrorCode::ApiError,
            format!("Remote server error (HTTP {status})"),
            Some("Check remote server health with `xplan doctor`"),
        ),
        _ => (
            ErrorCode::ApiError,
            format!("Remote API request failed (HTTP {status})"),
            Some("Check remote server health with `xplan doctor`"),
        ),
    }
}

fn canonical_auth_error(server_code: &str) -> (ErrorCode, String, Option<&'static str>) {
    match server_code {
        "auth_required" => (
            ErrorCode::AuthRequired,
            "Authentication is required for this endpoint (HTTP 401)".to_string(),
            Some("Run `xplan auth login --host <URL>` or set the XPLAN_PAT environment variable"),
        ),
        "reauth_required" => (
            ErrorCode::AuthError,
            "Recent re-authentication is required for this privileged operation (HTTP 401)"
                .to_string(),
            Some("Run `xplan auth reauth` and pass the issued --reauth-token"),
        ),
        _ => (
            ErrorCode::AuthError,
            "Authentication failed: token is invalid, expired, or revoked (HTTP 401)".to_string(),
            Some("Token is expired or revoked. Re-authenticate with `xplan auth login`"),
        ),
    }
}

fn canonical_conflict_error(server_code: &str) -> (ErrorCode, String, Option<&'static str>) {
    match server_code {
        "ambiguous_key" => (
            ErrorCode::AmbiguousKey,
            "Multiple resources matched the provided key (HTTP 409)".to_string(),
            Some("Specify an exact ULID from the returned candidates list"),
        ),
        "cycle_detected" => (
            ErrorCode::InvariantViolation,
            "Operation rejected: dependency cycle detected (HTTP 409)".to_string(),
            Some("Inspect details.cycle and remove the circular dependency before retrying"),
        ),
        "conflict" => (
            ErrorCode::InvariantViolation,
            "Conflict with the current resource state (HTTP 409)".to_string(),
            Some("Refresh the latest resource state and retry the operation"),
        ),
        _ => {
            let msg = if server_code.is_empty() || server_code == "invariant_violation" {
                "Operation rejected due to a domain invariant violation (HTTP 409)".to_string()
            } else {
                format!("Operation rejected ({server_code}) (HTTP 409)")
            };
            (
                ErrorCode::InvariantViolation,
                msg,
                Some("Review the resource constraints and server details before retrying"),
            )
        }
    }
}

fn extract_structured_details(parsed: Option<&Value>) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    let Some(root) = parsed else {
        return map;
    };

    if let Some(Value::Object(existing)) = root
        .get("details")
        .or_else(|| root.pointer("/error/details"))
    {
        for (k, v) in existing {
            map.insert(k.clone(), v.clone());
        }
    }

    for key in [
        "candidates",
        "cycle",
        "retryAfterSecs",
        "field",
        "fields",
        "allowedValues",
        "reason",
        "received",
        "expected",
        "conflicts",
        "missing",
    ] {
        if !map.contains_key(key) {
            if let Some(val) = root
                .get(key)
                .or_else(|| root.pointer(&format!("/error/{key}")))
            {
                map.insert(key.to_string(), val.clone());
            }
        }
    }

    map
}

fn english_detail_str<'a>(map: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !contains_hangul(s))
}

fn english_allowed_values(map: &serde_json::Map<String, Value>) -> Vec<String> {
    map.get("allowedValues")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !contains_hangul(s))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn synthesize_structured_error_message(
    status: u16,
    details: &serde_json::Map<String, Value>,
) -> Option<String> {
    let field = english_detail_str(details, "field");
    let reason = english_detail_str(details, "reason");
    let allowed = english_allowed_values(details);

    match (field, allowed.is_empty(), reason) {
        (Some(f), false, _) => Some(format!(
            "Invalid value for '{f}'. Allowed values: {} (HTTP {status})",
            allowed.join(", ")
        )),
        (Some(f), true, Some(r)) => {
            Some(format!("Validation failed for '{f}': {r} (HTTP {status})"))
        }
        (None, false, _) => Some(format!(
            "Invalid parameter value. Allowed values: {} (HTTP {status})",
            allowed.join(", ")
        )),
        (None, true, Some(r)) => Some(format!("Request validation failed: {r} (HTTP {status})")),
        _ => None,
    }
}

fn synthesize_structured_hint(details: &serde_json::Map<String, Value>) -> Option<String> {
    let allowed = english_allowed_values(details);
    if allowed.is_empty() {
        return None;
    }
    match english_detail_str(details, "field") {
        Some(f) => Some(format!("Allowed values for '{f}': {}", allowed.join(", "))),
        None => Some(format!("Allowed values: {}", allowed.join(", "))),
    }
}

fn sanitize_details_value(value: &Value, canonical_msg: &str, default_hint: Option<&str>) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let next_val = match v {
                    Value::String(s) if contains_hangul(s) => {
                        if k == "hint" {
                            Value::String(default_hint.unwrap_or(canonical_msg).to_string())
                        } else {
                            Value::String(canonical_msg.to_string())
                        }
                    }
                    Value::Array(items)
                        if matches!(k.as_str(), "errors" | "messages" | "details") =>
                    {
                        Value::Array(
                            items
                                .iter()
                                .map(|item| match item {
                                    Value::String(s) if contains_hangul(s) => {
                                        Value::String(canonical_msg.to_string())
                                    }
                                    other => {
                                        sanitize_details_value(other, canonical_msg, default_hint)
                                    }
                                })
                                .collect(),
                        )
                    }
                    other => sanitize_details_value(other, canonical_msg, default_hint),
                };
                out.insert(k.clone(), next_val);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| sanitize_details_value(item, canonical_msg, default_hint))
                .collect(),
        ),
        Value::String(s) if contains_hangul(s) => Value::String(canonical_msg.to_string()),
        other => other.clone(),
    }
}

fn extract_retry_after<T>(resp: &ureq::http::Response<T>) -> Option<u64> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

#[allow(dead_code)]
fn build_multipart_body(
    boundary: &str,
    fields: &[(&str, &str)],
    file_field: &str,
    filename: &str,
    content_type: &str,
    file_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(file_bytes.len() + 256);
    for (name, val) in fields {
        let safe_name = name.replace('"', "_");
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        out.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{safe_name}\"\r\n\r\n").as_bytes(),
        );
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let safe_file_field = file_field.replace('"', "_");
    let safe_filename = filename.replace(['"', '\r', '\n'], "_");
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"{safe_file_field}\"; filename=\"{safe_filename}\"\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
    out.extend_from_slice(file_bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

/// Runtime context shared by Wave 1/Wave 2 commands to resolve profiles, context IDs, and clients.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct ClientRuntime<'a> {
    pub(crate) globals: &'a GlobalOpts,
    pub(crate) config_path: PathBuf,
    pub(crate) config: ClientConfig,
    pub(crate) env_pat: Option<String>,
    pub(crate) secret_store: &'a dyn SecretStore,
}

#[allow(dead_code)]
impl<'a> ClientRuntime<'a> {
    pub(crate) fn load(
        globals: &'a GlobalOpts,
        config_path: PathBuf,
        env_pat: Option<String>,
        secret_store: &'a dyn SecretStore,
    ) -> Result<Self, CliError> {
        let config = load_client_config(&config_path)?;
        Ok(Self {
            globals,
            config_path,
            config,
            env_pat,
            secret_store,
        })
    }

    pub(crate) fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub(crate) fn active_profile_name(&self) -> &str {
        self.config
            .effective_profile_name(self.globals.profile.as_deref())
    }

    pub(crate) fn active_profile_meta(&self) -> Option<&ProfileMeta> {
        self.config.get_profile(self.active_profile_name())
    }

    pub(crate) fn resolve_host(&self) -> Option<String> {
        self.globals
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.active_profile_meta()
                    .map(|p| p.api_base_url.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    }

    pub(crate) fn require_host(&self) -> Result<String, CliError> {
        self.resolve_host().ok_or_else(|| {
            CliError::missing_context("Remote XPlanFlow API server URL (--host) is not configured")
                .with_hint(
                    "Run `xplan auth login --host https://app.xplanflow.com` or set XPLAN_API_URL",
                )
        })
    }

    pub(crate) fn resolve_workspace_id(&self) -> Option<String> {
        self.globals
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.active_profile_meta()
                    .and_then(|p| p.workspace_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }

    pub(crate) fn require_workspace_id(&self) -> Result<String, CliError> {
        self.resolve_workspace_id().ok_or_else(|| {
            CliError::missing_context("Target workspace (--workspace) is not specified")
                .with_hint("Pass --workspace <ID> or set the XPLAN_WORKSPACE environment variable")
        })
    }

    pub(crate) fn resolve_plan_id(&self) -> Option<String> {
        self.globals
            .plan
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.active_profile_meta()
                    .and_then(|p| p.plan_id.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }

    pub(crate) fn require_plan_id(&self) -> Result<String, CliError> {
        self.resolve_plan_id().ok_or_else(|| {
            CliError::missing_context("Target plan (--plan) is not specified")
                .with_hint("Pass --plan <ID> or set the XPLAN_PLAN environment variable")
        })
    }

    pub(crate) fn resolve_token(&self) -> Result<ResolvedAuthToken, CliError> {
        resolve_auth_token(
            self.env_pat.as_deref(),
            self.active_profile_name(),
            self.secret_store,
        )
    }

    pub(crate) fn authenticated_client(
        &self,
    ) -> Result<(RemoteHttpClient, ResolvedAuthToken), CliError> {
        let host = self.require_host()?;
        let token = self.resolve_token()?;
        let client = RemoteHttpClient::new(host, Some(token.token.clone()))
            .with_client_op_id(self.globals.client_op_id.clone())
            .with_locale(self.globals.locale.clone());
        Ok((client, token))
    }

    pub(crate) fn public_client(&self) -> Result<RemoteHttpClient, CliError> {
        let host = self.require_host()?;
        Ok(RemoteHttpClient::new(host, None).with_locale(self.globals.locale.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Multipart;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};

    async fn spawn_test_server(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        if let Ok(listener) = listener {
            let addr = listener.local_addr().ok();
            assert!(addr.is_some());
            if let Some(addr) = addr {
                tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                });
                return format!("http://{addr}");
            }
        }
        String::new()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_client_maps_status_codes_and_sanitizes_pat() {
        let app = Router::new()
            .route(
                "/api/v2/echo-headers",
                post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let op_id = headers
                        .get("x-client-op-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Json(json!({
                        "hasBearer": auth.starts_with("Bearer "),
                        "clientOpId": op_id,
                        "body": body,
                    }))
                }),
            )
            .route(
                "/api/v2/err-401",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "code": "unauthorized", "message": "bad token xp_pat_SecretLeak99" })),
                    )
                }),
            )
            .route(
                "/api/v2/err-403",
                get(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "code": "forbidden", "message": "no cost.view" })),
                    )
                }),
            )
            .route(
                "/api/v2/err-409-ambig",
                get(|| async {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "code": "ambiguous_key",
                            "message": "multiple matches",
                            "candidates": ["01A", "01B"]
                        })),
                    )
                }),
            )
            .route(
                "/api/v2/err-429",
                get(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "30")],
                        Json(json!({ "code": "rate_limited", "message": "too many" })),
                    )
                }),
            )
            .route(
                "/api/v2/upload",
                post(|mut mp: Multipart| async move {
                    let mut fields = Vec::new();
                    let mut file_len = 0usize;
                    while let Ok(Some(field)) = mp.next_field().await {
                        let name = field.name().unwrap_or("").to_string();
                        if name == "file" {
                            if let Ok(bytes) = field.bytes().await {
                                file_len = bytes.len();
                            }
                        } else if let Ok(text) = field.text().await {
                            fields.push((name, text));
                        }
                    }
                    Json(json!({ "fields": fields, "fileLen": file_len }))
                }),
            );

        let base = spawn_test_server(app).await;
        let result = tokio::task::spawn_blocking(move || {
            let client = RemoteHttpClient::new(base, Some("xp_pat_SecretLeak99".to_string()));
            assert!(!format!("{client:?}").contains("SecretLeak99"));

            let echoed = client.post_json("/api/v2/echo-headers", Some(&json!({"hello": "world"})));
            assert!(echoed.is_ok());
            if let Ok(v) = echoed {
                assert_eq!(v["hasBearer"], true);
                assert!(!v["clientOpId"].as_str().unwrap_or("").is_empty());
            }

            let e401 = client.get_json("/api/v2/err-401");
            assert_eq!(
                e401.as_ref().err().map(|e| e.code),
                Some(ErrorCode::AuthError)
            );
            if let Err(err) = e401 {
                assert!(!err.message.contains("SecretLeak99"));
                assert!(err.message.contains("xp_pat_***"));
            }

            let e403 = client.get_json("/api/v2/err-403");
            assert_eq!(e403.err().map(|e| e.code), Some(ErrorCode::Forbidden));

            let e409 = client.get_json("/api/v2/err-409-ambig");
            assert_eq!(
                e409.as_ref().err().map(|e| e.code),
                Some(ErrorCode::AmbiguousKey)
            );
            if let Err(err) = e409 {
                assert_eq!(
                    err.details
                        .as_ref()
                        .and_then(|d| d["candidates"].as_array())
                        .map(Vec::len),
                    Some(2)
                );
            }

            let e429 = client.get_json("/api/v2/err-429");
            assert_eq!(
                e429.as_ref().err().map(|e| e.code),
                Some(ErrorCode::RateLimited)
            );
            if let Err(err) = e429 {
                assert_eq!(
                    err.details
                        .as_ref()
                        .and_then(|d| d["retryAfterSecs"].as_u64()),
                    Some(30)
                );
            }

            let up = client.post_multipart(
                "/api/v2/upload",
                &[("entityType", "wbs_task")],
                "file",
                "spec.txt",
                "text/plain",
                b"hello multipart",
            );
            assert!(up.is_ok());
            if let Ok(v) = up {
                assert_eq!(v["fileLen"], 15);
            }
        })
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn large_binary_download_succeeds_and_oversized_json_is_an_error() {
        const BIG: usize = 12 * 1024 * 1024;
        let app = Router::new()
            .route("/api/v2/big-file", get(|| async { vec![7u8; BIG] }))
            .route(
                "/api/v2/big-json",
                get(|| async {
                    (
                        [("content-type", "application/json")],
                        format!("{{\"pad\":\"{}\"}}", "x".repeat(BIG)),
                    )
                }),
            );
        let base = spawn_test_server(app).await;
        let result = tokio::task::spawn_blocking(move || {
            let client = RemoteHttpClient::new(base, Some("xp_pat_Test".to_string()));
            let file = client.get_bytes("/api/v2/big-file");
            assert_eq!(file.as_ref().map(|r| r.bytes.len()).ok(), Some(BIG));
            let json = client.get_json("/api/v2/big-json");
            assert!(
                json.as_ref()
                    .is_err_and(|e| e.message.contains("Failed to read response body")),
                "{json:?}"
            );
        })
        .await;
        assert!(result.is_ok());
    }

    #[test]
    fn map_http_error_normalizes_korean_server_payloads_to_english() {
        let client = RemoteHttpClient::new("https://plan.example.com", None);

        let cases: &[(u16, &str, Option<u64>, ErrorCode)] = &[
            (
                400,
                r#"{"code":"validation_failed","message":"필수 입력 필드가 누락되었습니다","hint":"입력 값을 확인하세요","details":{"field":"title","message":"제목은 비어 있을 수 없습니다"}}"#,
                None,
                ErrorCode::ValidationFailed,
            ),
            (
                401,
                r#"{"code":"unauthorized","message":"인증 토큰이 만료되었거나 유효하지 않습니다"}"#,
                None,
                ErrorCode::AuthError,
            ),
            (
                403,
                r#"{"code":"s4_cost_view_required","message":"재무 정보 조회 권한(cost.view)이 없습니다"}"#,
                None,
                ErrorCode::Forbidden,
            ),
            (
                404,
                r#"{"code":"not_found","message":"요청한 플랜을 찾을 수 없습니다"}"#,
                None,
                ErrorCode::NotFound,
            ),
            (
                409,
                r#"{"code":"cycle_detected","message":"선후행 순환 의존성이 감지되었습니다","details":{"cycle":["T1","T2","T1"],"message":"순환 참조 불가"}}"#,
                None,
                ErrorCode::InvariantViolation,
            ),
            (
                409,
                r#"{"code":"ambiguous_key","message":"중복된 키가 여러 개 발견되었습니다","candidates":["01A","01B"]}"#,
                None,
                ErrorCode::AmbiguousKey,
            ),
            (
                429,
                r#"{"code":"rate_limited","message":"요청 한도를 초과했습니다","retryAfterSecs":45}"#,
                Some(45),
                ErrorCode::RateLimited,
            ),
            (
                500,
                r#"{"code":"internal_error","message":"서버 내부 오류가 발생했습니다"}"#,
                None,
                ErrorCode::ApiError,
            ),
        ];

        for (status, body, retry_after, expected_code) in cases {
            let err = client.map_http_error(*status, body, *retry_after);
            assert_eq!(err.code, *expected_code, "status={status}");
            assert_eq!(err.http_status, Some(*status));
            assert!(!err.message.trim().is_empty());
            assert!(
                !contains_hangul(&err.message),
                "Hangul leaked into message for status={status}: {}",
                err.message
            );
            assert!(err.hint.as_deref().is_some_and(|h| !h.trim().is_empty()));
            if let Some(ref hint) = err.hint {
                assert!(
                    !contains_hangul(hint),
                    "Hangul leaked into hint for status={status}: {hint}"
                );
            }
            let serialized = err.to_json_string();
            assert!(
                !contains_hangul(&serialized),
                "Hangul leaked into JSON for status={status}: {serialized}"
            );
            assert_eq!(
                err.details
                    .as_ref()
                    .and_then(|d| d.get("httpStatus").and_then(Value::as_u64)),
                Some(u64::from(*status))
            );
        }
    }

    #[test]
    fn map_http_error_preserves_structured_details_and_scrubs_hangul() {
        let client = RemoteHttpClient::new("https://plan.example.com", None);

        let cycle_err = client.map_http_error(
            409,
            r#"{"code":"cycle_detected","message":"순환 의존성 오류","details":{"cycle":["T1","T2","T1"],"message":"순환 경로 감지"}}"#,
            None,
        );
        let cycle_details = cycle_err.details.as_ref();
        assert_eq!(
            cycle_details.and_then(|d| d.get("serverCode").and_then(Value::as_str)),
            Some("cycle_detected")
        );
        assert_eq!(
            cycle_details
                .and_then(|d| d.get("cycle").and_then(Value::as_array))
                .map(Vec::len),
            Some(3)
        );
        assert!(cycle_details
            .and_then(|d| d.get("message").and_then(Value::as_str))
            .is_some_and(|m| !contains_hangul(m)));

        let ambig_err = client.map_http_error(
            409,
            r#"{"code":"ambiguous_key","message":"중복 키","candidates":["01A","01B"]}"#,
            None,
        );
        assert_eq!(
            ambig_err
                .details
                .as_ref()
                .and_then(|d| d.get("candidates").and_then(Value::as_array))
                .map(Vec::len),
            Some(2)
        );

        let rl_err = client.map_http_error(
            429,
            r#"{"code":"rate_limited","message":"잠시 후 다시 시도하세요"}"#,
            Some(60),
        );
        assert_eq!(
            rl_err
                .details
                .as_ref()
                .and_then(|d| d.get("retryAfterSecs").and_then(Value::as_u64)),
            Some(60)
        );
    }

    #[test]
    fn map_http_error_preserves_english_validation_details_and_synthesizes_when_hangul() {
        let client = RemoteHttpClient::new("https://plan.example.com", None);

        // 1. Pure English validation error preserves message + structured field/allowedValues/reason
        let en_err = client.map_http_error(
            400,
            r#"{"code":"validation_error","message":"Invalid employmentType 'fullTime'. Allowed values: permanent, freelance, contract, partner","details":{"field":"employmentType","allowedValues":["permanent","freelance","contract","partner"],"reason":"invalid_enum_value"}}"#,
            None,
        );
        assert_eq!(en_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            en_err.message,
            "Invalid employmentType 'fullTime'. Allowed values: permanent, freelance, contract, partner"
        );
        assert_eq!(
            en_err.hint.as_deref(),
            Some("Allowed values for 'employmentType': permanent, freelance, contract, partner")
        );
        let en_details = en_err.details.as_ref();
        assert_eq!(
            en_details.and_then(|d| d.get("field").and_then(Value::as_str)),
            Some("employmentType")
        );
        assert_eq!(
            en_details.and_then(|d| d.get("reason").and_then(Value::as_str)),
            Some("invalid_enum_value")
        );
        assert_eq!(
            en_details
                .and_then(|d| d.get("allowedValues").and_then(Value::as_array))
                .map(Vec::len),
            Some(4)
        );
        assert!(!contains_hangul(&en_err.to_json_string()));

        // 2. Korean message WITH English structured details scrubs Hangul and synthesizes actionable English
        let ko_err = client.map_http_error(
            400,
            r#"{"code":"validation_error","message":"지원되지 않는 visibility 값입니다","details":{"field":"visibility","allowedValues":["workspace","private"],"reason":"invalid_enum_value"}}"#,
            None,
        );
        assert_eq!(ko_err.code, ErrorCode::ValidationFailed);
        assert!(ko_err.message.contains("visibility"));
        assert!(ko_err.message.contains("workspace, private"));
        assert!(!contains_hangul(&ko_err.to_json_string()));
        assert_eq!(
            ko_err
                .details
                .as_ref()
                .and_then(|d| d.get("field").and_then(Value::as_str)),
            Some("visibility")
        );
        assert_eq!(
            ko_err
                .details
                .as_ref()
                .and_then(|d| d.get("reason").and_then(Value::as_str)),
            Some("invalid_enum_value")
        );

        // 3. Hangul inside nested details arrays is scrubbed cleanly (INV-CLI-EN)
        let array_err = client.map_http_error(
            400,
            r#"{"code":"validation_error","message":"Bad field","details":{"notes":["ok","한글메모"]}}"#,
            None,
        );
        assert!(!contains_hangul(&array_err.to_json_string()));
    }
}
