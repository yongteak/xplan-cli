//! CLI protocol core, Machine Mode, stable error codes, and `xp_pat_` sanitizer (`BL-CLI-009`).
//!
//! Invariants:
//! - INV-CLI-01: Mask raw `xp_pat_` tokens in every error message, hint, and details payload.
//! - INV-CLI-02: In Machine Mode, exit 0 prints a single valid JSON value to stdout with empty stderr;
//!   exit 1 leaves stdout empty and prints a single JSON error object to stderr.

use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// Stable CLI error codes (`v0.3.0` contract).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ErrorCode {
    AuthRequired,
    AuthError,
    Forbidden,
    MissingContext,
    NotFound,
    AmbiguousKey,
    ValidationFailed,
    InvariantViolation,
    ConfirmationRequired,
    SecretStoreError,
    RateLimited,
    ApiError,
    ConfigError,
}

impl ErrorCode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AuthRequired => "auth_required",
            Self::AuthError => "auth_error",
            Self::Forbidden => "forbidden",
            Self::MissingContext => "missing_context",
            Self::NotFound => "not_found",
            Self::AmbiguousKey => "ambiguous_key",
            Self::ValidationFailed => "validation_failed",
            Self::InvariantViolation => "invariant_violation",
            Self::ConfirmationRequired => "confirmation_required",
            Self::SecretStoreError => "secret_store_error",
            Self::RateLimited => "rate_limited",
            Self::ApiError => "api_error",
            Self::ConfigError => "config_error",
        }
    }
}

/// Standard CLI error object serialized to `stderr` in Machine Mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliError {
    pub(crate) code: ErrorCode,
    pub(crate) message: String,
    pub(crate) http_status: Option<u16>,
    pub(crate) hint: Option<String>,
    pub(crate) details: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CliErrorBody<'a> {
    code: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

#[derive(Debug, Serialize)]
struct CliErrorEnvelope<'a> {
    error: CliErrorBody<'a>,
}

impl CliError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_pat(&message.into()),
            http_status: None,
            hint: None,
            details: None,
        }
    }

    pub(crate) fn auth_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthRequired, message).with_hint(
            "Run `xplan auth login --host <URL>` or set the XPLAN_PAT environment variable",
        )
    }

    pub(crate) fn auth_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AuthError, message)
    }

    #[allow(dead_code)]
    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub(crate) fn missing_context(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::MissingContext, message)
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    #[allow(dead_code)]
    pub(crate) fn ambiguous_key(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AmbiguousKey, message)
    }

    pub(crate) fn validation_failed(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed, message)
    }

    pub(crate) fn invariant_violation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvariantViolation, message)
    }

    pub(crate) fn confirmation_required(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ConfirmationRequired, message)
    }

    pub(crate) fn secret_store_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::SecretStoreError, message)
            .with_hint("In headless or CI environments, set the XPLAN_PAT environment variable")
    }

    #[allow(dead_code)]
    pub(crate) fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::RateLimited, message)
    }

    pub(crate) fn api_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ApiError, message)
    }

    pub(crate) fn config_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ConfigError, message)
    }

    pub(crate) const fn with_http_status(mut self, status: u16) -> Self {
        self.http_status = Some(status);
        self
    }

    pub(crate) fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(sanitize_pat(&hint.into()));
        self
    }

    pub(crate) fn with_details(mut self, details: &Value) -> Self {
        self.details = Some(sanitize_json_value(details));
        self
    }

    pub(crate) fn to_json_string(&self) -> String {
        let env = CliErrorEnvelope {
            error: CliErrorBody {
                code: self.code.as_str(),
                message: &self.message,
                http_status: self.http_status,
                hint: self.hint.as_deref(),
                details: self.details.as_ref(),
            },
        };
        serde_json::to_string(&env).unwrap_or_else(|_| {
            format!(
                r#"{{"error":{{"code":"{}","message":"serialization error"}}}}"#,
                self.code.as_str()
            )
        })
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.as_str(), self.message)?;
        if let Some(hint) = &self.hint {
            write!(f, "\nhint: {hint}")?;
        }
        Ok(())
    }
}

impl std::error::Error for CliError {}

impl From<io::Error> for CliError {
    fn from(value: io::Error) -> Self {
        Self::config_error(format!("I/O error: {value}"))
    }
}

/// Returns `true` if `text` contains any Korean Hangul syllable or Jamo character (`INV-CLI-EN`).
pub(crate) fn contains_hangul(text: &str) -> bool {
    text.chars().any(|c| {
        ('\u{AC00}'..='\u{D7A3}').contains(&c)
            || ('\u{3130}'..='\u{318F}').contains(&c)
            || ('\u{1100}'..='\u{11FF}').contains(&c)
            || ('\u{A960}'..='\u{A97F}').contains(&c)
            || ('\u{D7B0}'..='\u{D7FF}').contains(&c)
    })
}

/// Masks every `xp_pat_[A-Za-z0-9_-]+` token string as `xp_pat_***` (`INV-CLI-01`).
pub(crate) fn sanitize_pat(input: &str) -> String {
    const PREFIX: &str = "xp_pat_";
    if !input.contains(PREFIX) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if input[i..].starts_with(PREFIX) {
            let after_prefix = i + PREFIX.len();
            let mut end = after_prefix;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end > after_prefix {
                out.push_str("xp_pat_***");
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Recursively masks raw `xp_pat_` tokens in every string within a JSON value tree.
pub(crate) fn sanitize_json_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(sanitize_pat(s)),
        Value::Array(items) => Value::Array(items.iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut sanitized = Map::with_capacity(map.len());
            for (k, v) in map {
                sanitized.insert(sanitize_pat(k), sanitize_json_value(v));
            }
            Value::Object(sanitized)
        }
        other => other.clone(),
    }
}

/// Reads a primary `XPLAN_*` environment variable, falling back to the legacy `XPLANNER_*` variable.
pub(crate) fn env_var_with_fallback(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var(legacy).ok().filter(|v| !v.trim().is_empty()))
}

/// Evaluates a boolean `XPLAN_*` environment variable (`1` or `true`), falling back to `XPLANNER_*`.
pub(crate) fn env_bool_with_fallback(primary: &str, legacy: &str) -> bool {
    env_var_with_fallback(primary, legacy)
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

/// Checks whether the `CI` environment variable is set to a truthy value.
fn is_ci_truthy(ci_env: Option<&str>) -> bool {
    ci_env.is_some_and(|raw| {
        let normalized = raw.trim().to_ascii_lowercase();
        matches!(normalized.as_str(), "1" | "true" | "yes")
    })
}

/// Pure Machine Mode predicate (`!stdout.is_terminal() || CI=true || --json || -q`).
pub(crate) fn compute_machine_mode(
    json_flag: bool,
    quiet_flag: bool,
    stdout_is_tty: bool,
    ci_env: Option<&str>,
) -> bool {
    json_flag || quiet_flag || !stdout_is_tty || is_ci_truthy(ci_env)
}

/// Detects whether Machine Mode is active for the current process environment.
pub(crate) fn detect_machine_mode(json_flag: bool, quiet_flag: bool) -> bool {
    let is_tty = io::stdout().is_terminal();
    let ci = std::env::var("CI").ok();
    compute_machine_mode(json_flag, quiet_flag, is_tty, ci.as_deref())
}

/// Writes a successful result to the output stream (`INV-CLI-02`).
pub(crate) fn write_success<W: Write>(
    out: &mut W,
    payload: &Value,
    machine_mode: bool,
    human_text: &str,
) -> io::Result<()> {
    if machine_mode {
        let safe = sanitize_json_value(payload);
        let serialized = serde_json::to_string(&safe).map_err(io::Error::other)?;
        writeln!(out, "{serialized}")
    } else if human_text.ends_with('\n') {
        write!(out, "{}", sanitize_pat(human_text))
    } else {
        writeln!(out, "{}", sanitize_pat(human_text))
    }
}

/// Writes an error result to `stderr` (`INV-CLI-02`).
pub(crate) fn write_error<W: Write>(
    err_out: &mut W,
    err: &CliError,
    machine_mode: bool,
) -> io::Result<()> {
    if machine_mode {
        writeln!(err_out, "{}", err.to_json_string())
    } else {
        writeln!(err_out, "error: {err}")
    }
}

/// Global CLI flag context shared by all Wave 1/2 commands.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "holds distinct CLI global mode flags (json, quiet, host_from_cli, machine_mode)"
)]
pub(crate) struct GlobalOpts {
    #[allow(dead_code)]
    pub(crate) json: bool,
    #[allow(dead_code)]
    pub(crate) quiet: bool,
    pub(crate) profile: Option<String>,
    pub(crate) workspace: Option<String>,
    pub(crate) plan: Option<String>,
    pub(crate) locale: Option<String>,
    pub(crate) host: Option<String>,
    pub(crate) host_from_cli: bool,
    pub(crate) client_op_id: Option<String>,
    pub(crate) config: Option<PathBuf>,
    pub(crate) log_level: Option<String>,
    pub(crate) machine_mode: bool,
}

impl GlobalOpts {
    pub(crate) fn is_interactive(&self) -> bool {
        !self.machine_mode && io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    pub(crate) fn emit_success(&self, payload: &Value, human_text: &str) -> Result<(), CliError> {
        let mut stdout = io::stdout().lock();
        write_success(&mut stdout, payload, self.machine_mode, human_text)?;
        Ok(())
    }
}

/// Resolved content locale metadata (`contentLocale` + `resolution`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ResolvedLocale {
    pub(crate) content_locale: String,
    pub(crate) resolution: String,
}

fn normalize_locale_candidate(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "ko" || lower.starts_with("ko_") || lower.starts_with("ko-") {
        Some("ko")
    } else if lower == "en" || lower.starts_with("en_") || lower.starts_with("en-") {
        Some("en")
    } else {
        None
    }
}

/// Resolves the content locale (`ko` or `en`) in priority order.
///
/// Priority: `--locale` / `XPLAN_LOCALE` -> profile `locale` -> `/auth/me.locale` -> `LC_ALL` / `LANG` -> `"ko"`.
pub(crate) fn resolve_locale(
    explicit_flag_or_env: Option<&str>,
    profile_locale: Option<&str>,
    server_me_locale: Option<&str>,
    lc_all: Option<&str>,
    lang: Option<&str>,
) -> Result<ResolvedLocale, CliError> {
    if let Some(raw) = explicit_flag_or_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(norm) = normalize_locale_candidate(raw) else {
            return Err(CliError::validation_failed(format!(
                "Unsupported --locale value: '{raw}' (allowed: ko, en)"
            )));
        };
        return Ok(ResolvedLocale {
            content_locale: norm.to_string(),
            resolution: "flag_or_env".to_string(),
        });
    }

    if let Some(norm) = profile_locale.and_then(normalize_locale_candidate) {
        return Ok(ResolvedLocale {
            content_locale: norm.to_string(),
            resolution: "profile".to_string(),
        });
    }

    if let Some(norm) = server_me_locale.and_then(normalize_locale_candidate) {
        return Ok(ResolvedLocale {
            content_locale: norm.to_string(),
            resolution: "auth_me".to_string(),
        });
    }

    if let Some(norm) = lc_all.and_then(normalize_locale_candidate) {
        return Ok(ResolvedLocale {
            content_locale: norm.to_string(),
            resolution: "lc_all".to_string(),
        });
    }

    if let Some(norm) = lang.and_then(normalize_locale_candidate) {
        return Ok(ResolvedLocale {
            content_locale: norm.to_string(),
            resolution: "lang".to_string(),
        });
    }

    Ok(ResolvedLocale {
        content_locale: "ko".to_string(),
        resolution: "default".to_string(),
    })
}

/// Resolves the write idempotency key `clientOpId`, or generates a new `UUIDv7`.
pub(crate) fn resolve_client_op_id(explicit: Option<&str>) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| Uuid::now_v7().to_string(), str::to_string)
}

/// Enforces `--yes` confirmation before running a destructive command non-interactively.
pub(crate) fn require_confirmation(
    yes_flag: bool,
    is_interactive: bool,
    action_description: &str,
    hint: &str,
) -> Result<(), CliError> {
    if yes_flag || is_interactive {
        return Ok(());
    }
    Err(CliError::confirmation_required(format!(
        "Confirmation required: pass --yes to run destructive action ({action_description}) in non-interactive mode"
    ))
    .with_hint(hint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sanitize_pat_masks_all_tokens_and_is_idempotent() {
        let raw = "auth failed for Bearer xp_pat_AbCd1234_ef-99 and xp_pat_zzz000.";
        let masked = sanitize_pat(raw);
        assert_eq!(masked, "auth failed for Bearer xp_pat_*** and xp_pat_***.");
        assert!(!masked.contains("AbCd1234"));
        assert!(!masked.contains("zzz000"));
        assert_eq!(sanitize_pat(&masked), masked);

        // Non-ASCII multi-byte UTF-8 text around PAT
        let non_ascii = "\u{D1A0}\u{D070} xp_pat_Secret_42 \u{B9CC}\u{B8CC}";
        assert_eq!(
            sanitize_pat(non_ascii),
            "\u{D1A0}\u{D070} xp_pat_*** \u{B9CC}\u{B8CC}"
        );
        assert!(contains_hangul(non_ascii));
        assert!(!contains_hangul("ASCII English error message 123"));
        assert!(contains_hangul("\u{3131}"));
    }

    #[test]
    fn cli_error_sanitizes_message_hint_and_details() {
        let err = CliError::auth_error("rejected xp_pat_LiveSecret999")
            .with_http_status(401)
            .with_hint("do not paste xp_pat_HintLeak123")
            .with_details(&json!({
                "raw": "Bearer xp_pat_DetailLeak456",
                "nested": ["ok", "xp_pat_ArrLeak789"]
            }));
        let serialized = err.to_json_string();
        assert!(!serialized.contains("LiveSecret999"));
        assert!(!serialized.contains("HintLeak123"));
        assert!(!serialized.contains("DetailLeak456"));
        assert!(!serialized.contains("ArrLeak789"));

        let parsed: Value = serde_json::from_str(&serialized).unwrap_or_default();
        assert_eq!(parsed["error"]["code"], "auth_error");
        assert_eq!(parsed["error"]["httpStatus"], 401);
        assert_eq!(parsed["error"]["message"], "rejected xp_pat_***");
        assert_eq!(parsed["error"]["hint"], "do not paste xp_pat_***");
        assert_eq!(parsed["error"]["details"]["raw"], "Bearer xp_pat_***");
        assert_eq!(parsed["error"]["details"]["nested"][1], "xp_pat_***");
    }

    #[test]
    fn machine_mode_detection_covers_tty_ci_json_and_quiet() {
        assert!(!compute_machine_mode(false, false, true, None));
        assert!(compute_machine_mode(true, false, true, None));
        assert!(compute_machine_mode(false, true, true, None));
        assert!(compute_machine_mode(false, false, false, None));
        assert!(compute_machine_mode(false, false, true, Some("true")));
        assert!(compute_machine_mode(false, false, true, Some("1")));
        assert!(!compute_machine_mode(false, false, true, Some("false")));
    }

    #[test]
    fn inv_cli_02_machine_mode_success_and_error_streams() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        // Exit 0 path: stdout has valid JSON, stderr stays empty
        let payload = json!({"ok": true, "token": "xp_pat_NeverExpose123"});
        let res = write_success(&mut stdout, &payload, true, "human");
        assert!(res.is_ok());
        assert!(stderr.is_empty());
        let parsed: Value = serde_json::from_slice(&stdout).unwrap_or_default();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["token"], "xp_pat_***");

        // Exit 1 path: stdout stays empty, stderr has single JSON error object
        stdout.clear();
        let err = CliError::validation_failed("bad input").with_http_status(400);
        let err_res = write_error(&mut stderr, &err, true);
        assert!(err_res.is_ok());
        assert!(stdout.is_empty());
        let err_parsed: Value = serde_json::from_slice(&stderr).unwrap_or_default();
        assert_eq!(err_parsed["error"]["code"], "validation_failed");
        assert_eq!(err_parsed["error"]["httpStatus"], 400);
    }

    #[test]
    fn locale_resolution_priority_and_validation() {
        let r1 = resolve_locale(
            Some("en"),
            Some("ko"),
            Some("ko"),
            Some("ko_KR.UTF-8"),
            None,
        );
        assert_eq!(
            r1.ok(),
            Some(ResolvedLocale {
                content_locale: "en".to_string(),
                resolution: "flag_or_env".to_string()
            })
        );

        let r2 = resolve_locale(None, None, Some("en"), Some("ko_KR.UTF-8"), None);
        assert_eq!(
            r2.ok(),
            Some(ResolvedLocale {
                content_locale: "en".to_string(),
                resolution: "auth_me".to_string()
            })
        );

        let r3 = resolve_locale(None, None, None, None, Some("en_US.UTF-8"));
        assert_eq!(
            r3.ok(),
            Some(ResolvedLocale {
                content_locale: "en".to_string(),
                resolution: "lang".to_string()
            })
        );

        let r4 = resolve_locale(None, None, None, None, None);
        assert_eq!(
            r4.ok(),
            Some(ResolvedLocale {
                content_locale: "ko".to_string(),
                resolution: "default".to_string()
            })
        );

        let invalid = resolve_locale(Some("fr"), None, None, None, None);
        assert_eq!(
            invalid.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );
    }

    #[test]
    fn client_op_id_uses_explicit_or_generates_uuid_v7() {
        assert_eq!(resolve_client_op_id(Some("  custom-op-1  ")), "custom-op-1");
        let generated = resolve_client_op_id(None);
        let parsed = Uuid::parse_str(&generated);
        assert!(parsed.is_ok());
        assert_eq!(
            parsed.ok().and_then(|u| u.get_version()),
            Some(uuid::Version::SortRand)
        );
    }

    #[test]
    fn require_confirmation_blocks_non_interactive_without_yes() {
        let blocked = require_confirmation(false, false, "auth rm", "pass --yes");
        assert_eq!(
            blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert!(require_confirmation(true, false, "auth rm", "pass --yes").is_ok());
        assert!(require_confirmation(false, true, "auth rm", "pass --yes").is_ok());
    }
}
