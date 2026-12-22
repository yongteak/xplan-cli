//! OS-native keyring `SecretStore` abstraction and fail-closed token resolver (`BL-CLI-011`).
//!
//! Security invariants (`INV-CLI-01`):
//! - Raw `xp_pat_` tokens are handled only via the OS keyring (macOS Keychain / Windows Credential Manager / Linux Secret Service)
//!   or the `XPLAN_PAT` environment variable, never falling back to plaintext files.
//! - Service naming: `service = "com.xplanflow.cli"`, `account = "profile:<name>:pat"`.

use serde::Serialize;
use thiserror::Error;

use crate::protocol::{sanitize_pat, CliError};

/// OS keyring service identifier.
pub(crate) const KEYRING_SERVICE: &str = "com.xplanflow.cli";

/// Builds the OS keyring account key for a profile.
pub(crate) fn keyring_account(profile: &str) -> String {
    format!("profile:{profile}:pat")
}

/// `SecretStore` error (fail-closed only).
#[derive(Debug, Error)]
pub(crate) enum SecretStoreError {
    #[error("OS keyring is unavailable: {0}")]
    Unavailable(String),

    #[error("OS keyring is locked or access was denied: {0}")]
    Locked(String),

    #[error("OS keyring operation failed: {0}")]
    Platform(String),
}

impl SecretStoreError {
    pub(crate) fn into_cli_error(self) -> CliError {
        CliError::secret_store_error(sanitize_pat(&self.to_string()))
    }
}

/// Keyring diagnostic result for `doctor` and `auth status`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SecretStoreProbe {
    pub(crate) backend: &'static str,
    pub(crate) available: bool,
    pub(crate) status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

/// Cross-platform secret storage abstraction.
pub(crate) trait SecretStore: Send + Sync + std::fmt::Debug {
    fn set(&self, profile: &str, secret: &str) -> Result<(), SecretStoreError>;
    fn get(&self, profile: &str) -> Result<Option<String>, SecretStoreError>;
    fn delete(&self, profile: &str) -> Result<(), SecretStoreError>;
    fn backend_name(&self) -> &'static str;

    fn probe(&self) -> SecretStoreProbe {
        match self.get("__xplanflow_probe__") {
            Ok(_) => SecretStoreProbe {
                backend: self.backend_name(),
                available: true,
                status: "available".to_string(),
                detail: None,
            },
            Err(err) => SecretStoreProbe {
                backend: self.backend_name(),
                available: false,
                status: "unavailable".to_string(),
                detail: Some(sanitize_pat(&err.to_string())),
            },
        }
    }
}

/// Native OS keyring backend implementation.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct OsKeyringSecretStore;

impl OsKeyringSecretStore {
    fn entry(profile: &str) -> Result<keyring::Entry, SecretStoreError> {
        let account = keyring_account(profile);
        keyring::Entry::new(KEYRING_SERVICE, &account).map_err(|err| map_keyring_error(&err))
    }
}

fn map_keyring_error(err: &keyring::Error) -> SecretStoreError {
    let msg = sanitize_pat(&err.to_string());
    match err {
        keyring::Error::NoStorageAccess(_) => SecretStoreError::Unavailable(msg),
        keyring::Error::PlatformFailure(_) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("lock") || lower.contains("denied") || lower.contains("interaction") {
                SecretStoreError::Locked(msg)
            } else {
                SecretStoreError::Platform(msg)
            }
        }
        _ => SecretStoreError::Platform(msg),
    }
}

impl SecretStore for OsKeyringSecretStore {
    fn set(&self, profile: &str, secret: &str) -> Result<(), SecretStoreError> {
        let entry = Self::entry(profile)?;
        entry
            .set_password(secret)
            .map_err(|err| map_keyring_error(&err))
    }

    fn get(&self, profile: &str) -> Result<Option<String>, SecretStoreError> {
        let entry = Self::entry(profile)?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error(&err)),
        }
    }

    fn delete(&self, profile: &str) -> Result<(), SecretStoreError> {
        let entry = Self::entry(profile)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_keyring_error(&err)),
        }
    }

    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos-keychain"
        }
        #[cfg(target_os = "windows")]
        {
            "windows-credential-manager"
        }
        #[cfg(target_os = "linux")]
        {
            "linux-secret-service"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "os-keyring"
        }
    }
}

/// Source of the resolved authentication token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TokenSource {
    Env,
    SecretStore,
}

impl TokenSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::SecretStore => "secret_store",
        }
    }
}

/// Resolved authentication token (redacted in `Debug` output).
#[derive(Clone)]
pub(crate) struct ResolvedAuthToken {
    pub(crate) token: String,
    pub(crate) source: TokenSource,
}

impl std::fmt::Debug for ResolvedAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedAuthToken")
            .field("token", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

/// Token resolution chain: `XPLAN_PAT` env var (or legacy `XPLANNER_PAT`) > OS `SecretStore::get(active_profile)` > `auth_required`.
///
/// OS keyring access errors immediately return `secret_store_error` (fail-closed) without plaintext fallback.
pub(crate) fn resolve_auth_token(
    env_pat: Option<&str>,
    profile: &str,
    store: &dyn SecretStore,
) -> Result<ResolvedAuthToken, CliError> {
    if let Some(raw) = env_pat.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ResolvedAuthToken {
            token: raw.to_string(),
            source: TokenSource::Env,
        });
    }

    match store.get(profile) {
        Ok(Some(secret)) if !secret.trim().is_empty() => Ok(ResolvedAuthToken {
            token: secret.trim().to_string(),
            source: TokenSource::SecretStore,
        }),
        Ok(_) => Err(CliError::auth_required(format!(
            "No authentication token stored for active profile '{profile}'"
        ))),
        Err(err) => Err(err.into_cli_error()),
    }
}

/// In-memory `SecretStore` for unit tests (excluded from production builds).
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct InMemorySecretStore {
    entries: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

#[cfg(test)]
impl InMemorySecretStore {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl SecretStore for InMemorySecretStore {
    fn set(&self, profile: &str, secret: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Platform("mutex poisoned".to_string()))?;
        guard.insert(keyring_account(profile), secret.to_string());
        Ok(())
    }

    fn get(&self, profile: &str) -> Result<Option<String>, SecretStoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Platform("mutex poisoned".to_string()))?;
        Ok(guard.get(&keyring_account(profile)).cloned())
    }

    fn delete(&self, profile: &str) -> Result<(), SecretStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::Platform("mutex poisoned".to_string()))?;
        guard.remove(&keyring_account(profile));
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "in-memory-test"
    }
}

/// Test-only failing `SecretStore` to verify fail-closed behavior.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FailingSecretStore {
    pub(crate) reason: String,
}

#[cfg(test)]
impl FailingSecretStore {
    pub(crate) fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[cfg(test)]
impl SecretStore for FailingSecretStore {
    fn set(&self, _profile: &str, _secret: &str) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::Unavailable(self.reason.clone()))
    }

    fn get(&self, _profile: &str) -> Result<Option<String>, SecretStoreError> {
        Err(SecretStoreError::Unavailable(self.reason.clone()))
    }

    fn delete(&self, _profile: &str) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::Unavailable(self.reason.clone()))
    }

    fn backend_name(&self) -> &'static str {
        "failing-test"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;

    #[test]
    fn keyring_account_isolates_profiles() {
        assert_eq!(KEYRING_SERVICE, "com.xplanflow.cli");
        assert_eq!(keyring_account("default"), "profile:default:pat");
        assert_eq!(keyring_account("work"), "profile:work:pat");
    }

    #[test]
    fn token_resolution_prefers_env_then_secret_store_then_auth_required() {
        let store = InMemorySecretStore::new();
        assert!(store.set("default", "xp_pat_store_secret").is_ok());

        let from_env = resolve_auth_token(Some("xp_pat_env_secret"), "default", &store);
        assert!(from_env.is_ok());
        if let Ok(resolved) = from_env {
            assert_eq!(resolved.source, TokenSource::Env);
            assert_eq!(resolved.token, "xp_pat_env_secret");
            assert!(!format!("{resolved:?}").contains("xp_pat_env_secret"));
        }

        let from_store = resolve_auth_token(None, "default", &store);
        assert!(from_store.is_ok());
        if let Ok(resolved) = from_store {
            assert_eq!(resolved.source, TokenSource::SecretStore);
            assert_eq!(resolved.token, "xp_pat_store_secret");
        }

        let missing = resolve_auth_token(None, "other", &store);
        assert_eq!(missing.err().map(|e| e.code), Some(ErrorCode::AuthRequired));
    }

    #[test]
    fn fail_closed_on_keyring_error_never_falls_back() {
        let failing = FailingSecretStore::new("D-Bus secret service unavailable");
        let err = resolve_auth_token(None, "default", &failing);
        assert_eq!(
            err.as_ref().err().map(|e| e.code),
            Some(ErrorCode::SecretStoreError)
        );
        if let Err(cli_err) = err {
            assert!(cli_err
                .hint
                .as_deref()
                .is_some_and(|h| h.contains("XPLAN_PAT")));
        }

        // XPLAN_PAT bypasses unavailable keyring cleanly in Headless/CI
        let env_override = resolve_auth_token(Some("xp_pat_ci_token_123"), "default", &failing);
        assert!(env_override.is_ok());
        if let Ok(resolved) = env_override {
            assert_eq!(resolved.source, TokenSource::Env);
        }
    }
}
