//! Non-sensitive CLI client profile store (`~/.config/xplanflow/config.toml`) (`BL-CLI-011`).
//!
//! Security invariants (`INV-CLI-01`):
//! - Never write raw `xp_pat_` tokens to this file (0-byte guarantee).
//! - On Unix, write to a `0600` temporary file and atomically replace via `fs::rename`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::protocol::CliError;

/// Default profile name.
pub(crate) const DEFAULT_PROFILE: &str = "default";

/// Root client profile metadata stored in `~/.config/xplanflow/config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ClientConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) active_profile: Option<String>,
    #[serde(default)]
    pub(crate) profiles: BTreeMap<String, ProfileMeta>,
}

/// Non-sensitive metadata for an authentication profile (never stores secret tokens).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ProfileMeta {
    pub(crate) api_base_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) workspace_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) plan_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) locale: Option<String>,
    /// Non-sensitive token hint (excludes raw secret and `xp_pat_` prefix, e.g. `"hint:9f2a"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pat_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) updated_at: Option<String>,
}

impl ClientConfig {
    /// Resolves the active profile name (`explicit` > `active_profile` > `"default"`).
    pub(crate) fn effective_profile_name<'a>(&'a self, explicit: Option<&'a str>) -> &'a str {
        explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.active_profile
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(DEFAULT_PROFILE)
    }

    pub(crate) fn get_profile(&self, name: &str) -> Option<&ProfileMeta> {
        self.profiles.get(name)
    }

    pub(crate) fn upsert_profile(&mut self, name: String, meta: ProfileMeta, activate: bool) {
        self.profiles.insert(name.clone(), meta);
        if activate || self.active_profile.is_none() {
            self.active_profile = Some(name);
        }
    }

    pub(crate) fn remove_profile(&mut self, name: &str) -> bool {
        let removed = self.profiles.remove(name).is_some();
        if self.active_profile.as_deref() == Some(name) {
            self.active_profile = self.profiles.keys().next().cloned();
        }
        removed
    }
}

/// Validates a profile name (ASCII alphanumeric, `-`, `_`, 1..=64 characters).
pub(crate) fn validate_profile_name(name: &str) -> Result<(), CliError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CliError::validation_failed(
            "Profile name must be between 1 and 64 characters",
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CliError::validation_failed(format!(
            "Invalid profile name: '{trimmed}' (only ASCII letters, digits, '-', and '_' are allowed)"
        )));
    }
    Ok(())
}

/// Builds a non-sensitive token hint without the `xp_pat_` prefix or secret body (`INV-CLI-01`).
pub(crate) fn make_safe_token_hint(raw_pat: &str) -> String {
    let body = raw_pat
        .trim()
        .strip_prefix("xp_pat_")
        .unwrap_or(raw_pat.trim());
    let prefix: String = body.chars().take(4).collect();
    if prefix.is_empty() {
        "hint:****".to_string()
    } else {
        format!("hint:{prefix}****")
    }
}

/// Resolves the client config file path (`XDG_CONFIG_HOME` first, otherwise `~/.config/xplanflow/config.toml`).
pub(crate) fn resolve_client_config_path() -> PathBuf {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = dirs::home_dir();
    resolve_client_config_path_with(xdg.as_deref(), home.as_deref())
}

pub(crate) fn resolve_client_config_path_with(
    xdg_config_home: Option<&str>,
    home_dir: Option<&Path>,
) -> PathBuf {
    if let Some(xdg) = xdg_config_home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("xplanflow").join("config.toml");
    }
    if let Some(home) = home_dir {
        return home.join(".config").join("xplanflow").join("config.toml");
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("xplanflow")
        .join("config.toml")
}

/// Checks whether a file contains actual server configuration (`AppConfig`) sections.
///
/// Prevents misidentifying the client profile file (`~/.config/xplanflow/config.toml`)
/// as a legacy server config on systems where `dirs::config_dir()` equals `~/.config`,
/// while preserving detection of genuine legacy server `config.toml` files (FA-02).
pub(crate) fn is_legacy_server_config_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return false;
    };
    let Some(table) = parsed.as_table() else {
        return false;
    };
    ["server", "database", "storage", "runtime", "auth", "sync"]
        .iter()
        .any(|section| table.contains_key(*section))
}

/// Loads the client configuration file (returns empty defaults if the file does not exist).
pub(crate) fn load_client_config(path: &Path) -> Result<ClientConfig, CliError> {
    if !path.is_file() {
        return Ok(ClientConfig::default());
    }
    let content = fs::read_to_string(path).map_err(|err| {
        CliError::config_error(format!(
            "Failed to read client config file ({}): {err}",
            path.display()
        ))
    })?;
    toml::from_str::<ClientConfig>(&content).map_err(|err| {
        CliError::config_error(format!(
            "Failed to parse client config TOML ({}): {err}",
            path.display()
        ))
    })
}

/// Atomically saves the client configuration file (Unix `0600` mode, enforces zero `xp_pat_` bytes).
pub(crate) fn save_client_config(path: &Path, config: &ClientConfig) -> Result<(), CliError> {
    let serialized = toml::to_string_pretty(config).map_err(|err| {
        CliError::config_error(format!("Failed to serialize client config: {err}"))
    })?;

    // Final INV-CLI-01 guard: refuse to write even a single xp_pat_ byte to config.toml.
    if serialized.contains("xp_pat_") {
        return Err(CliError::config_error(
            "Security invariant violation (INV-CLI-01): cannot write xp_pat_ tokens to client config",
        ));
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        CliError::config_error(format!(
            "Failed to create client config directory ({}): {err}",
            parent.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let tmp_name = format!(".config.toml.tmp.{}.{}", std::process::id(), Uuid::now_v7());
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(serialized.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config_error(format!(
            "Failed to write temporary client config file ({}): {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::config_error(format!(
            "Failed to atomically replace client config ({}): {err}",
            path.display()
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;
    use tempfile::tempdir;

    #[test]
    fn config_path_respects_xdg_config_home() {
        let xdg_path =
            resolve_client_config_path_with(Some("/tmp/xdg-test"), Some(Path::new("/home/u")));
        assert_eq!(
            xdg_path,
            PathBuf::from("/tmp/xdg-test/xplanflow/config.toml")
        );

        let home_path = resolve_client_config_path_with(None, Some(Path::new("/home/u")));
        assert_eq!(
            home_path,
            PathBuf::from("/home/u/.config/xplanflow/config.toml")
        );
    }

    #[test]
    fn save_and_load_roundtrip_enforces_0600_and_zero_xp_pat() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        if let Some(dir) = dir {
            let path = dir.path().join("xplanflow").join("config.toml");
            let mut cfg = ClientConfig::default();
            cfg.upsert_profile(
                "work".to_string(),
                ProfileMeta {
                    api_base_url: "https://plan.example.com".to_string(),
                    email: Some("pm@example.com".to_string()),
                    user_id: Some("01JFA100USER".to_string()),
                    display_name: Some("PM".to_string()),
                    workspace_id: Some("01JFA110WS".to_string()),
                    plan_id: Some("01JFA120PLAN".to_string()),
                    locale: Some("ko".to_string()),
                    token_hint: Some(make_safe_token_hint("xp_pat_9f2aSecretTokenXYZ")),
                    pat_id: Some("01JFA130PAT".to_string()),
                    client_type: Some("cli".to_string()),
                    scopes: vec!["read".to_string(), "write".to_string()],
                    updated_at: Some("2026-12-17T00:00:00Z".to_string()),
                },
                true,
            );

            assert!(save_client_config(&path, &cfg).is_ok());
            let raw = fs::read_to_string(&path).unwrap_or_default();
            // INV-CLI-01: zero xp_pat_ bytes on disk
            assert!(!raw.contains("xp_pat_"));
            assert!(!raw.contains("SecretTokenXYZ"));

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).map_or(0, |m| m.permissions().mode() & 0o777);
                assert_eq!(mode, 0o600);
            }

            let loaded = load_client_config(&path);
            assert_eq!(loaded.ok(), Some(cfg));
        }
    }

    #[test]
    fn save_refuses_if_xp_pat_sneaks_into_any_field() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        if let Some(dir) = dir {
            let path = dir.path().join("config.toml");
            let mut cfg = ClientConfig::default();
            cfg.upsert_profile(
                "bad".to_string(),
                ProfileMeta {
                    api_base_url: "https://example.com".to_string(),
                    display_name: Some("xp_pat_LeakedSecret123".to_string()),
                    ..ProfileMeta::default()
                },
                true,
            );
            let res = save_client_config(&path, &cfg);
            assert_eq!(res.err().map(|e| e.code), Some(ErrorCode::ConfigError));
            assert!(!path.exists());
        }
    }

    #[test]
    fn validate_profile_name_rejects_bad_chars() {
        assert!(validate_profile_name("default").is_ok());
        assert!(validate_profile_name("work-staging_01").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("space name").is_err());
    }
}
