use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use xplanner_blob::{S3StoreConfig, MAX_MEDIA_URL_TTL_SECS, MIN_MEDIA_URL_TTL_SECS};
use xplanner_domain::{ConflictPolicy, StorageProvider};

/// 설정 로딩 및 유효성 검증 오류.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("설정 파일을 읽을 수 없습니다 ({path}): {source}")]
    ReadFailed {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("설정 파일 TOML 파싱 오류: {0}")]
    ParseFailed(#[from] toml::de::Error),

    #[error("설정 파일 직렬화 오류: {0}")]
    SerializeFailed(#[from] toml::ser::Error),

    #[error("설정 유효성 검증 실패: {0}")]
    Invalid(String),
}

/// `XPlanFlow` server and CLI unified configuration root (`xplanflow.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub runtime: RuntimeConfig,
    pub database: DatabaseConfig,
    pub storage: StorageConfig,
    pub auth: AuthConfig,
    pub sync: SyncConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub public_base_url: String,
    pub allowed_origins: Vec<String>,
    pub max_request_body_mb: u64,
    pub shutdown_timeout_secs: u64,
    /// Number of reverse proxies in front of the server that append to `X-Forwarded-For`.
    /// `0` ignores forwarded headers and keys rate limits on the socket peer address.
    pub trusted_proxy_hops: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8787,
            public_base_url: "http://127.0.0.1:8787".to_string(),
            allowed_origins: vec!["http://localhost:3000".to_string()],
            max_request_body_mb: 50,
            shutdown_timeout_secs: 10,
            trusted_proxy_hops: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub data_dir: PathBuf,
    pub pid_file: PathBuf,
    pub log_dir: PathBuf,
    pub log_level: String,
    pub log_format: String,
    pub log_retention_days: u32,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            pid_file: PathBuf::from("./data/run/xplanflow.pid"),
            log_dir: PathBuf::from("./data/logs"),
            log_level: "info".to_string(),
            log_format: "pretty".to_string(),
            log_retention_days: 14,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseDriver {
    #[default]
    Sqlite,
    Postgres,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub driver: DatabaseDriver,
    pub sqlite: SqliteConfig,
    pub postgres: Option<PostgresConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SqliteConfig {
    pub path: PathBuf,
    pub wal_mode: bool,
    pub busy_timeout_ms: u64,
    pub backup_dir: PathBuf,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("./data/xplanflow.db"),
            wal_mode: true,
            busy_timeout_ms: 5_000,
            backup_dir: PathBuf::from("./data/backups"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PostgresConfig {
    pub url_env: String,
    pub max_connections: u32,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            url_env: "XPLAN_DATABASE_URL".to_string(),
            max_connections: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub provider: StorageProvider,
    pub max_file_size_mb: u64,
    pub orphan_grace_hours: u64,
    pub blocked_extensions: Vec<String>,
    pub local: LocalStorageConfig,
    pub s3: S3StoreConfig,
    pub media: MediaStorageConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            provider: StorageProvider::Local,
            max_file_size_mb: 50,
            orphan_grace_hours: 24,
            blocked_extensions: vec![
                "exe".to_string(),
                "bat".to_string(),
                "cmd".to_string(),
                "sh".to_string(),
                "ps1".to_string(),
                "msi".to_string(),
                "dll".to_string(),
            ],
            local: LocalStorageConfig::default(),
            s3: S3StoreConfig::default(),
            media: MediaStorageConfig::default(),
        }
    }
}

/// Optional signed media delivery settings for Cloudflare Worker + Image Transformations (`BL-CLI-028`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MediaStorageConfig {
    /// Base URL of the media worker (e.g. `"https://files.xplanflow.com"`). Empty disables signed redirects.
    pub public_base_url: String,
    /// Environment variable name holding the shared HMAC-SHA256 signing secret.
    pub signing_secret_env: String,
    /// Signed URL lifetime in seconds (clamped to `30..=900`).
    pub url_ttl_secs: u64,
}

impl Default for MediaStorageConfig {
    fn default() -> Self {
        Self {
            public_base_url: String::new(),
            signing_secret_env: "XPLAN_MEDIA_SIGNING_SECRET".to_string(),
            url_ttl_secs: 300,
        }
    }
}

impl MediaStorageConfig {
    /// Resolves the shared HMAC signing secret from the configured environment variable.
    pub fn resolve_signing_secret(&self) -> Option<String> {
        let env_name = self.signing_secret_env.trim();
        if env_name.is_empty() {
            return None;
        }
        std::env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    /// Returns `true` when `public_base_url` is configured and a signing secret is present in env.
    pub fn is_enabled(&self) -> bool {
        !self.public_base_url.trim().is_empty() && self.resolve_signing_secret().is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalStorageConfig {
    pub root_dir: PathBuf,
    /// Directory storing generated pure-Rust thumbnails when `[storage.media]` is disabled (`BL-CLI-030`).
    pub thumb_cache_dir: PathBuf,
}

impl Default for LocalStorageConfig {
    fn default() -> Self {
        Self {
            root_dir: PathBuf::from("./data/uploads"),
            thumb_cache_dir: PathBuf::from("./data/thumbs"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub jwt_secret_file: PathBuf,
    pub jwt_secret_env: String,
    pub access_token_ttl_mins: u64,
    pub refresh_token_ttl_days: u64,
    pub allow_self_signup: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            jwt_secret_file: PathBuf::from("./data/secrets/jwt.key"),
            jwt_secret_env: "XPLAN_JWT_SECRET".to_string(),
            access_token_ttl_mins: 60,
            refresh_token_ttl_days: 30,
            allow_self_signup: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncConfig {
    pub max_batch_commands: usize,
    pub snapshot_every_n_ops: u64,
    pub conflict_policy: ConflictPolicy,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            max_batch_commands: 200,
            snapshot_every_n_ops: 200,
            conflict_policy: ConflictPolicy::HybridLww,
        }
    }
}

impl AppConfig {
    /// 기본 템플릿 TOML 문자열을 반환한다.
    pub fn example_toml() -> &'static str {
        include_str!("../../../config.example.toml")
    }

    /// 파일 경로에서 TOML 설정을 읽고 환경변수 오버라이드를 적용한 뒤 검증한다.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = toml::from_str(&content)?;
        cfg.resolve_relative_paths(path.parent().unwrap_or_else(|| Path::new(".")));
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    /// 설정 파일이 있는 디렉터리를 기준으로 상대 경로를 정규화한다.
    fn resolve_relative_paths(&mut self, base_dir: &Path) {
        let resolve = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base_dir.join(&*p);
            }
        };
        resolve(&mut self.runtime.data_dir);
        resolve(&mut self.runtime.pid_file);
        resolve(&mut self.runtime.log_dir);
        resolve(&mut self.database.sqlite.path);
        resolve(&mut self.database.sqlite.backup_dir);
        resolve(&mut self.storage.local.root_dir);
        resolve(&mut self.storage.local.thumb_cache_dir);
        resolve(&mut self.auth.jwt_secret_file);
    }

    /// Applies primary `XPLAN_*` environment variable overrides with `XPLANNER_*` fallback.
    fn apply_env_overrides(&mut self) {
        let env_with_fallback = |primary: &str, legacy: &str| {
            std::env::var(primary)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| std::env::var(legacy).ok().filter(|v| !v.trim().is_empty()))
        };
        if let Some(host) = env_with_fallback("XPLAN_SERVER__HOST", "XPLANNER_SERVER__HOST") {
            self.server.host = host;
        }
        if let Some(port_str) = env_with_fallback("XPLAN_SERVER__PORT", "XPLANNER_SERVER__PORT") {
            if let Ok(port) = port_str.parse::<u16>() {
                self.server.port = port;
            }
        }
        if let Some(path) = env_with_fallback(
            "XPLAN_DATABASE__SQLITE__PATH",
            "XPLANNER_DATABASE__SQLITE__PATH",
        ) {
            self.database.sqlite.path = PathBuf::from(path);
        }
        if let Some(root) = env_with_fallback(
            "XPLAN_STORAGE__LOCAL__ROOT_DIR",
            "XPLANNER_STORAGE__LOCAL__ROOT_DIR",
        ) {
            self.storage.local.root_dir = PathBuf::from(root);
        }
        if let Some(thumbs) = env_with_fallback(
            "XPLAN_STORAGE__LOCAL__THUMB_CACHE_DIR",
            "XPLANNER_STORAGE__LOCAL__THUMB_CACHE_DIR",
        ) {
            self.storage.local.thumb_cache_dir = PathBuf::from(thumbs);
        }
        if let Some(media_base) = env_with_fallback(
            "XPLAN_STORAGE__MEDIA__PUBLIC_BASE_URL",
            "XPLANNER_STORAGE__MEDIA__PUBLIC_BASE_URL",
        ) {
            self.storage.media.public_base_url = media_base;
        }
    }

    /// 설정 값의 일관성과 필수 항목을 검증한다.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.port == 0 {
            return Err(ConfigError::Invalid(
                "server.port는 1~65535 범위여야 합니다".to_string(),
            ));
        }
        if self.storage.max_file_size_mb == 0 {
            return Err(ConfigError::Invalid(
                "storage.max_file_size_mb는 1 이상이어야 합니다".to_string(),
            ));
        }
        if self.storage.provider == StorageProvider::S3 && self.storage.s3.bucket.trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "storage.provider = \"s3\" 일 때 storage.s3.bucket은 필수입니다".to_string(),
            ));
        }
        let media_base = self.storage.media.public_base_url.trim();
        if !media_base.is_empty() {
            if !(media_base.starts_with("https://") || media_base.starts_with("http://")) {
                return Err(ConfigError::Invalid(
                    "storage.media.public_base_url은 https:// 또는 http://로 시작해야 합니다"
                        .to_string(),
                ));
            }
            if !(MIN_MEDIA_URL_TTL_SECS..=MAX_MEDIA_URL_TTL_SECS)
                .contains(&self.storage.media.url_ttl_secs)
            {
                return Err(ConfigError::Invalid(format!(
                    "storage.media.url_ttl_secs는 {MIN_MEDIA_URL_TTL_SECS}~{MAX_MEDIA_URL_TTL_SECS} 범위여야 합니다"
                )));
            }
        }
        if self.database.driver == DatabaseDriver::Postgres && self.database.postgres.is_none() {
            return Err(ConfigError::Invalid(
                "database.driver = \"postgres\" 일 때 [database.postgres] 섹션이 필요합니다"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// 직렬화된 TOML 문자열로 출력한다 (자격증명은 환경변수 이름 참조 구조이므로 안전).
    pub fn to_pretty_toml(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn example_toml_parses_and_validates_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let cfg: AppConfig = toml::from_str(AppConfig::example_toml())?;
        cfg.validate()?;
        assert_eq!(cfg.server.port, 8787);
        assert_eq!(cfg.database.driver, DatabaseDriver::Sqlite);
        assert_eq!(cfg.storage.provider, StorageProvider::Local);
        assert_eq!(cfg.sync.conflict_policy, ConflictPolicy::HybridLww);
        Ok(())
    }
}
