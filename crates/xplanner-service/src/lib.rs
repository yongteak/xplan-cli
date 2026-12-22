//! `XPlanner` v2 서비스 계층: 설정 로딩, `Storage` + `BlobStore` 조합, 인증 및 트랜잭션 오케스트레이션.

pub mod access;
pub mod auth;
pub(crate) mod baseline_capture;
pub mod cli_ext;
pub mod config;
pub mod domains;
pub mod notifications;
pub mod org;
pub mod plan;
pub mod weekly_gen;
pub(crate) mod weekly_lines;
pub mod work;

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::broadcast;
use xplanner_blob::{BlobError, BlobStore, LocalFsBlobStore, S3BlobStore, StorageKey};
use xplanner_domain::{AttachmentEntityType, AttachmentMeta, PlanRealtimeEvent, StorageProvider};
use xplanner_storage::sqlite::{SqliteOpenOptions, SqliteStorage};
use xplanner_storage::{StorageBackend, StorageError};

pub use auth::{
    format_default_workspace_name, locale_from_accept_language, normalize_user_locale,
    AuthCreatedResult, AuthLoginResult, AuthStatus, AuthTokenPair, AuthenticatedActor, LoginInput,
    PasswordRecoveryResult, RecoverPasswordInput, SetupOwnerInput, SignupInput,
};
pub use config::{AppConfig, ConfigError, DatabaseDriver, MediaStorageConfig};
pub use plan::{CreatePlanInput, DownloadedAttachment};
pub use xplanner_blob::{
    GeneratedThumbnail, LocalThumbCache, MediaKind, SignedMediaUrl, ThumbFit, ThumbSource,
    ThumbSpec, ALLOWED_THUMB_WIDTHS,
};

/// 서비스 계층 통합 오류.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Storage(StorageError),

    #[error(transparent)]
    Blob(#[from] BlobError),

    #[error("입력값 검증 실패: {0}")]
    Validation(String),

    #[error("{message}")]
    ValidationCode { code: &'static str, message: String },

    #[error("{message}")]
    ValidationWithDetails {
        code: &'static str,
        message: String,
        details: serde_json::Value,
    },

    #[error("인증에 실패했습니다: {0}")]
    Unauthorized(String),

    #[error("{message}")]
    UnauthorizedCode { code: &'static str, message: String },

    #[error("접근 권한이 없습니다: {0}")]
    Forbidden(String),

    #[error("{message}")]
    Gone { code: &'static str, message: String },

    #[error("요청 한도를 초과했습니다: {0}")]
    RateLimited(String),

    #[error("{message}")]
    ConflictWithDetails {
        code: &'static str,
        message: String,
        details: serde_json::Value,
    },

    #[error("내부 처리 오류: {0}")]
    Internal(String),

    #[error("파일 크기가 허용 한도({limit_bytes} bytes)를 초과했습니다: {actual_bytes} bytes")]
    FileTooLarge { limit_bytes: u64, actual_bytes: u64 },

    #[error("보안 정책상 업로드가 차단된 확장자입니다: {0}")]
    BlockedExtension(String),

    #[error("아직 지원되지 않는 DB 드라이버입니다: {0}")]
    UnsupportedDriver(String),
}

impl From<StorageError> for ServiceError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::PreconditionFailed => Self::Unauthorized(
                "자격 증명이 만료되었거나 폐기되었습니다. 다시 로그인해 주세요".to_string(),
            ),
            other => Self::Storage(other),
        }
    }
}

impl ServiceError {
    /// Enum 제약 위반에 대한 표준 영문 메시지 + 구조화 `details` (`field`, `allowedValues`, `reason`)를 생성한다.
    #[must_use]
    pub fn invalid_enum(field: &str, value: &str, allowed: &[&str]) -> Self {
        Self::ValidationWithDetails {
            code: "validation_error",
            message: format!(
                "Invalid value '{value}' for '{field}'. Allowed values: {}",
                allowed.join(", ")
            ),
            details: serde_json::json!({
                "field": field,
                "allowedValues": allowed,
                "reason": "invalid_enum_value",
            }),
        }
    }

    /// 정수 화이트리스트 제약 위반(예: `width`)에 대한 구조화 `details` 검증 오류를 생성한다.
    #[must_use]
    pub fn invalid_enum_u32(field: &str, value: u32, allowed: &[u32]) -> Self {
        let allowed_csv = allowed
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Self::ValidationWithDetails {
            code: "validation_error",
            message: format!(
                "Invalid value '{value}' for '{field}'. Allowed values: {allowed_csv}"
            ),
            details: serde_json::json!({
                "field": field,
                "allowedValues": allowed,
                "reason": "invalid_enum_value",
            }),
        }
    }

    /// 일반 필드 검증 실패에 대한 영문 메시지 + 구조화 `details` (`field`, `allowedValues`, `reason`)를 생성한다.
    #[must_use]
    pub fn validation_detail(
        field: &str,
        reason: &str,
        allowed_values: Option<&[&str]>,
        message: impl Into<String>,
    ) -> Self {
        let details = match allowed_values {
            Some(vals) => serde_json::json!({
                "field": field,
                "allowedValues": vals,
                "reason": reason,
            }),
            None => serde_json::json!({
                "field": field,
                "allowedValues": [],
                "reason": reason,
            }),
        };
        Self::ValidationWithDetails {
            code: "validation_error",
            message: message.into(),
            details,
        }
    }
}

/// 첨부파일 업로드 입력 모델.
#[derive(Debug, Clone)]
pub struct UploadAttachmentInput {
    pub plan_id: String,
    pub entity_type: AttachmentEntityType,
    pub entity_id: String,
    pub original_name: String,
    pub mime_type: String,
    pub uploaded_by: Option<String>,
    pub updated_seq: i64,
}

const RATE_LIMIT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// 스레드 안전 슬라이딩 윈도우 인메모리 레이트 리미터.
#[derive(Debug, Default)]
pub struct RateLimiter {
    state: Mutex<RateLimiterState>,
}

#[derive(Debug, Default)]
struct RateLimiterState {
    buckets: HashMap<String, RateBucket>,
    last_sweep: Option<Instant>,
}

#[derive(Debug)]
struct RateBucket {
    window: Duration,
    hits: VecDeque<Instant>,
}

impl RateLimiter {
    /// 지정된 버킷과 키에 대해 `window_secs` 내 `max_requests` 한도를 검사하고 기록한다.
    pub fn check_and_record(
        &self,
        bucket: &str,
        client_key: &str,
        max_requests: usize,
        window_secs: u64,
    ) -> Result<(), ServiceError> {
        self.check_and_record_at(
            Instant::now(),
            bucket,
            client_key,
            max_requests,
            window_secs,
        )
    }

    fn check_and_record_at(
        &self,
        now: Instant,
        bucket: &str,
        client_key: &str,
        max_requests: usize,
        window_secs: u64,
    ) -> Result<(), ServiceError> {
        let window = Duration::from_secs(window_secs.max(1));
        let key = format!("{bucket}:{client_key}");
        let mut state = self.state.lock();
        // 키마다 창이 끝난 뒤 다시 오지 않는 클라이언트의 항목이 남지 않도록 주기적으로 비운다.
        if state
            .last_sweep
            .is_none_or(|t| now.saturating_duration_since(t) >= RATE_LIMIT_SWEEP_INTERVAL)
        {
            state.buckets.retain(|_, b| {
                b.hits
                    .back()
                    .is_some_and(|&t| now.saturating_duration_since(t) < b.window)
            });
            state.last_sweep = Some(now);
        }
        let entry = state.buckets.entry(key).or_insert_with(|| RateBucket {
            window,
            hits: VecDeque::new(),
        });
        entry.window = window;
        let queue = &mut entry.hits;
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= max_requests {
            return Err(ServiceError::RateLimited(format!(
                "{bucket} 요청 한도({max_requests}/{window_secs}s)를 초과했습니다"
            )));
        }
        queue.push_back(now);
        Ok(())
    }
}

/// `StorageBackend` + `BlobStore` + `AppConfig`를 통합 관리하는 코어 서비스.
#[derive(Debug, Clone)]
pub struct AppService {
    config: AppConfig,
    storage: Arc<dyn StorageBackend>,
    blob_store: Arc<dyn BlobStore>,
    rate_limiter: Arc<RateLimiter>,
    device_pat_handoff: Arc<Mutex<HashMap<String, String>>>,
    plan_events: broadcast::Sender<PlanRealtimeEvent>,
}

impl AppService {
    /// 설정 파일 기반으로 `SQLite` 저장소와 `local`/`s3` 스토리지 구현체를 조립한다.
    pub fn from_config(config: AppConfig) -> Result<Self, ServiceError> {
        config.validate()?;

        let storage: Arc<dyn StorageBackend> = match config.database.driver {
            DatabaseDriver::Sqlite => {
                let sqlite = SqliteStorage::open(&SqliteOpenOptions {
                    path: config.database.sqlite.path.clone(),
                    wal_mode: config.database.sqlite.wal_mode,
                    busy_timeout_ms: config.database.sqlite.busy_timeout_ms,
                })?;
                Arc::new(sqlite)
            }
            DatabaseDriver::Postgres => {
                return Err(ServiceError::UnsupportedDriver(
                    "postgres (Phase 4에서 sqlx-postgres 구현 예정)".to_string(),
                ));
            }
        };

        let blob_store: Arc<dyn BlobStore> = match config.storage.provider {
            StorageProvider::Local => Arc::new(LocalFsBlobStore::new(
                config.storage.local.root_dir.clone(),
            )?),
            StorageProvider::S3 => Arc::new(S3BlobStore::new(config.storage.s3.clone())?),
        };

        let (plan_events, _) = broadcast::channel(256);
        Ok(Self {
            config,
            storage,
            blob_store,
            rate_limiter: Arc::new(RateLimiter::default()),
            device_pat_handoff: Arc::new(Mutex::new(HashMap::new())),
            plan_events,
        })
    }

    /// 테스트·커스텀 의존성 주입용 생성자.
    pub fn new(
        config: AppConfig,
        storage: Arc<dyn StorageBackend>,
        blob_store: Arc<dyn BlobStore>,
    ) -> Self {
        let (plan_events, _) = broadcast::channel(256);
        Self {
            config,
            storage,
            blob_store,
            rate_limiter: Arc::new(RateLimiter::default()),
            device_pat_handoff: Arc::new(Mutex::new(HashMap::new())),
            plan_events,
        }
    }

    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    pub fn storage(&self) -> &dyn StorageBackend {
        self.storage.as_ref()
    }

    pub fn blob_store(&self) -> &dyn BlobStore {
        self.blob_store.as_ref()
    }

    /// 실시간 플랜 변경 브로드캐스트 채널 구독자를 반환한다(`GET /api/v2/plans/{id}/ws`).
    pub fn subscribe_plan_events(&self) -> broadcast::Receiver<PlanRealtimeEvent> {
        self.plan_events.subscribe()
    }

    pub(crate) fn publish_plan_event(
        &self,
        plan_id: &str,
        seq: i64,
        actor_id: &str,
        op_type: &str,
    ) {
        let _ = self.plan_events.send(PlanRealtimeEvent {
            plan_id: plan_id.to_string(),
            seq,
            actor_id: actor_id.to_string(),
            op_type: op_type.to_string(),
        });
    }

    /// 지정된 버킷·클라이언트 키의 슬라이딩 윈도우 레이트 리밋을 검사한다.
    pub fn check_rate_limit(
        &self,
        bucket: &str,
        client_key: &str,
        max_requests: usize,
        window_secs: u64,
    ) -> Result<(), ServiceError> {
        self.rate_limiter
            .check_and_record(bucket, client_key, max_requests, window_secs)
    }

    pub(crate) fn stash_device_pat(&self, device_id: &str, pat_token: String) {
        self.device_pat_handoff
            .lock()
            .insert(device_id.to_string(), pat_token);
    }

    pub(crate) fn take_device_pat(&self, device_id: &str) -> Option<String> {
        self.device_pat_handoff.lock().remove(device_id)
    }

    /// 파일을 `local`/`s3` 스토리지에 `UUIDv7` 키로 저장한 뒤 `SQLite` `attachments` 메타를 기록한다.
    ///
    /// - DB 기록에 실패하면 방금 올린 스토리지 파일을 즉시 롤백 삭제해 고아 파일을 방지한다.
    pub fn upload_attachment(
        &self,
        input: UploadAttachmentInput,
        bytes: &[u8],
    ) -> Result<AttachmentMeta, ServiceError> {
        let limit_bytes = self
            .config
            .storage
            .max_file_size_mb
            .saturating_mul(1024 * 1024);
        let actual_bytes = bytes.len() as u64;
        if actual_bytes > limit_bytes {
            return Err(ServiceError::FileTooLarge {
                limit_bytes,
                actual_bytes,
            });
        }

        if let Some(ext) = Path::new(&input.original_name)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
        {
            if self
                .config
                .storage
                .blocked_extensions
                .iter()
                .any(|blocked| blocked.eq_ignore_ascii_case(&ext))
            {
                return Err(ServiceError::BlockedExtension(ext));
            }
        }

        let stored = self.blob_store.put(&input.plan_id, bytes)?;
        let meta = AttachmentMeta {
            id: stored.file_id,
            plan_id: input.plan_id,
            entity_type: input.entity_type,
            entity_id: input.entity_id,
            storage_provider: stored.provider,
            storage_bucket: stored.bucket,
            storage_key: stored.storage_key.clone(),
            original_name: input.original_name,
            mime_type: input.mime_type,
            byte_size: stored.byte_size,
            sha256: stored.sha256,
            uploaded_by: input.uploaded_by,
            updated_seq: input.updated_seq,
            deleted_seq: None,
            purged_at: None,
            created_at: Utc::now().to_rfc3339(),
        };

        if let Err(err) = self.storage.insert_attachment(&meta) {
            if let Ok(key) = StorageKey::parse(&stored.storage_key) {
                let _ = self.blob_store.delete(&key);
            }
            return Err(ServiceError::Storage(err));
        }

        Ok(meta)
    }
}

#[cfg(test)]
impl AppService {
    /// 테스트용. `user_id`의 브라우저 로그인을 만들어 API가 보는 액터를 돌려준다.
    pub(crate) fn signed_in(&self, user_id: &str) -> Result<AuthenticatedActor, ServiceError> {
        let record = self
            .storage
            .find_user_by_id(user_id)?
            .ok_or_else(|| ServiceError::Unauthorized(user_id.to_string()))?;
        let session = xplanner_domain::AuthSessionRecord {
            id: uuid::Uuid::now_v7().to_string(),
            user_id: user_id.to_string(),
            refresh_hash: uuid::Uuid::now_v7().to_string(),
            device_label: None,
            ip_address: None,
            expires_at: "9999-01-01T00:00:00+00:00".to_string(),
            revoked_at: None,
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        let hash = record.password_hash.as_deref().unwrap_or_default();
        self.storage.create_session(
            &session,
            xplanner_storage::Precondition::PasswordUnchanged(hash),
        )?;
        Ok(AuthenticatedActor {
            user: record.profile,
            session_id: Some(session.id),
            pat_id: None,
            client_type: None,
            pat_scopes: None,
        })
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
    fn rate_limiter_evicts_keys_whose_window_has_passed() -> Result<(), ServiceError> {
        let limiter = RateLimiter::default();
        let start = Instant::now();
        for i in 0..1_000 {
            limiter.check_and_record_at(start, "auth.login", &format!("10.0.0.{i}"), 20, 60)?;
        }
        assert_eq!(limiter.state.lock().buckets.len(), 1_000);

        let later = start + Duration::from_secs(60) + RATE_LIMIT_SWEEP_INTERVAL;
        limiter.check_and_record_at(later, "auth.login", "198.51.100.1", 20, 60)?;
        assert_eq!(limiter.state.lock().buckets.len(), 1);

        for _ in 0..19 {
            limiter.check_and_record_at(later, "auth.login", "198.51.100.1", 20, 60)?;
        }
        assert!(matches!(
            limiter.check_and_record_at(later, "auth.login", "198.51.100.1", 20, 60),
            Err(ServiceError::RateLimited(_))
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn upload_attachment_rolls_back_blob_when_plan_fk_fails(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        // 차단 확장자 거부 확인
        let blocked = svc.upload_attachment(
            UploadAttachmentInput {
                plan_id: "nonexistent_plan".to_string(),
                entity_type: AttachmentEntityType::Document,
                entity_id: "doc_1".to_string(),
                original_name: "malware.exe".to_string(),
                mime_type: "application/octet-stream".to_string(),
                uploaded_by: None,
                updated_seq: 1,
            },
            b"MZ",
        );
        assert!(matches!(blocked, Err(ServiceError::BlockedExtension(_))));

        // 존재하지 않는 plan_id로 FK 실패 시 업로드된 파일도 롤백 삭제되어야 함
        let fk_err = svc.upload_attachment(
            UploadAttachmentInput {
                plan_id: "missing_plan".to_string(),
                entity_type: AttachmentEntityType::Document,
                entity_id: "doc_1".to_string(),
                original_name: "report.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                uploaded_by: None,
                updated_seq: 1,
            },
            b"%PDF-1.7",
        );
        assert!(matches!(fk_err, Err(ServiceError::Storage(_))));

        // uploads 디렉터리 하위에 잔존 파일이 없어야 함
        let upload_dir = dir.path().join("uploads").join("missing_plan");
        if upload_dir.exists() {
            let mut has_file = false;
            for entry in walk_files(&upload_dir)? {
                if entry.is_file() {
                    has_file = true;
                }
            }
            assert!(
                !has_file,
                "DB 커밋 실패 후 스토리지 파일이 롤백 삭제되어야 합니다"
            );
        }
        Ok(())
    }

    fn walk_files(dir: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                out.extend(walk_files(&path)?);
            } else {
                out.push(path);
            }
        }
        Ok(out)
    }
}
