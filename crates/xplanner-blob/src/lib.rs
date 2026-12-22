//! `XPlanner` v2 첨부파일 스토리지 추상화 (`local` 파일시스템 + `s3` 오브젝트 스토리지).
//!
//! - DB에는 파일 바이트를 저장하지 않고, `UUIDv7` 기반 키로 외부 스토리지에 저장한다.
//! - 원본 파일명은 저장 경로에 절대 포함하지 않아 경로 순회·충돌·실행 위험을 차단한다.

mod media_sign;
mod s3;
mod sigv4;
mod thumbnail;

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use xplanner_domain::StorageProvider;

pub use media_sign::{
    build_signed_media_url, canonical_media_payload, is_transformable_image_mime, sign_media_token,
    validate_thumb_width, verify_media_token, MediaKind, SignedMediaUrl, ThumbFit,
    ALLOWED_THUMB_WIDTHS, DEFAULT_THUMB_WIDTH, MAX_MEDIA_URL_TTL_SECS, MIN_MEDIA_URL_TTL_SECS,
};
pub use s3::{S3BlobStore, S3StoreConfig};
pub use sigv4::S3Credentials;
pub use thumbnail::{
    render_thumbnail, GeneratedThumbnail, LocalThumbCache, RenderedThumbnail, ThumbSource,
    ThumbSpec, DEFAULT_THUMB_JPEG_QUALITY, MAX_THUMB_DECODE_ALLOC_BYTES,
    MAX_THUMB_SOURCE_DIMENSION,
};

/// 스토리지 입출력 및 경로 검증 오류.
#[derive(Debug, Error)]
pub enum BlobError {
    #[error("유효하지 않은 스토리지 키 또는 식별자입니다: {0}")]
    InvalidKey(String),

    #[error("요청한 파일을 찾을 수 없습니다: {0}")]
    NotFound(String),

    #[error("스토리지 I/O 오류: {0}")]
    Io(#[from] std::io::Error),

    #[error("S3 설정이 올바르지 않습니다: {0}")]
    InvalidS3Config(String),

    #[error("S3 HTTP 오류 ({operation} key={key}, status={status}): {body}")]
    HttpStatus {
        status: u16,
        operation: String,
        key: String,
        body: String,
    },

    #[error("S3 네트워크/전송 오류: {0}")]
    Transport(String),

    #[error("로컬 썸네일 생성 오류: {0}")]
    Thumbnail(String),
}

/// 스토리지 저장 완료 결과(SQLite `attachments` 테이블에 기록할 메타).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    pub file_id: String,
    pub provider: StorageProvider,
    pub bucket: Option<String>,
    pub storage_key: String,
    pub byte_size: u64,
    pub sha256: String,
}

/// 경로 순회를 원천 차단하는 검증된 스토리지 키(`<plan_id>/<yyyy>/<mm>/<uuid_v7>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageKey {
    file_id: String,
    key: String,
}

impl StorageKey {
    /// 새 `UUIDv7` 파일 ID와 `<plan_id>/<yyyy>/<mm>/<uuid_v7>` 형태의 안전한 키를 생성한다.
    pub fn generate(
        plan_id: &str,
        now: DateTime<Utc>,
        prefix: Option<&str>,
    ) -> Result<Self, BlobError> {
        validate_segment(plan_id)?;
        let file_id = Uuid::now_v7().to_string();
        let year = now.format("%Y");
        let month = now.format("%m");

        let key = match prefix.map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => {
                for seg in p.split('/') {
                    validate_segment(seg)?;
                }
                format!("{p}/{plan_id}/{year}/{month}/{file_id}")
            }
            None => format!("{plan_id}/{year}/{month}/{file_id}"),
        };

        Ok(Self { file_id, key })
    }

    /// 기존 DB에서 읽은 스토리지 키 문자열을 안전하게 재검증한다.
    pub fn parse(raw: &str) -> Result<Self, BlobError> {
        if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') {
            return Err(BlobError::InvalidKey(raw.to_string()));
        }
        let segments: Vec<&str> = raw.split('/').collect();
        if segments.len() < 4 {
            return Err(BlobError::InvalidKey(raw.to_string()));
        }
        for seg in &segments {
            validate_segment(seg)?;
        }
        let file_id = (*segments
            .last()
            .ok_or_else(|| BlobError::InvalidKey(raw.to_string()))?)
        .to_string();
        Ok(Self {
            file_id,
            key: raw.to_string(),
        })
    }

    pub fn file_id(&self) -> &str {
        &self.file_id
    }

    pub fn as_str(&self) -> &str {
        &self.key
    }
}

fn validate_segment(seg: &str) -> Result<(), BlobError> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(BlobError::InvalidKey(seg.to_string()));
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BlobError::InvalidKey(seg.to_string()));
    }
    Ok(())
}

/// 로컬 파일시스템 및 S3 호환 오브젝트 스토리지 공용 추상화 Trait.
pub trait BlobStore: Send + Sync + fmt::Debug {
    fn provider(&self) -> StorageProvider;
    fn bucket(&self) -> Option<&str>;
    fn prefix(&self) -> Option<&str>;

    /// 새 `UUIDv7` 키로 바이트를 원자적 저장하고 크기·SHA-256을 반환한다.
    fn put(&self, plan_id: &str, bytes: &[u8]) -> Result<StoredObject, BlobError>;

    /// 저장된 키의 전체 바이트를 읽는다.
    fn get(&self, key: &StorageKey) -> Result<Vec<u8>, BlobError>;

    /// 저장된 키의 객체를 삭제한다. 이미 없으면 `Ok(false)`를 반환한다.
    fn delete(&self, key: &StorageKey) -> Result<bool, BlobError>;

    /// 객체 존재 여부를 확인한다.
    fn exists(&self, key: &StorageKey) -> Result<bool, BlobError>;
}

/// 설정된 로컬 디렉터리(`storage.local.root_dir`)에 UUID 파일명으로 저장하는 구현체.
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root_dir: PathBuf,
}

impl LocalFsBlobStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, BlobError> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        Ok(Self { root_dir })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn resolve_path(&self, key: &StorageKey) -> Result<PathBuf, BlobError> {
        let rel = Path::new(key.as_str());
        for comp in rel.components() {
            if !matches!(comp, Component::Normal(_)) {
                return Err(BlobError::InvalidKey(key.as_str().to_string()));
            }
        }
        Ok(self.root_dir.join(rel))
    }
}

impl BlobStore for LocalFsBlobStore {
    fn provider(&self) -> StorageProvider {
        StorageProvider::Local
    }

    fn bucket(&self) -> Option<&str> {
        None
    }

    fn prefix(&self) -> Option<&str> {
        None
    }

    fn put(&self, plan_id: &str, bytes: &[u8]) -> Result<StoredObject, BlobError> {
        let storage_key = StorageKey::generate(plan_id, Utc::now(), None)?;
        let target_path = self.resolve_path(&storage_key)?;
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let sha256 = hex::encode(Sha256::digest(bytes));
        let tmp_name = format!(".{}.tmp", storage_key.file_id());
        let tmp_path = target_path.with_file_name(tmp_name);

        let write_result = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &target_path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(BlobError::Io(err));
        }

        Ok(StoredObject {
            file_id: storage_key.file_id().to_string(),
            provider: StorageProvider::Local,
            bucket: None,
            storage_key: storage_key.as_str().to_string(),
            byte_size: bytes.len() as u64,
            sha256,
        })
    }

    fn get(&self, key: &StorageKey) -> Result<Vec<u8>, BlobError> {
        let path = self.resolve_path(key)?;
        match fs::read(&path) {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(BlobError::NotFound(key.as_str().to_string()))
            }
            Err(e) => Err(BlobError::Io(e)),
        }
    }

    fn delete(&self, key: &StorageKey) -> Result<bool, BlobError> {
        let path = self.resolve_path(key)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(BlobError::Io(e)),
        }
    }

    fn exists(&self, key: &StorageKey) -> Result<bool, BlobError> {
        let path = self.resolve_path(key)?;
        Ok(path.is_file())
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
    fn local_store_roundtrip_uses_uuid_key_and_computes_sha256(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = LocalFsBlobStore::new(dir.path())?;

        let payload = b"xplanner v2 attachment payload";
        let stored = store.put("01JFA120PLAN00000000000001", payload)?;

        assert_eq!(stored.provider, StorageProvider::Local);
        assert_eq!(stored.bucket, None);
        assert_eq!(stored.byte_size, payload.len() as u64);
        assert!(stored.storage_key.ends_with(&stored.file_id));
        assert!(Uuid::parse_str(&stored.file_id).is_ok());

        let parsed_key = StorageKey::parse(&stored.storage_key)?;
        assert!(store.exists(&parsed_key)?);
        assert_eq!(store.get(&parsed_key)?, payload);

        assert!(store.delete(&parsed_key)?);
        assert!(!store.exists(&parsed_key)?);
        Ok(())
    }

    #[test]
    fn rejects_path_traversal_segments() {
        assert!(StorageKey::generate("../escape", Utc::now(), None).is_err());
        assert!(StorageKey::parse("plan/2026/12/../../etc/passwd").is_err());
    }
}
