//! RBAC·S4 가드 적용 플랜 조회(`core`/`changes`), 원자적 `MutationBatch`, 첨부파일 업로드/다운로드/삭제 서비스.

use std::path::Path;

use chrono::Utc;
use uuid::Uuid;
use xplanner_blob::{
    build_signed_media_url, is_transformable_image_mime, BlobError, GeneratedThumbnail,
    LocalThumbCache, MediaKind, SignedMediaUrl, StorageKey, ThumbFit, ThumbSpec,
    ALLOWED_THUMB_WIDTHS,
};
use xplanner_domain::{
    AttachmentEntityType, AttachmentMeta, DocumentEditContext, DomainCommand, MutationApplyResult,
    MutationBatch, MutationDryRunResult, PlanAccessContext, PlanChangesResponse, PlanCoreResponse,
    PlanRole, PlanSummary, WorkspaceBootstrapResponse, WorkspaceSummary,
};
use xplanner_storage::StorageError;

use crate::{AppService, ServiceError, UploadAttachmentInput};

/// 다운로드 응답 페이로드(메타 + 실제 파일 바이트).
#[derive(Debug, Clone)]
pub struct DownloadedAttachment {
    pub meta: AttachmentMeta,
    pub bytes: Vec<u8>,
}

/// 새 플랜 생성 입력.
#[derive(Debug, Clone)]
pub struct CreatePlanInput {
    pub workspace_id: String,
    pub name: String,
    pub visibility: Option<String>,
    pub start_date: String,
    pub status_date: String,
}

impl AppService {
    /// 사용자의 워크스페이스 목록을 반환한다.
    pub fn list_workspaces(&self, user_id: &str) -> Result<Vec<WorkspaceSummary>, ServiceError> {
        Ok(self.storage.list_user_workspaces(user_id)?)
    }

    /// 워크스페이스 부트스트랩(메타 + 접근 가능한 플랜 요약)을 반환한다.
    pub fn get_workspace_bootstrap(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<WorkspaceBootstrapResponse, ServiceError> {
        self.storage
            .get_workspace_bootstrap(workspace_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("workspace={workspace_id}")))
            })
    }

    /// 워크스페이스 내 신규 플랜을 생성한다 (`editor` 이상 권한 필요).
    pub fn create_plan(
        &self,
        user_id: &str,
        input: &CreatePlanInput,
    ) -> Result<PlanSummary, ServiceError> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(ServiceError::Validation(
                "플랜 이름을 입력해 주세요".to_string(),
            ));
        }

        let ws = self.get_workspace_bootstrap(&input.workspace_id, user_id)?;
        if ws.workspace.archived_at.is_some() {
            return Err(ServiceError::Forbidden(
                "아카이브된 워크스페이스에는 플랜을 생성할 수 없습니다".to_string(),
            ));
        }
        if !matches!(ws.workspace.role.as_str(), "owner" | "admin" | "editor") {
            return Err(ServiceError::Forbidden(
                "플랜 생성 권한이 없습니다 (editor 이상 필요)".to_string(),
            ));
        }

        if chrono::NaiveDate::parse_from_str(input.start_date.trim(), "%Y-%m-%d").is_err() {
            return Err(ServiceError::validation_detail(
                "startDate",
                "invalid_date_format",
                None,
                format!(
                    "Invalid startDate '{}'. Expected ISO date YYYY-MM-DD",
                    input.start_date
                ),
            ));
        }
        if chrono::NaiveDate::parse_from_str(input.status_date.trim(), "%Y-%m-%d").is_err() {
            return Err(ServiceError::validation_detail(
                "statusDate",
                "invalid_date_format",
                None,
                format!(
                    "Invalid statusDate '{}'. Expected ISO date YYYY-MM-DD",
                    input.status_date
                ),
            ));
        }

        let visibility = input.visibility.as_deref().unwrap_or("workspace").trim();
        if !matches!(visibility, "workspace" | "private") {
            return Err(ServiceError::invalid_enum(
                "visibility",
                visibility,
                &["workspace", "private"],
            ));
        }

        let plan_id = Uuid::now_v7().to_string();
        let member_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        Ok(self.storage.create_plan(
            &plan_id,
            &input.workspace_id,
            user_id,
            &member_id,
            name,
            visibility,
            &input.start_date,
            &input.status_date,
            &now,
        )?)
    }

    /// 플랜 접근 권한을 검증하고 컨텍스트를 반환한다(비인가/존재하지 않는 플랜은 `NotFound`로 은닉).
    pub fn require_plan_access(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanAccessContext, ServiceError> {
        let ctx = self
            .storage
            .get_plan_access_context(plan_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("plan={plan_id}")))
            })?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_read(&now) {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "plan={plan_id}"
            ))));
        }
        Ok(ctx)
    }

    /// S4 민감 재무 조회 권한(`cost.view` 또는 `admin+`)을 강제한다(A5.1, A6.2).
    pub fn require_s4_view_access(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanAccessContext, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_view_s4_financials(&now) {
            return Err(ServiceError::Forbidden(
                "S4 민감 재무 조회 권한(cost.view)이 필요합니다".to_string(),
            ));
        }
        Ok(ctx)
    }

    /// `GET /api/v2/plans/:id/core` — Schedule Core Read Slice 조회.
    pub fn get_plan_core(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanCoreResponse, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        self.storage
            .get_plan_core(plan_id, user_id, ctx)?
            .ok_or_else(|| ServiceError::Storage(StorageError::NotFound(format!("plan={plan_id}"))))
    }

    /// `POST /api/v2/plans/:id/mutations` — RBAC 검증 + 배치 한도 검사 + 원자적 커맨드 실행.
    pub fn apply_plan_mutations(
        &self,
        plan_id: &str,
        user_id: &str,
        batch: &MutationBatch,
    ) -> Result<MutationApplyResult, ServiceError> {
        if batch.commands.is_empty() {
            return Err(ServiceError::Validation(
                "최소 1개 이상의 커맨드가 필요합니다".to_string(),
            ));
        }
        if batch.commands.len() > self.config.sync.max_batch_commands {
            return Err(ServiceError::Validation(format!(
                "단일 배치 최대 커맨드 수({})를 초과했습니다",
                self.config.sync.max_batch_commands
            )));
        }

        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_schedule(&now) {
            let is_contributor_progress_only = ctx.is_writable_lifecycle()
                && ctx.effective_role(&now) == Some(PlanRole::Contributor)
                && self.is_contributor_progress_only_batch(plan_id, user_id, batch)?;
            if !is_contributor_progress_only {
                return Err(ServiceError::Forbidden(
                    "일정 수정 권한이 없거나 아카이브된 플랜입니다 (editor 이상, contributor는 본인 배정 작업 진척률만 수정 가능)"
                        .to_string(),
                ));
            }
        }

        let wbs_before = self.snapshot_wbs_patch_targets(plan_id, batch);
        let res = self.storage.apply_mutation_batch(
            plan_id,
            user_id,
            batch,
            self.config.sync.conflict_policy,
            &now,
        )?;
        if !res.deduplicated && res.applied_ops > 0 {
            self.publish_plan_event(plan_id, res.applied_seq, user_id, "mutations.batch");
            self.notify_wbs_mutations(
                &ctx.workspace_id,
                plan_id,
                user_id,
                batch,
                &wbs_before,
                &now,
            );
        }
        Ok(res)
    }

    /// `POST /api/v2/plans/:id/mutations?dryRun=true` — 동일 RBAC 및 불변식 검증 후 `tx.rollback()`으로 무커밋 시뮬레이션.
    pub fn dry_run_plan_mutations(
        &self,
        plan_id: &str,
        user_id: &str,
        batch: &MutationBatch,
    ) -> Result<MutationDryRunResult, ServiceError> {
        if batch.commands.is_empty() {
            return Err(ServiceError::Validation(
                "최소 1개 이상의 커맨드가 필요합니다".to_string(),
            ));
        }
        if batch.commands.len() > self.config.sync.max_batch_commands {
            return Err(ServiceError::Validation(format!(
                "단일 배치 최대 커맨드 수({})를 초과했습니다",
                self.config.sync.max_batch_commands
            )));
        }

        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_schedule(&now) {
            let is_contributor_progress_only = ctx.is_writable_lifecycle()
                && ctx.effective_role(&now) == Some(PlanRole::Contributor)
                && self.is_contributor_progress_only_batch(plan_id, user_id, batch)?;
            if !is_contributor_progress_only {
                return Err(ServiceError::Forbidden(
                    "일정 수정 권한이 없거나 아카이브된 플랜입니다 (editor 이상, contributor는 본인 배정 작업 진척률만 수정 가능)"
                        .to_string(),
                ));
            }
        }

        // INV-CLI-03 & FA-03: tx.rollback() 수행, plan_events 브로드캐스트 발행 안 함
        Ok(self.storage.dry_run_mutation_batch(
            plan_id,
            user_id,
            batch,
            self.config.sync.conflict_policy,
            &now,
        )?)
    }

    fn is_contributor_progress_only_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        batch: &MutationBatch,
    ) -> Result<bool, ServiceError> {
        for cmd in &batch.commands {
            let DomainCommand::WbsTaskPatch {
                task_id, fields, ..
            } = cmd
            else {
                return Ok(false);
            };
            let Some(obj) = fields.as_object() else {
                return Ok(false);
            };
            if obj.is_empty()
                || !obj.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "percentComplete" | "progress" | "progressMethod"
                    )
                })
            {
                return Ok(false);
            }
            if !self
                .storage
                .is_wbs_task_assigned_to_user(plan_id, task_id, user_id)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// 단건 첨부파일 메타데이터 조회 (RBAC 읽기 검증).
    pub fn get_plan_attachment_meta(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
    ) -> Result<AttachmentMeta, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        let Some(meta) = self.storage.get_attachment(attachment_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        };
        if meta.plan_id != plan_id {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        }
        if meta.entity_type == AttachmentEntityType::Document {
            if let Some((visibility, author_user_id, _)) =
                self.storage
                    .get_document_edit_info(plan_id, &meta.entity_id, user_id)?
            {
                if visibility == "private" && author_user_id.as_deref() != Some(user_id) {
                    return Err(ServiceError::Storage(StorageError::NotFound(format!(
                        "attachment={attachment_id}"
                    ))));
                }
            }
        }
        Ok(meta)
    }

    /// `GET /api/v2/plans/:id/changes?since_seq=N` — 증분 변경 + Tombstone + 민감도 필터링 조회.
    pub fn get_plan_changes(
        &self,
        plan_id: &str,
        user_id: &str,
        since_seq: i64,
    ) -> Result<PlanChangesResponse, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let can_view_s4 = ctx.can_view_s4_financials(&now);
        Ok(self
            .storage
            .get_plan_changes(plan_id, since_seq.max(0), can_view_s4, user_id)?)
    }

    /// 플랜 첨부파일 목록 조회 (RBAC 읽기 + 타인 비공개 문서 첨부 은닉).
    pub fn list_plan_attachments(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<AttachmentMeta>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_plan_attachments(plan_id, user_id)?)
    }

    /// RBAC 검증 후 `local`/`s3`에 `UUIDv7` 키로 저장하고 `attachments` 메타와 `plan_op_logs`를 기록한다.
    pub fn upload_plan_attachment(
        &self,
        user_id: &str,
        input: UploadAttachmentInput,
        bytes: &[u8],
    ) -> Result<AttachmentMeta, ServiceError> {
        let ctx = self.require_plan_access(&input.plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_upload_attachment(&now) {
            return Err(ServiceError::Forbidden(
                "첨부파일 업로드 권한이 없거나 아카이브된 플랜입니다 (contributor 이상 필요)"
                    .to_string(),
            ));
        }
        if input.entity_type == AttachmentEntityType::Document {
            let Some((visibility, author_user_id, linked_own)) = self
                .storage
                .get_document_edit_info(&input.plan_id, &input.entity_id, user_id)?
            else {
                return Err(ServiceError::Storage(StorageError::NotFound(format!(
                    "document={}",
                    input.entity_id
                ))));
            };
            let is_author = author_user_id.as_deref() == Some(user_id);
            if visibility == "private" && !is_author {
                return Err(ServiceError::Forbidden(
                    "타인의 비공개 문서에는 첨부파일을 업로드할 수 없습니다".to_string(),
                ));
            }
            if !ctx.can_edit_document(
                DocumentEditContext {
                    visibility: &visibility,
                    is_author,
                    linked_to_own_execution_task: linked_own,
                },
                &now,
            ) {
                return Err(ServiceError::Forbidden(
                    "해당 문서에 첨부파일을 업로드할 권한이 없습니다".to_string(),
                ));
            }
        }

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
        let mut meta = AttachmentMeta {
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
            uploaded_by: Some(user_id.to_string()),
            updated_seq: 0,
            deleted_seq: None,
            purged_at: None,
            created_at: now,
        };

        let tx_id = Uuid::now_v7().to_string();
        match self
            .storage
            .insert_attachment_with_op_log(&meta, &tx_id, user_id)
        {
            Ok(seq) => {
                meta.updated_seq = seq;
                Ok(meta)
            }
            Err(err) => {
                if let Ok(key) = StorageKey::parse(&stored.storage_key) {
                    let _ = self.blob_store.delete(&key);
                }
                Err(ServiceError::Storage(err))
            }
        }
    }

    /// RBAC 읽기 검증 후 스토리지에서 파일 바이트와 원본 파일명 메타를 함께 반환한다.
    pub fn download_plan_attachment(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
    ) -> Result<DownloadedAttachment, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        let Some(meta) = self.storage.get_attachment(attachment_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        };
        if meta.plan_id != plan_id {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        }
        if meta.entity_type == AttachmentEntityType::Document {
            if let Some((visibility, author_user_id, _)) =
                self.storage
                    .get_document_edit_info(plan_id, &meta.entity_id, user_id)?
            {
                if visibility == "private" && author_user_id.as_deref() != Some(user_id) {
                    return Err(ServiceError::Storage(StorageError::NotFound(format!(
                        "attachment={attachment_id}"
                    ))));
                }
            }
        }

        let key = StorageKey::parse(&meta.storage_key)?;
        let bytes = self.blob_store.get(&key)?;
        Ok(DownloadedAttachment { meta, bytes })
    }

    /// RBAC 및 비공개 문서 격리 검증 후 단기 HMAC 서명 미디어 URL (`files.xplanflow.com`)을 발급한다 (`BL-CLI-028`).
    /// `[storage.media]`가 미설정이면 `Ok(None)`을 반환하여 호출자가 기존 스트리밍 경로로 폴백하게 한다 (`INV-MEDIA-05`).
    pub fn sign_plan_attachment_media_url(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
        kind: MediaKind,
        width: Option<u32>,
        fit: Option<ThumbFit>,
    ) -> Result<Option<SignedMediaUrl>, ServiceError> {
        let meta = self.get_plan_attachment_meta(plan_id, attachment_id, user_id)?;
        if kind == MediaKind::Img && !is_transformable_image_mime(&meta.mime_type) {
            return Err(ServiceError::Validation(format!(
                "Dynamic thumbnails are only supported for safe raster images (mime={})",
                meta.mime_type
            )));
        }

        let media_cfg = &self.config.storage.media;
        let base_url = media_cfg.public_base_url.trim();
        if base_url.is_empty() {
            return Ok(None);
        }
        let Some(secret) = media_cfg.resolve_signing_secret() else {
            return Ok(None);
        };

        if let Some(w) = width {
            if !ALLOWED_THUMB_WIDTHS.contains(&w) {
                return Err(ServiceError::invalid_enum_u32(
                    "width",
                    w,
                    ALLOWED_THUMB_WIDTHS,
                ));
            }
        }
        let signed = build_signed_media_url(
            base_url,
            &secret,
            kind,
            &meta.storage_key,
            width,
            fit,
            Utc::now(),
            media_cfg.url_ttl_secs,
        )
        .map_err(|err| ServiceError::Validation(err.to_string()))?;

        Ok(Some(signed))
    }

    /// Validates RBAC, safe raster MIME, and thumbnail spec, returning the deterministic `ETag`
    /// for local pure-Rust thumbnails (`BL-CLI-030`).
    pub fn resolve_local_thumbnail_etag(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
        width: Option<u32>,
        fit: Option<ThumbFit>,
    ) -> Result<(ThumbSpec, String), ServiceError> {
        if let Some(w) = width {
            if !ALLOWED_THUMB_WIDTHS.contains(&w) {
                return Err(ServiceError::invalid_enum_u32(
                    "width",
                    w,
                    ALLOWED_THUMB_WIDTHS,
                ));
            }
        }
        let spec =
            ThumbSpec::new(width, fit).map_err(|err| ServiceError::Validation(err.to_string()))?;
        let meta = self.get_plan_attachment_meta(plan_id, attachment_id, user_id)?;
        if !is_transformable_image_mime(&meta.mime_type) {
            return Err(ServiceError::Validation(format!(
                "Dynamic thumbnails are only supported for safe raster images (mime={})",
                meta.mime_type
            )));
        }
        let etag = spec.etag(&meta.sha256);
        Ok((spec, etag))
    }

    /// Serves a cached or freshly rendered pure-Rust thumbnail for local / self-hosted servers (`BL-CLI-030`).
    ///
    /// Intended to be invoked inside `tokio::task::spawn_blocking` with a concurrency semaphore.
    pub fn get_or_generate_local_thumbnail(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
        spec: ThumbSpec,
    ) -> Result<GeneratedThumbnail, ServiceError> {
        let meta = self.get_plan_attachment_meta(plan_id, attachment_id, user_id)?;
        if !is_transformable_image_mime(&meta.mime_type) {
            return Err(ServiceError::Validation(format!(
                "Dynamic thumbnails are only supported for safe raster images (mime={})",
                meta.mime_type
            )));
        }

        let cache = LocalThumbCache::new(&self.config.storage.local.thumb_cache_dir);
        let blob_store = &self.blob_store;
        let storage_key = &meta.storage_key;
        let thumb = cache
            .get_or_generate(&meta.sha256, &meta.mime_type, spec, || {
                let key = StorageKey::parse(storage_key)?;
                blob_store.get(&key)
            })
            .map_err(|err| match err {
                BlobError::Thumbnail(message) => ServiceError::ValidationCode {
                    code: "thumbnail_error",
                    message,
                },
                other => ServiceError::Blob(other),
            })?;
        Ok(thumb)
    }

    /// RBAC 쓰기 검증 후 첨부파일을 Soft Delete(Tombstone) 처리한다.
    pub fn delete_plan_attachment(
        &self,
        plan_id: &str,
        attachment_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some(meta) = self.storage.get_attachment(attachment_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        };
        if meta.plan_id != plan_id {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "attachment={attachment_id}"
            ))));
        }
        if meta.entity_type == AttachmentEntityType::Document {
            if let Some((visibility, author_user_id, _)) =
                self.storage
                    .get_document_edit_info(plan_id, &meta.entity_id, user_id)?
            {
                if visibility == "private" && author_user_id.as_deref() != Some(user_id) {
                    return Err(ServiceError::Forbidden(
                        "타인의 비공개 문서 첨부파일은 삭제할 수 없습니다".to_string(),
                    ));
                }
            }
        }
        let is_uploader = meta.uploaded_by.as_deref() == Some(user_id);
        if !ctx.can_delete_attachment(is_uploader, &now) {
            return Err(ServiceError::Forbidden(
                "첨부파일 삭제 권한이 없거나 아카이브된 플랜입니다".to_string(),
            ));
        }

        let tx_id = Uuid::now_v7().to_string();
        self.storage
            .soft_delete_attachment_with_op_log(plan_id, attachment_id, &tx_id, user_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!(
                    "attachment={attachment_id}"
                )))
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xplanner_domain::{AttachmentEntityType, DomainCommand, MutationBatch};

    use super::*;
    use crate::{AppConfig, SetupOwnerInput};

    fn setup_service(
    ) -> Result<(tempfile::TempDir, AppService, String, String), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "pm@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "PM".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.unwrap_or_default();
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id,
                name: "차세대 간트".to_string(),
                visibility: None,
                start_date: "2026-01-05".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        Ok((dir, svc, owner.user.id, plan.id))
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test uses ? for setup and assert! for verification"
    )]
    fn plan_mutations_invariants_idempotency_changes_and_attachments_work(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc, user_id, plan_id) = setup_service()?;

        // 1. WBS 작업 2개 생성 + 의존성 추가 (단일 배치)
        let batch1 = MutationBatch {
            client_op_id: Some("op-init-1".to_string()),
            tx_id: "tx-1".to_string(),
            base_seq: 0,
            commands: vec![
                DomainCommand::WbsTaskCreate {
                    task_id: "t1".to_string(),
                    parent_id: None,
                    rank: "a0".to_string(),
                    name: "요구사항 분석".to_string(),
                    duration: 5,
                    custom_code: None,
                },
                DomainCommand::WbsTaskCreate {
                    task_id: "t2".to_string(),
                    parent_id: None,
                    rank: "a1".to_string(),
                    name: "DB 설계".to_string(),
                    duration: 3,
                    custom_code: None,
                },
                DomainCommand::WbsDepAdd {
                    dependency_id: "d1".to_string(),
                    predecessor_id: "t1".to_string(),
                    successor_id: "t2".to_string(),
                    dep_type: "FS".to_string(),
                    lag: 0,
                },
            ],
        };
        let res1 = svc.apply_plan_mutations(&plan_id, &user_id, &batch1)?;
        assert_eq!(res1.applied_seq, 3);
        assert!(!res1.deduplicated);

        // 동일 client_op_id 재전송 -> 멱등 처리
        let res1_dup = svc.apply_plan_mutations(&plan_id, &user_id, &batch1)?;
        assert!(res1_dup.deduplicated);
        assert_eq!(res1_dup.applied_seq, 3);

        // 2. 역방향 의존성(t2 -> t1) 추가 시도 -> DAG 순환 차단(A2.3)
        let cycle_batch = MutationBatch {
            client_op_id: Some("op-cycle".to_string()),
            tx_id: "tx-cycle".to_string(),
            base_seq: 3,
            commands: vec![DomainCommand::WbsDepAdd {
                dependency_id: "d2".to_string(),
                predecessor_id: "t2".to_string(),
                successor_id: "t1".to_string(),
                dep_type: "FS".to_string(),
                lag: 0,
            }],
        };
        assert!(svc
            .apply_plan_mutations(&plan_id, &user_id, &cycle_batch)
            .is_err());

        // 3. t2를 t1 하위로 indent 이동 -> 기존 (t1 -> t2) 의존성 A2.2 자동 정리!
        let move_batch = MutationBatch {
            client_op_id: Some("op-move".to_string()),
            tx_id: "tx-move".to_string(),
            base_seq: 3,
            commands: vec![DomainCommand::WbsTaskMove {
                task_id: "t2".to_string(),
                base_row_version: 1,
                new_parent_id: Some("t1".to_string()),
                new_rank: "a0".to_string(),
            }],
        };
        let moved = svc.apply_plan_mutations(&plan_id, &user_id, &move_batch)?;
        assert_eq!(moved.pruned_dependency_ids, vec!["d1".to_string()]);

        // 4. 필드 패치 + 첨부파일 업로드/다운로드/삭제 + 증분 changes 검증
        let patch_batch = MutationBatch {
            client_op_id: Some("op-patch".to_string()),
            tx_id: "tx-patch".to_string(),
            base_seq: moved.applied_seq,
            commands: vec![DomainCommand::WbsTaskPatch {
                task_id: "t2".to_string(),
                base_row_version: 2,
                fields: json!({ "duration": 7, "note": "보완됨" }),
            }],
        };
        let patched = svc.apply_plan_mutations(&plan_id, &user_id, &patch_batch)?;
        assert_eq!(patched.applied_ops, 1);

        let uploaded = svc.upload_plan_attachment(
            &user_id,
            UploadAttachmentInput {
                plan_id: plan_id.clone(),
                entity_type: AttachmentEntityType::Plan,
                entity_id: plan_id.clone(),
                original_name: "간트_일정표.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                uploaded_by: Some(user_id.clone()),
                updated_seq: 0,
            },
            b"%PDF-1.7 test",
        )?;
        let dl = svc.download_plan_attachment(&plan_id, &uploaded.id, &user_id)?;
        assert_eq!(dl.meta.original_name, "간트_일정표.pdf");
        assert_eq!(dl.bytes, b"%PDF-1.7 test");

        let del_seq = svc.delete_plan_attachment(&plan_id, &uploaded.id, &user_id)?;
        assert!(del_seq > uploaded.updated_seq);

        let core = svc.get_plan_core(&plan_id, &user_id)?;
        assert_eq!(core.tasks.len(), 2);
        assert!(core.dependencies.is_empty());

        let changes = svc.get_plan_changes(&plan_id, &user_id, 3)?;
        assert_eq!(changes.latest_seq, del_seq);
        assert!(!changes.op_logs.is_empty());
        assert_eq!(changes.attachments.len(), 1);
        assert!(changes.attachments[0].deleted_seq.is_some());

        Ok(())
    }
}
