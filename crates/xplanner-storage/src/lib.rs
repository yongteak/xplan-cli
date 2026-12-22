//! `XPlanner` v2 저장소 추상화 레이어 (`StorageBackend` Trait + `SQLite` 1차 구현).
//!
//! 추후 `PostgreSQL` 어댑터를 추가할 때도 서비스·API·CLI 레이어 변경 없이
//! `StorageBackend` 구현체만 교체할 수 있도록 경계를 고정한다.

mod precondition;
#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "회귀 테스트는 ?로 준비하고 assert!로 검증한다"
)]
mod regression_tests;
pub mod sqlite;
mod sqlite_access;
mod sqlite_domains;
mod sqlite_notifications;
mod sqlite_org;
mod sqlite_sync;
mod sqlite_work;

pub use precondition::Precondition;

use std::fmt;
use std::path::Path;

use serde_json::Value;
use thiserror::Error;
use xplanner_domain::{
    AcceptIntakeToTaskResult, AcceptInviteResult, AccessRequestRecord, AttachmentMeta,
    AuditLogEntry, AuditLogItem, AuditLogQuery, AuthSessionRecord, BreakGlassResult,
    BulkUpsertResourcesInput, CapabilityWorkspaceInfo, ChecklistItemRecord, ClonePlanInput,
    CloseWeeklyInput, CommentRecord, ConflictPolicy, CreateChecklistItemInput, CreateCommentInput,
    CreateCostActualInput, CreateDocumentInput, CreateEntityLinkInput, CreateExecutionTaskInput,
    CreateGateTagInput, CreateIntakeInput, CreateRecordInput, CreateResourceAssignmentInput,
    CreateResourceInput, CreateSnapshotInput, CreateSolutionInput, CreateStakeholderInput,
    CreateTaskFromRecordInput, CreateTeamInput, CreateWorkFromDocumentInput, CreateWorkspaceInput,
    DeviceAuthRow, DocumentDetail, DocumentSummary, EntityAssigneeRecord, EntityLabelRecord,
    EntityLinkRecord, ExecutionTaskRecord, FinanceAssignmentRateRecord, FinanceBudgetRecord,
    FinanceCostActualRecord, FinanceSolutionRecord, FinanceTaskCostRecord, GateTagRecord,
    GlobalHomeResponse, GlobalListResponse, GlobalPortfolioResponse, GlobalQueryParams,
    ImportPlanInput, ImportPlanResult, IntakeItem, MemberImpactSummary, MemberProfileResponse,
    MutationApplyResult, MutationBatch, MutationDryRunResult, NotificationListQuery,
    NotificationListResponse, NotificationPreference, NotificationReadAllInput,
    NotificationReadAllResult, NotificationRetentionCutoffs, ParsedHumanKey, PatAuthRecord,
    PatSummary, PatchChecklistItemInput, PatchCostActualInput, PatchDocumentInput,
    PatchExecutionTaskInput, PatchGateTagInput, PatchIntakeInput, PatchInviteInput, PatchPlanInput,
    PatchPlanShareInput, PatchProfileInput, PatchRecordInput, PatchResourceAssignmentInput,
    PatchResourceInput, PatchSolutionInput, PatchStakeholderInput, PatchTeamInput,
    PatchWorkspaceInput, PatchWorkspaceMemberInput, PlanAccessContext, PlanChangesResponse,
    PlanChromePayload, PlanChromeRecord, PlanCoreResponse, PlanFinancialsResponse,
    PlanHistoryQuery, PlanHistoryResponse, PlanInviteRecord, PlanInviteSummary, PlanMemberRecord,
    PlanShareInternal, PlanShareRecord, PlanSnapshotRecord, PlanSummary, PutAssignmentRatesInput,
    PutEntityAssigneesInput, PutEntityLabelsInput, PutRaciBatchInput, PutTaskCostsInput,
    PutWeeklyDraftInput, RaciEntryRecord, RaiseIssueInput, RecordItem, RejectAccessRequestInput,
    ResolveKeyResponse, ResourceAssignmentRecord, ResourceRateRecord, ResourceRecord,
    StakeholderRecord, SupersedeRecordInput, TeamRecord, UndoPlanResult, UpsertAssignmentRateInput,
    UpsertFinanceBudgetInput, UpsertInviteLinkInput, UpsertNotificationInput,
    UpsertPlanMemberInput, UpsertResourceRateInput, UpsertTaskCostInput, UserAuthRecord,
    UserProfile, WbsTaskNotificationSnapshot, WeeklyDraftRecord, WorkspaceBootstrapResponse,
    WorkspaceChromePayload, WorkspaceInviteLinkRecord, WorkspaceMemberRecord, WorkspaceSummary,
};

/// 저장소 추상화 계층 공통 오류.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("앱이 지원하는 스키마 버전(v{known})보다 높은 DB(v{found})입니다")]
    SchemaTooNew { found: i64, known: i64 },

    #[error("리소스 충돌: {0}")]
    Conflict(String),

    #[error("요청한 레코드를 찾을 수 없습니다: {0}")]
    NotFound(String),

    /// 쓰기를 허가한 [`Precondition`]이 더 이상 성립하지 않는다. 아무것도 쓰지 않았다.
    #[error("요청을 허가한 자격 증명이 그 사이 바뀌었습니다")]
    PreconditionFailed,

    #[error("데이터베이스 연결/쿼리 오류: {0}")]
    Database(String),

    #[error("파일 시스템 오류: {0}")]
    Io(#[from] std::io::Error),

    #[error("도메인 매핑 오류: {0}")]
    Domain(#[from] xplanner_domain::DomainError),
}

/// 마이그레이션 적용 결과 요약.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub previous_version: i64,
    pub current_version: i64,
    pub applied_versions: Vec<i64>,
}

/// DB 무결성 점검 결과.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    pub ok: bool,
    pub messages: Vec<String>,
}

/// 초대 토큰 미리보기 조회 결과 튜플: `(초대 요약, 워크스페이스명, 플랜명, 초대한 사용자명)`.
pub type InvitePreviewRow = (PlanInviteSummary, String, Option<String>, Option<String>);

/// `SQLite` / `PostgreSQL` 공용 저장소 추상화 Trait.
pub trait StorageBackend: Send + Sync + fmt::Debug {
    fn driver_name(&self) -> &'static str;
    fn migrate(&self) -> Result<MigrationReport, StorageError>;
    fn ping(&self) -> Result<(), StorageError>;
    fn backup_to(&self, target: &Path) -> Result<(), StorageError>;
    fn integrity_check(&self) -> Result<IntegrityReport, StorageError>;

    /// 첨부파일 메타데이터를 `attachments` 테이블에 기록한다(실파일 바이트 미포함).
    fn insert_attachment(&self, meta: &AttachmentMeta) -> Result<(), StorageError>;

    /// 활성(미삭제) 첨부파일 메타데이터를 조회한다.
    fn get_attachment(&self, attachment_id: &str) -> Result<Option<AttachmentMeta>, StorageError>;

    /// 첨부파일을 Soft Delete(Tombstone) 처리한다.
    fn soft_delete_attachment(
        &self,
        attachment_id: &str,
        deleted_seq: i64,
    ) -> Result<bool, StorageError>;

    /// 등록된 전체 사용자 수를 반환한다(최초 `/setup` 여부 판단용).
    fn count_users(&self) -> Result<u64, StorageError>;

    /// 최초 시스템 소유자와 기본 워크스페이스를 단일 트랜잭션으로 생성한다.
    fn create_initial_owner(
        &self,
        user: &UserAuthRecord,
        workspace_id: &str,
        workspace_name: &str,
        workspace_member_id: &str,
    ) -> Result<(), StorageError>;

    /// 신규 사용자를 생성한다. 이메일 중복 시 `StorageError::Conflict`를 반환한다.
    fn create_user(&self, user: &UserAuthRecord) -> Result<(), StorageError>;

    /// 이메일(소문자 정규화)로 사용자 인증 레코드를 조회한다.
    fn find_user_by_email(&self, email: &str) -> Result<Option<UserAuthRecord>, StorageError>;

    /// 사용자 ID로 사용자 인증 레코드를 조회한다.
    fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserAuthRecord>, StorageError>;

    /// 비밀번호와 복구 키 해시를 갱신하고, 해당 사용자의 모든 활성 세션과 PAT를 폐기하고
    /// 승인 후 미수령 상태의 기기 연결을 거부한다. 그 사용자가 만든 공개 공유는 일시중지하고,
    /// 대기 중인 초대와 초대 링크는 회수한다. 전부 하나의 트랜잭션이다.
    /// `precondition`이 `None`이면 운영자 초기화처럼 조건 없이 덮어쓴다.
    fn rotate_password_and_recovery(
        &self,
        user_id: &str,
        password_hash: &str,
        recovery_key_hash: &str,
        rotated_at: &str,
        precondition: Option<Precondition<'_>>,
    ) -> Result<(), StorageError>;

    /// `precondition`이 성립할 때만 리프레시 토큰 세션을 저장한다.
    fn create_session(
        &self,
        session: &AuthSessionRecord,
        precondition: Precondition<'_>,
    ) -> Result<(), StorageError>;

    /// 리프레시 토큰 해시로 세션을 조회한다.
    fn find_session_by_refresh_hash(
        &self,
        refresh_hash: &str,
    ) -> Result<Option<AuthSessionRecord>, StorageError>;

    /// `session_id`가 `user_id`의 세션이며 폐기되지 않았고 `now` 이후에 만료하는지 확인한다.
    fn is_session_active(
        &self,
        session_id: &str,
        user_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    /// 특정 세션을 폐기(로그아웃/토큰 회전)한다.
    fn revoke_session(&self, session_id: &str, revoked_at: &str) -> Result<bool, StorageError>;

    /// 유효한(미수락·미만료) 초대 토큰 레코드를 조회한다.
    fn find_valid_invite_by_token_hash(
        &self,
        token_hash: &str,
        now: &str,
    ) -> Result<Option<PlanInviteRecord>, StorageError>;

    /// 초대를 수락하고 신규 사용자·워크스페이스/플랜 멤버십을 원자적으로 생성한다.
    fn accept_invite_and_create_user(
        &self,
        invite: &PlanInviteRecord,
        user: &UserAuthRecord,
        workspace_member_id: &str,
        plan_member_id: Option<&str>,
        now: &str,
    ) -> Result<(), StorageError>;

    /// 불변 감사 로그(`audit_logs`)에 항목을 추가한다.
    fn append_audit_log(&self, entry: &AuditLogEntry) -> Result<(), StorageError>;

    /// 사용자의 워크스페이스 목록을 조회한다.
    fn list_user_workspaces(&self, user_id: &str) -> Result<Vec<WorkspaceSummary>, StorageError>;

    /// 워크스페이스 부트스트랩(메타 + 접근 가능한 플랜 요약 목록)을 조회한다.
    fn get_workspace_bootstrap(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<WorkspaceBootstrapResponse>, StorageError>;

    /// 새 플랜과 소유자 멤버십을 원자적으로 생성한다.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for plan creation"
    )]
    fn create_plan(
        &self,
        plan_id: &str,
        workspace_id: &str,
        owner_user_id: &str,
        plan_member_id: &str,
        name: &str,
        visibility: &str,
        start_date: &str,
        status_date: &str,
        now: &str,
    ) -> Result<PlanSummary, StorageError>;

    /// 사용자의 플랜 접근·권한 컨텍스트를 조회한다(A6.2).
    fn get_plan_access_context(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Option<PlanAccessContext>, StorageError>;

    /// 플랜 내 활성 첨부파일 메타 목록을 조회한다(타인 비공개 문서 첨부 제외).
    fn list_plan_attachments(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<AttachmentMeta>, StorageError>;

    /// `plans.current_seq`를 증가시키며 첨부파일 메타와 `plan_op_logs`를 단일 트랜잭션으로 기록한다.
    fn insert_attachment_with_op_log(
        &self,
        meta: &AttachmentMeta,
        tx_id: &str,
        actor_user_id: &str,
    ) -> Result<i64, StorageError>;

    /// `plans.current_seq`를 증가시키며 첨부파일 Soft Delete와 `plan_op_logs`를 기록한다.
    fn soft_delete_attachment_with_op_log(
        &self,
        plan_id: &str,
        attachment_id: &str,
        tx_id: &str,
        actor_user_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    /// `GET /api/v2/plans/:id/core` Schedule Core Read Slice 조회.
    fn get_plan_core(
        &self,
        plan_id: &str,
        user_id: &str,
        access: PlanAccessContext,
    ) -> Result<Option<PlanCoreResponse>, StorageError>;

    /// `POST /api/v2/plans/:id/mutations` 원자적 커맨드 배치 실행 + 불변식 검증 + `plan_op_logs` 기록.
    fn apply_mutation_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationApplyResult, StorageError>;

    /// `POST /api/v2/plans/:id/mutations?dryRun=true` 무커밋 트랜잭션 롤백 사전 검증.
    fn dry_run_mutation_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationDryRunResult, StorageError>;

    /// `GET /api/v2/plans/:id/changes?since_seq=N` 증분 변경 + Tombstone + 민감도 필터링 `plan_op_logs` 조회.
    fn get_plan_changes(
        &self,
        plan_id: &str,
        since_seq: i64,
        can_view_s4: bool,
        viewer_user_id: &str,
    ) -> Result<PlanChangesResponse, StorageError>;

    // --- BL-SYNC-005: 실행작업 · QA Gate · RAID · Intake · 문서 · 댓글 ---
    fn list_execution_tasks(&self, plan_id: &str)
        -> Result<Vec<ExecutionTaskRecord>, StorageError>;

    fn create_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError>;

    fn patch_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for gate creation"
    )]
    fn create_gate_tag(
        &self,
        plan_id: &str,
        execution_task_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError>;

    fn patch_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError>;

    /// 실행 작업 존재 여부 및 사용자가 생성자/배정자인지 조회한다 (`contributor` RBAC 검증용).
    fn is_execution_task_owned_or_assigned(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<Option<bool>, StorageError>;

    /// QA 게이트가 속한 부모 `execution_task_id`를 조회한다.
    fn get_gate_parent_execution_task_id(
        &self,
        plan_id: &str,
        gate_id: &str,
    ) -> Result<Option<String>, StorageError>;

    /// RAID 기록의 `(kind, status, author_user_id)` 메타를 조회한다 (`matrix.ts` RBAC 검증용).
    fn get_record_meta(
        &self,
        plan_id: &str,
        record_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, StorageError>;

    /// 문서의 `(visibility, author_user_id, linked_to_own_execution_task)` 정보를 조회한다.
    fn get_document_edit_info(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, Option<String>, bool)>, StorageError>;

    fn list_records(&self, plan_id: &str) -> Result<Vec<RecordItem>, StorageError>;

    fn create_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError>;

    fn patch_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError>;

    fn list_intakes(&self, plan_id: &str) -> Result<Vec<IntakeItem>, StorageError>;

    fn create_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateIntakeInput,
        now: &str,
    ) -> Result<IntakeItem, StorageError>;

    fn list_documents(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<DocumentSummary>, StorageError>;

    fn get_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        viewer_user_id: &str,
    ) -> Result<Option<DocumentDetail>, StorageError>;

    fn create_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError>;

    fn patch_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError>;

    fn list_comments(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<CommentRecord>, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for comment creation"
    )]
    fn create_comment(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        comment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateCommentInput,
        now: &str,
    ) -> Result<CommentRecord, StorageError>;

    // --- BL-SYNC-006: S4 민감 재무 & 통합 스냅샷 ---
    fn get_plan_financials(&self, plan_id: &str) -> Result<PlanFinancialsResponse, StorageError>;

    fn upsert_finance_budget(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertFinanceBudgetInput,
        now: &str,
    ) -> Result<FinanceBudgetRecord, StorageError>;

    fn list_plan_snapshots(
        &self,
        plan_id: &str,
        kind: Option<&str>,
    ) -> Result<Vec<PlanSnapshotRecord>, StorageError>;

    fn create_plan_snapshot(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        input: &CreateSnapshotInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError>;

    // --- Wave 1 Group 01: Account, Sessions, X17, PAT (`xp_pat_`), 6-digit Device Connect ---
    fn update_user_profile(
        &self,
        user_id: &str,
        input: &PatchProfileInput,
        now: &str,
    ) -> Result<UserProfile, StorageError>;

    fn update_user_password(
        &self,
        user_id: &str,
        new_password_hash: &str,
        keep_session_id: Option<&str>,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<usize, StorageError>;

    fn update_recovery_key(
        &self,
        user_id: &str,
        new_recovery_key_hash: &str,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<(), StorageError>;

    fn list_user_sessions(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<Vec<AuthSessionRecord>, StorageError>;

    fn revoke_user_session(
        &self,
        user_id: &str,
        session_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn find_sole_owner_workspaces(&self, user_id: &str) -> Result<Vec<String>, StorageError>;

    fn request_account_deletion(
        &self,
        user_id: &str,
        requested_at: &str,
        scheduled_for: &str,
    ) -> Result<(usize, usize, usize), StorageError>;

    fn cancel_account_deletion(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<UserProfile, StorageError>;

    fn list_user_pats(
        &self,
        user_id: &str,
        client_type: Option<&str>,
    ) -> Result<Vec<PatSummary>, StorageError>;

    fn create_pat(
        &self,
        record: &PatAuthRecord,
        precondition: Precondition<'_>,
    ) -> Result<PatSummary, StorageError>;

    fn find_pat_by_hash(&self, token_hash: &str) -> Result<Option<PatAuthRecord>, StorageError>;

    fn touch_pat_last_used(&self, pat_id: &str, now: &str) -> Result<(), StorageError>;

    fn revoke_user_pat(&self, user_id: &str, pat_id: &str, now: &str)
        -> Result<bool, StorageError>;

    fn create_device_auth(&self, row: &DeviceAuthRow) -> Result<(), StorageError>;

    fn find_device_auth_by_connect_hash(
        &self,
        connect_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError>;

    fn find_pending_device_auth_by_code_hash(
        &self,
        code_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError>;

    fn record_device_auth_failed_attempt(
        &self,
        device_id: Option<&str>,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn approve_device_auth_with_pat(
        &self,
        device_id: &str,
        user_id: &str,
        pat: &PatAuthRecord,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<DeviceAuthRow, StorageError>;

    fn mark_device_auth_status(&self, device_id: &str, status: &str) -> Result<(), StorageError>;

    // --- Wave 1 Group 02: Invites, Public Links, Access Requests, External Shares, Members, Audit ---
    fn create_invites_batch(
        &self,
        workspace_id: &str,
        rows: &[(PlanInviteSummary, String)],
    ) -> Result<Vec<PlanInviteSummary>, StorageError>;

    fn list_workspace_invites(
        &self,
        workspace_id: &str,
        plan_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<PlanInviteSummary>, StorageError>;

    fn get_invite_by_id(&self, invite_id: &str) -> Result<Option<PlanInviteSummary>, StorageError>;

    fn patch_pending_invite(
        &self,
        invite_id: &str,
        input: &PatchInviteInput,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError>;

    fn resend_invite(
        &self,
        invite_id: &str,
        new_token_hash: &str,
        new_expires_at: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError>;

    fn revoke_invite(&self, invite_id: &str, now: &str) -> Result<bool, StorageError>;

    fn preview_invite_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<InvitePreviewRow>, StorageError>;

    fn accept_invite_for_existing_user(
        &self,
        invite_id: &str,
        user_id: &str,
        user_email: &str,
        ws_member_id: &str,
        plan_member_id: Option<&str>,
        now: &str,
    ) -> Result<AcceptInviteResult, StorageError>;

    fn decline_invite_by_token_hash(
        &self,
        token_hash: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError>;

    fn get_active_workspace_invite_link(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceInviteLinkRecord>, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit fields for workspace invite link upsert"
    )]
    fn upsert_workspace_invite_link(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        input: &UpsertInviteLinkInput,
        now: &str,
    ) -> Result<(Option<WorkspaceInviteLinkRecord>, bool), StorageError>;

    fn rotate_workspace_invite_link(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        now: &str,
    ) -> Result<WorkspaceInviteLinkRecord, StorageError>;

    fn preview_workspace_invite_link_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<(WorkspaceInviteLinkRecord, String)>, StorageError>;

    fn check_access_request_guard(
        &self,
        workspace_id: &str,
        user_id: &str,
        email: &str,
        domain: &str,
        now: &str,
    ) -> Result<Option<&'static str>, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic creation of workspace access request or direct join"
    )]
    fn submit_access_request(
        &self,
        link: &WorkspaceInviteLinkRecord,
        req_id: &str,
        ws_member_id: &str,
        user_id: &str,
        email: &str,
        domain: &str,
        message: Option<&str>,
        now: &str,
    ) -> Result<AccessRequestRecord, StorageError>;

    fn list_workspace_access_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<AccessRequestRecord>, StorageError>;

    fn approve_access_request(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        ws_member_id: &str,
        role_override: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError>;

    fn reject_access_request(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        input: &RejectAccessRequestInput,
        cooldown_until: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError>;

    fn build_plan_share_read_model(&self, plan_id: &str) -> Result<Option<Value>, StorageError>;

    fn create_plan_share(&self, share: &PlanShareInternal)
        -> Result<PlanShareRecord, StorageError>;

    fn list_plan_shares(&self, plan_id: &str) -> Result<Vec<PlanShareRecord>, StorageError>;

    fn list_workspace_shares(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<PlanShareRecord>, StorageError>;

    fn get_plan_share_by_id(&self, share_id: &str)
        -> Result<Option<PlanShareRecord>, StorageError>;

    fn get_plan_share_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<PlanShareInternal>, StorageError>;

    fn patch_plan_share(
        &self,
        share_id: &str,
        input: &PatchPlanShareInput,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError>;

    fn rotate_plan_share(
        &self,
        share_id: &str,
        new_token_hash: &str,
        new_token_hint: &str,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError>;

    fn revoke_plan_share(&self, share_id: &str, now: &str) -> Result<bool, StorageError>;

    fn bulk_pause_workspace_shares(
        &self,
        workspace_id: &str,
        now: &str,
    ) -> Result<usize, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic 6h deduplicated share view counting and logging"
    )]
    fn record_share_access(
        &self,
        log_id: &str,
        share_id: &str,
        session_key: &str,
        viewer_user_id: Option<&str>,
        outcome: &str,
        ip_address: Option<&str>,
        dedup_since: &str,
        now: &str,
    ) -> Result<(bool, i64), StorageError>;

    fn get_workspace_member_role_and_type(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, String)>, StorageError>;

    fn list_workspace_members(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<WorkspaceMemberRecord>, StorageError>;

    fn get_member_impact(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<MemberImpactSummary, StorageError>;

    fn count_active_workspace_owners(&self, workspace_id: &str) -> Result<i64, StorageError>;

    fn patch_workspace_member(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        input: &PatchWorkspaceMemberInput,
        now: &str,
    ) -> Result<Option<WorkspaceMemberRecord>, StorageError>;

    fn remove_or_leave_workspace_member(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        new_status: &str,
    ) -> Result<bool, StorageError>;

    fn list_plan_members(&self, plan_id: &str) -> Result<Vec<PlanMemberRecord>, StorageError>;

    fn count_plan_owners(&self, plan_id: &str) -> Result<i64, StorageError>;

    fn upsert_plan_member(
        &self,
        plan_id: &str,
        target_user_id: &str,
        new_id: &str,
        input: &UpsertPlanMemberInput,
        now: &str,
    ) -> Result<PlanMemberRecord, StorageError>;

    fn delete_plan_member(&self, plan_id: &str, target_user_id: &str)
        -> Result<bool, StorageError>;

    fn get_plan_workspace_id(&self, plan_id: &str) -> Result<Option<String>, StorageError>;

    fn grant_plan_break_glass(
        &self,
        plan_id: &str,
        user_id: &str,
        new_id: &str,
        admin_grant_until: &str,
        now: &str,
    ) -> Result<BreakGlassResult, StorageError>;

    fn transfer_workspace_ownership(
        &self,
        workspace_id: &str,
        from_user_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError>;

    fn transfer_plan_ownership(
        &self,
        plan_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError>;

    fn query_audit_logs(
        &self,
        workspace_id: &str,
        query: &AuditLogQuery,
    ) -> Result<Vec<AuditLogItem>, StorageError>;

    // --- Wave 2 Group 03: Workspace, Org (Teams/Resources/S4 Rates), Plan Lifecycle, Global Views, Chrome ---
    fn create_workspace(
        &self,
        workspace_id: &str,
        member_id: &str,
        owner_user_id: &str,
        input: &CreateWorkspaceInput,
        now: &str,
    ) -> Result<WorkspaceSummary, StorageError>;

    fn get_workspace_policy(&self, workspace_id: &str) -> Result<Option<Value>, StorageError>;

    fn patch_workspace(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        input: &PatchWorkspaceInput,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError>;

    fn transition_workspace_lifecycle(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        action: &str,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError>;

    fn list_workspace_teams(&self, workspace_id: &str) -> Result<Vec<TeamRecord>, StorageError>;
    fn get_team_workspace_id(&self, team_id: &str) -> Result<Option<String>, StorageError>;

    fn create_team(
        &self,
        workspace_id: &str,
        team_id: &str,
        input: &CreateTeamInput,
        now: &str,
    ) -> Result<TeamRecord, StorageError>;

    fn patch_team(
        &self,
        team_id: &str,
        input: &PatchTeamInput,
        now: &str,
    ) -> Result<Option<TeamRecord>, StorageError>;

    fn delete_team(&self, team_id: &str, now: &str) -> Result<bool, StorageError>;

    fn set_team_members(
        &self,
        workspace_id: &str,
        team_id: &str,
        resource_ids: &[String],
        now: &str,
    ) -> Result<usize, StorageError>;

    fn list_workspace_resources(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError>;

    fn get_resource_by_id(&self, resource_id: &str)
        -> Result<Option<ResourceRecord>, StorageError>;

    fn create_resource(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &CreateResourceInput,
        now: &str,
    ) -> Result<ResourceRecord, StorageError>;

    fn bulk_upsert_resources(
        &self,
        workspace_id: &str,
        input: &BulkUpsertResourcesInput,
        now: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError>;

    fn patch_resource(
        &self,
        resource_id: &str,
        input: &PatchResourceInput,
        now: &str,
    ) -> Result<Option<ResourceRecord>, StorageError>;

    fn delete_resource_cascade(&self, resource_id: &str, now: &str) -> Result<bool, StorageError>;

    fn list_workspace_resource_rates(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRateRecord>, StorageError>;

    fn get_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<Option<ResourceRateRecord>, StorageError>;

    fn upsert_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &UpsertResourceRateInput,
        now: &str,
    ) -> Result<ResourceRateRecord, StorageError>;

    fn delete_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<bool, StorageError>;

    fn patch_plan_meta(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        my_role: &str,
        cap_cost_view: bool,
        input: &PatchPlanInput,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError>;

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain parameters for atomic plan cloning"
    )]
    fn clone_plan(
        &self,
        source_plan_id: &str,
        new_plan_id: &str,
        new_member_id: &str,
        actor_user_id: &str,
        input: &ClonePlanInput,
        allow_financials: bool,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError>;

    fn import_plan(
        &self,
        workspace_id: &str,
        plan_id: &str,
        member_id: &str,
        actor_user_id: &str,
        input: &ImportPlanInput,
        now: &str,
    ) -> Result<ImportPlanResult, StorageError>;

    fn query_global_tasks(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError>;

    fn query_global_home(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalHomeResponse, StorageError>;

    fn query_global_portfolio(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<GlobalPortfolioResponse, StorageError>;

    fn query_global_docs(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError>;

    fn query_global_files(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError>;

    fn query_global_activity(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError>;

    fn query_member_profile(
        &self,
        workspace_id: &str,
        viewer_user_id: &str,
        target_user_id: &str,
    ) -> Result<Option<MemberProfileResponse>, StorageError>;

    fn get_plan_chrome(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanChromeRecord, StorageError>;

    fn put_plan_chrome(
        &self,
        plan_id: &str,
        user_id: &str,
        payload: &PlanChromePayload,
        now: &str,
    ) -> Result<PlanChromeRecord, StorageError>;

    fn put_workspace_my_chrome(
        &self,
        workspace_id: &str,
        user_id: &str,
        payload: &WorkspaceChromePayload,
    ) -> Result<WorkspaceChromePayload, StorageError>;

    // --- Wave 2 Group 04: WBS Contributor Check, Deletes, Checklists, Workflows, Governance, S4, Weekly, History/Undo ---
    fn is_wbs_task_assigned_to_user(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<bool, StorageError>;

    fn get_comment_author(
        &self,
        plan_id: &str,
        comment_id: &str,
    ) -> Result<Option<String>, StorageError>;

    fn get_intake_author(
        &self,
        plan_id: &str,
        intake_id: &str,
    ) -> Result<Option<String>, StorageError>;

    fn delete_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn delete_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn delete_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn patch_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchIntakeInput,
        now: &str,
    ) -> Result<Option<IntakeItem>, StorageError>;

    fn delete_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn delete_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn restore_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn purge_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn patch_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        body: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<CommentRecord>, StorageError>;

    fn delete_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn delete_plan_snapshot(&self, plan_id: &str, snapshot_id: &str) -> Result<bool, StorageError>;

    fn list_checklist_items(
        &self,
        plan_id: &str,
        owner_id: Option<&str>,
    ) -> Result<Vec<ChecklistItemRecord>, StorageError>;

    fn create_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateChecklistItemInput,
        now: &str,
    ) -> Result<ChecklistItemRecord, StorageError>;

    fn patch_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchChecklistItemInput,
        now: &str,
    ) -> Result<Option<ChecklistItemRecord>, StorageError>;

    fn delete_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError>;

    fn convert_checklist_to_task(
        &self,
        plan_id: &str,
        item_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError>;

    fn spawn_execution_task_recurrence(
        &self,
        plan_id: &str,
        source_task_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError>;

    fn list_entity_links(&self, plan_id: &str) -> Result<Vec<EntityLinkRecord>, StorageError>;

    fn create_entity_link(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateEntityLinkInput,
        now: &str,
    ) -> Result<EntityLinkRecord, StorageError>;

    fn delete_entity_link(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_entity_assignees(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError>;

    fn put_entity_assignees(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityAssigneesInput,
        now: &str,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError>;

    fn list_entity_labels(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityLabelRecord>, StorageError>;

    fn put_entity_labels(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityLabelsInput,
        now: &str,
    ) -> Result<Vec<EntityLabelRecord>, StorageError>;

    fn accept_intake_to_task(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<AcceptIntakeToTaskResult>, StorageError>;

    fn raise_issue_from_risk(
        &self,
        plan_id: &str,
        risk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &RaiseIssueInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError>;

    fn supersede_record(
        &self,
        plan_id: &str,
        old_record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &SupersedeRecordInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError>;

    fn create_task_from_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateTaskFromRecordInput,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError>;

    fn create_work_from_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateWorkFromDocumentInput,
        now: &str,
    ) -> Result<Option<Value>, StorageError>;

    fn list_stakeholders(&self, plan_id: &str) -> Result<Vec<StakeholderRecord>, StorageError>;

    fn create_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateStakeholderInput,
        now: &str,
    ) -> Result<StakeholderRecord, StorageError>;

    fn patch_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchStakeholderInput,
        now: &str,
    ) -> Result<Option<StakeholderRecord>, StorageError>;

    fn delete_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_raci_entries(&self, plan_id: &str) -> Result<Vec<RaciEntryRecord>, StorageError>;

    fn put_raci_entries(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutRaciBatchInput,
        now: &str,
    ) -> Result<Vec<RaciEntryRecord>, StorageError>;

    fn delete_raci_entry(
        &self,
        plan_id: &str,
        entry_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_resource_assignments(
        &self,
        plan_id: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError>;

    fn create_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateResourceAssignmentInput,
        now: &str,
    ) -> Result<ResourceAssignmentRecord, StorageError>;

    fn patch_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchResourceAssignmentInput,
        now: &str,
    ) -> Result<Option<ResourceAssignmentRecord>, StorageError>;

    fn delete_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_cost_actuals(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError>;

    fn create_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateCostActualInput,
        now: &str,
    ) -> Result<FinanceCostActualRecord, StorageError>;

    fn patch_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchCostActualInput,
        now: &str,
    ) -> Result<Option<FinanceCostActualRecord>, StorageError>;

    fn delete_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_task_costs(&self, plan_id: &str) -> Result<Vec<FinanceTaskCostRecord>, StorageError>;

    fn upsert_task_cost(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertTaskCostInput,
        now: &str,
    ) -> Result<FinanceTaskCostRecord, StorageError>;

    fn put_task_costs_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutTaskCostsInput,
        now: &str,
    ) -> Result<Vec<FinanceTaskCostRecord>, StorageError>;

    fn delete_task_cost(
        &self,
        plan_id: &str,
        wbs_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_solutions(&self, plan_id: &str) -> Result<Vec<FinanceSolutionRecord>, StorageError>;

    fn create_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateSolutionInput,
        now: &str,
    ) -> Result<FinanceSolutionRecord, StorageError>;

    fn patch_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchSolutionInput,
        now: &str,
    ) -> Result<Option<FinanceSolutionRecord>, StorageError>;

    fn delete_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn list_assignment_rates(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError>;

    fn upsert_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertAssignmentRateInput,
        now: &str,
    ) -> Result<FinanceAssignmentRateRecord, StorageError>;

    fn put_assignment_rates_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutAssignmentRatesInput,
        now: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError>;

    fn delete_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError>;

    fn get_weekly_draft(
        &self,
        plan_id: &str,
        status_date: Option<&str>,
    ) -> Result<Option<WeeklyDraftRecord>, StorageError>;

    fn put_weekly_draft(
        &self,
        plan_id: &str,
        draft_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutWeeklyDraftInput,
        now: &str,
    ) -> Result<WeeklyDraftRecord, StorageError>;

    fn close_weekly_draft(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CloseWeeklyInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError>;

    fn query_plan_history(
        &self,
        plan_id: &str,
        can_view_s4: bool,
        viewer_user_id: &str,
        query: &PlanHistoryQuery,
    ) -> Result<PlanHistoryResponse, StorageError>;

    fn undo_plan_transaction(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        target_tx_id: Option<&str>,
        undo_tx_id: &str,
        now: &str,
    ) -> Result<UndoPlanResult, StorageError>;

    fn put_stakeholders_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateStakeholderInput],
        now: &str,
    ) -> Result<Vec<StakeholderRecord>, StorageError>;

    fn put_resource_assignments_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateResourceAssignmentInput],
        now: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError>;

    fn put_cost_actuals_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateCostActualInput],
        now: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError>;

    fn put_solutions_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateSolutionInput],
        now: &str,
    ) -> Result<Vec<FinanceSolutionRecord>, StorageError>;

    // --- CLI v0.3.0: Capabilities, Human Key Resolver ---
    fn get_workspace_capability_info(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<CapabilityWorkspaceInfo>, StorageError>;

    fn get_plan_visibility(&self, plan_id: &str) -> Result<Option<String>, StorageError>;

    fn resolve_human_key(
        &self,
        plan_id: &str,
        key: &ParsedHumanKey,
        raw_key: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<ResolveKeyResponse>, StorageError>;

    // --- BL-NOTIF-001: 개인 알림 수신함 ---
    /// 알림 다건을 단일 트랜잭션으로 멱등 UPSERT 한다, 기록된 행 수를 반환한다 (`BL-NOTIF-006`).
    fn upsert_notifications_batch(
        &self,
        inputs: &[UpsertNotificationInput],
        now: &str,
    ) -> Result<u64, StorageError>;

    fn list_notifications(
        &self,
        recipient_user_id: &str,
        query: &NotificationListQuery,
    ) -> Result<NotificationListResponse, StorageError>;

    fn mark_notification_read(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError>;

    fn mark_all_notifications_read(
        &self,
        recipient_user_id: &str,
        input: &NotificationReadAllInput,
        now: &str,
    ) -> Result<NotificationReadAllResult, StorageError>;

    fn archive_notification(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError>;

    fn list_plan_notification_recipients(
        &self,
        plan_id: &str,
        exclude_user_id: Option<&str>,
    ) -> Result<Vec<String>, StorageError>;

    /// 보존 기간이 지난 알림을 최대 `batch_limit`건 삭제한다 (`BL-NOTIF-009`).
    fn purge_expired_notifications(
        &self,
        cutoffs: &NotificationRetentionCutoffs,
    ) -> Result<u64, StorageError>;

    fn list_notification_preferences(
        &self,
        user_id: &str,
    ) -> Result<Vec<NotificationPreference>, StorageError>;

    fn put_notification_preferences(
        &self,
        user_id: &str,
        items: &[NotificationPreference],
        now: &str,
    ) -> Result<(), StorageError>;

    /// 엔티티 담당자(연동 계정 포함)와 기존 댓글 작성자 사용자 ID 목록 (`BL-NOTIF-005`).
    fn list_entity_participant_user_ids(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        include_commenters: bool,
    ) -> Result<Vec<String>, StorageError>;

    /// WBS 작업 패치 전 값 스냅샷 (`BL-NOTIF-005`).
    fn get_wbs_task_notification_snapshots(
        &self,
        plan_id: &str,
        task_ids: &[String],
    ) -> Result<Vec<WbsTaskNotificationSnapshot>, StorageError>;
}
