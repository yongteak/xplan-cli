use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 개인 액세스 토큰(PAT) 표준 접두사 (`xp_pat_`).
pub const PAT_TOKEN_PREFIX: &str = "xp_pat_";

/// 사용자 계정 상태.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    #[default]
    Active,
    Disabled,
    Deleted,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, crate::DomainError> {
        match raw {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            "deleted" => Ok(Self::Deleted),
            other => Err(crate::DomainError::Validation(format!(
                "알 수 없는 사용자 상태: {other}"
            ))),
        }
    }
}

/// 외부 응답용 사용자 프로필 DTO (비밀번호·복구키 해시 절대 미포함).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserProfile {
    pub id: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub affiliation: Option<String>,
    pub avatar_url: Option<String>,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default)]
    pub my_tasks_assignee: Option<String>,
    pub status: UserStatus,
    #[serde(default)]
    pub deletion_requested_at: Option<String>,
    #[serde(default)]
    pub deletion_scheduled_for: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

fn default_theme() -> String {
    "system".to_string()
}

fn default_locale() -> String {
    "ko".to_string()
}

/// 저장소 내부 사용자 인증 레코드 (`Argon2id` 해시 포함).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthRecord {
    pub profile: UserProfile,
    pub password_hash: Option<String>,
    pub recovery_key_hash: Option<String>,
    pub recovery_rotated_at: Option<String>,
}

/// 리프레시 토큰 세션 저장 레코드.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionRecord {
    pub id: String,
    pub user_id: String,
    pub refresh_hash: String,
    pub device_label: Option<String>,
    pub ip_address: Option<String>,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// 워크스페이스/플랜 초대 레코드.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanInviteRecord {
    pub id: String,
    pub workspace_id: String,
    pub plan_id: Option<String>,
    pub email: String,
    pub role: String,
    pub token_hash: String,
    pub invited_by: Option<String>,
    pub accepted_at: Option<String>,
    pub expires_at: String,
    pub created_at: String,
}

/// 불변 감사 로그(`audit_logs`) 기록 항목.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogEntry {
    pub id: String,
    pub workspace_id: Option<String>,
    pub plan_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub action: String,
    pub detail_json: String,
    pub ip_address: Option<String>,
    pub created_at: String,
}

/// 동일 필드 동시 수정 충돌 해결 정책.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// 실시간 일반 필드는 서버 도착순 LWW + `OpLog` 복구, 불변식·Tombstone·오프라인 충돌은 409/3-Way.
    #[default]
    HybridLww,
    /// 모든 동일 필드 동시 수정에 대해 엄격히 409 충돌 반환.
    StrictReject,
}

/// 연산 로그(`plan_op_logs`) 노출 보안 등급.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    #[default]
    Normal,
    S4Financial,
    PrivateDoc,
}

/// 첨부파일 저장 스토리지 프로토콜 (`local` 또는 `s3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StorageProvider {
    #[default]
    Local,
    S3,
}

impl StorageProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
        }
    }
}

/// 첨부파일을 연결할 수 있는 대상 엔티티 유형.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentEntityType {
    ExecutionTask,
    GateTag,
    Record,
    Intake,
    Document,
    Comment,
    Plan,
}

impl AttachmentEntityType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionTask => "execution_task",
            Self::GateTag => "gate_tag",
            Self::Record => "record",
            Self::Intake => "intake",
            Self::Document => "document",
            Self::Comment => "comment",
            Self::Plan => "plan",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, crate::DomainError> {
        match raw {
            "execution_task" => Ok(Self::ExecutionTask),
            "gate_tag" => Ok(Self::GateTag),
            "record" => Ok(Self::Record),
            "intake" => Ok(Self::Intake),
            "document" => Ok(Self::Document),
            "comment" => Ok(Self::Comment),
            "plan" => Ok(Self::Plan),
            other => Err(crate::DomainError::Validation(format!(
                "알 수 없는 첨부 대상 유형: {other}"
            ))),
        }
    }
}

/// DB(`attachments` 테이블)에 기록되는 파일 메타데이터 (실파일 바이트 미포함).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentMeta {
    pub id: String,
    pub plan_id: String,
    pub entity_type: AttachmentEntityType,
    pub entity_id: String,
    pub storage_provider: StorageProvider,
    pub storage_bucket: Option<String>,
    pub storage_key: String,
    pub original_name: String,
    pub mime_type: String,
    pub byte_size: u64,
    pub sha256: String,
    pub uploaded_by: Option<String>,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub purged_at: Option<String>,
    pub created_at: String,
}

/// 클라이언트가 서버로 전송하는 원자적 커맨드 배치 (`POST /api/v2/plans/:id/mutations`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationBatch {
    pub client_op_id: Option<String>,
    pub tx_id: String,
    pub base_seq: i64,
    pub commands: Vec<DomainCommand>,
}

/// 플랜 내 도메인 상태 전이 커맨드.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DomainCommand {
    WbsTaskCreate {
        task_id: String,
        parent_id: Option<String>,
        rank: String,
        name: String,
        duration: u32,
        #[serde(default, alias = "customCode")]
        custom_code: Option<String>,
    },
    WbsTaskPatch {
        task_id: String,
        base_row_version: i64,
        fields: Value,
    },
    WbsTaskMove {
        task_id: String,
        base_row_version: i64,
        new_parent_id: Option<String>,
        new_rank: String,
    },
    WbsTaskDeleteSubtree {
        task_id: String,
    },
    WbsDepAdd {
        dependency_id: String,
        predecessor_id: String,
        successor_id: String,
        dep_type: String,
        lag: i32,
    },
    WbsDepUpdate {
        dependency_id: String,
        dep_type: String,
        lag: i32,
    },
    WbsDepDelete {
        dependency_id: String,
    },
    ReleaseAutoConstraints {
        #[serde(default)]
        task_ids: Option<Vec<String>>,
    },
}

/// 워크스페이스 요약 정보.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSummary {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    pub role: String,
    pub archived_at: Option<String>,
    #[serde(default)]
    pub trashed_at: Option<String>,
}

/// 워크스페이스 내 플랜 요약 정보.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSummary {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub lifecycle: String,
    pub visibility: String,
    #[serde(default)]
    pub status_override: Option<String>,
    #[serde(default)]
    pub viewer_can_comment: bool,
    #[serde(default)]
    pub active_baseline_id: Option<String>,
    pub start_date: String,
    pub status_date: String,
    pub current_seq: i64,
    pub my_role: String,
    pub cap_cost_view: bool,
    pub updated_at: String,
}

/// `GET /api/v2/workspaces/:wsId/bootstrap` 응답 모델.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBootstrapResponse {
    pub workspace: WorkspaceSummary,
    pub plans: Vec<PlanSummary>,
    #[serde(default)]
    pub policy: Value,
    #[serde(default)]
    pub doc_templates: Value,
    #[serde(default)]
    pub teams: Vec<crate::TeamRecord>,
    #[serde(default)]
    pub resources: Vec<crate::ResourceRecord>,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub chrome: Option<crate::WorkspaceChromePayload>,
}

/// WBS 일정 작업 레코드 (`wbs_tasks`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WbsTaskRecord {
    pub id: String,
    pub plan_id: String,
    pub parent_id: Option<String>,
    pub rank: String,
    pub name: String,
    pub duration: i64,
    pub constraint_type: Option<String>,
    pub constraint_date: Option<String>,
    pub constraint_auto: Option<bool>,
    pub deadline: Option<String>,
    pub percent_complete: f64,
    pub progress_method: String,
    pub weight: Option<f64>,
    pub assigned_resource_id: Option<String>,
    pub assignee_label: Option<String>,
    pub planned_mm: Option<f64>,
    pub deliverable: Option<String>,
    pub acceptance: Option<String>,
    pub note: Option<String>,
    pub external_ref: Option<String>,
    #[serde(default)]
    pub custom_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_key: Option<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// WBS 선행-후행 의존성 레코드 (`wbs_dependencies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WbsDependencyRecord {
    pub id: String,
    pub plan_id: String,
    pub predecessor_id: String,
    pub successor_id: String,
    pub dep_type: String,
    pub lag: i64,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// 통합 연산 로그 항목 (`plan_op_logs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpLogEntry {
    pub plan_id: String,
    pub seq: i64,
    pub tx_id: String,
    pub client_op_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub op_type: String,
    pub entity_type: String,
    pub entity_id: String,
    pub changed_fields: Vec<String>,
    pub before_json: Option<Value>,
    pub after_json: Option<Value>,
    pub sensitivity: Sensitivity,
    pub created_at: String,
}

/// `GET /api/v2/plans/:id/core` Schedule Core Read Slice 응답.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanCoreResponse {
    pub plan: PlanSummary,
    pub calendar: Value,
    pub settings: Value,
    pub current_seq: i64,
    pub access: crate::PlanAccessContext,
    pub tasks: Vec<WbsTaskRecord>,
    pub dependencies: Vec<WbsDependencyRecord>,
    pub user_chrome: Option<Value>,
}

/// `GET /api/v2/plans/:id/changes?since_seq=N` 증분 동기화 응답.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanChangesResponse {
    pub plan_id: String,
    pub since_seq: i64,
    pub latest_seq: i64,
    pub tasks: Vec<WbsTaskRecord>,
    pub dependencies: Vec<WbsDependencyRecord>,
    pub attachments: Vec<AttachmentMeta>,
    #[serde(default)]
    pub execution_tasks: Vec<crate::ExecutionTaskRecord>,
    #[serde(default)]
    pub records: Vec<crate::RecordItem>,
    #[serde(default)]
    pub intakes: Vec<crate::IntakeItem>,
    #[serde(default)]
    pub documents: Vec<crate::DocumentSummary>,
    #[serde(default)]
    pub comments: Vec<crate::CommentRecord>,
    pub op_logs: Vec<OpLogEntry>,
}

/// `POST /api/v2/plans/:id/mutations` 성공 결과.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationApplyResult {
    pub plan_id: String,
    pub tx_id: String,
    pub applied_seq: i64,
    pub deduplicated: bool,
    pub applied_ops: usize,
    pub pruned_dependency_ids: Vec<String>,
}
