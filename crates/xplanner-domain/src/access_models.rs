//! Wave 1 Groups 01 & 02 도메인 모델:
//! 계정·프로필·세션·T3 재인증·X17 탈퇴·PAT(`xp_pat_`)·6자리 기기연결·초대·공용링크·접근요청·외부공유·멤버관리·Break-Glass·감사로그.

use serde::{Deserialize, Serialize};
use serde_json::Value;

// =============================================================================
// Group 01: Auth, Account, Sessions, PAT (`xp_pat_`), 6-digit Device Connect
// =============================================================================

/// `PATCH /api/v2/auth/me` 프로필 수정 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchProfileInput {
    pub display_name: Option<String>,
    pub title: Option<String>,
    pub affiliation: Option<String>,
    pub avatar_url: Option<String>,
    pub theme: Option<String>,
    pub locale: Option<String>,
    pub my_tasks_assignee: Option<String>,
}

/// `POST /api/v2/auth/password/change` 비밀번호 변경 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
}

/// `POST /api/v2/auth/recovery-key/rotate` 복구 키 회전 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateRecoveryKeyInput {
    pub current_password: String,
}

/// `POST /api/v2/auth/recovery-key/rotate` 응답 (원문 1회만 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateRecoveryKeyResult {
    pub recovery_key: String,
    pub rotated_at: String,
}

/// `GET /api/v2/auth/sessions` 세션 요약 DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub id: String,
    pub device_label: Option<String>,
    pub ip_address: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub is_current: bool,
}

/// `POST /api/v2/auth/reauth` T3 재인증 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReauthInput {
    pub password: String,
}

/// `POST /api/v2/auth/reauth` T3 재인증 토큰 응답 (5분 TTL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReauthResult {
    pub reauth_token: String,
    pub expires_at: String,
}

/// `POST /api/v2/auth/account/delete-request` X17 탈퇴 요청 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountRequestInput {
    pub reauth_token: String,
}

/// `POST /api/v2/auth/account/delete-cancel` X17 탈퇴 철회 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelAccountDeletionInput {
    pub email: Option<String>,
    pub password: Option<String>,
}

/// `POST /api/v2/auth/account/delete-request` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteAccountRequestResult {
    pub deletion_requested_at: String,
    pub deletion_scheduled_for: String,
    pub sessions_revoked: usize,
    pub pats_revoked: usize,
    pub shares_paused: usize,
}

fn default_pat_client_type() -> String {
    "pat".to_string()
}

/// `GET /api/v2/auth/pats` PAT 메타데이터 DTO (원문 및 해시 미포함).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatSummary {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    #[serde(default = "default_pat_client_type")]
    pub client_type: String,
    #[serde(default)]
    pub device_name: Option<String>,
    pub last_used_at: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
}

/// 저장소 내부 PAT 인증 검증 레코드.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatAuthRecord {
    pub summary: PatSummary,
    pub token_hash: String,
}

/// `POST /api/v2/auth/pats` PAT 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePatInput {
    pub name: String,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// `POST /api/v2/auth/pats` PAT 생성 응답 (`token` 원문 1회 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePatResult {
    #[serde(flatten)]
    pub pat: PatSummary,
    pub token: String,
}

/// `POST /api/v2/auth/device/init` 6자리 기기 연결 시작 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInitInput {
    pub device_name: Option<String>,
    #[serde(default)]
    pub client_type: Option<String>,
    #[serde(default)]
    pub requested_scopes: Option<Vec<String>>,
}

/// `POST /api/v2/auth/device/init` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInitResult {
    pub device_id: String,
    pub connect_token: String,
    pub numeric_code: String,
    pub expires_at: String,
    pub verify_url: String,
    pub verify_path: String,
    pub client_type: String,
    pub requested_scopes: Vec<String>,
}

/// `POST /api/v2/auth/device/approve` 웹 승인 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceApproveInput {
    pub numeric_code: String,
    #[serde(default)]
    pub connect_token: Option<String>,
}

/// `POST /api/v2/auth/device/approve` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceApproveResult {
    pub approved: bool,
    pub device_id: String,
    pub device_name: String,
    pub client_type: String,
    pub scopes: Vec<String>,
    pub requested_scopes: Vec<String>,
    pub status: String,
    pub expires_at: String,
}

/// `POST /api/v2/auth/device/poll` 기기 폴링 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePollInput {
    pub connect_token: String,
}

/// `POST /api/v2/auth/device/poll` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePollResult {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pat_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pat_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<crate::UserProfile>,
}

/// 저장소 내부 `device_auths` 행.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthRow {
    pub id: String,
    pub device_name: String,
    pub client_type: String,
    pub requested_scopes: Vec<String>,
    pub connect_token_hash: String,
    pub numeric_code_hash: Option<String>,
    pub failed_attempts: i64,
    pub status: String,
    pub approved_user_id: Option<String>,
    pub issued_pat_id: Option<String>,
    pub expires_at: String,
    pub created_at: String,
}

// =============================================================================
// Group 02: Invites, Public Links, Access Requests, Shares, Members, Audit
// =============================================================================

/// 직접 초대 단건 항목.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to plan_invites 4 capability flags"
)]
pub struct CreateInviteItem {
    pub email: String,
    #[serde(default)]
    pub plan_id: Option<String>,
    pub role: String,
    #[serde(default)]
    pub member_type: Option<String>,
    #[serde(default)]
    pub cap_cost_view: bool,
    #[serde(default)]
    pub cap_share_create: bool,
    #[serde(default)]
    pub cap_export: bool,
    #[serde(default)]
    pub cap_baseline_manage: bool,
    #[serde(default)]
    pub expires_in_days: Option<u32>,
}

/// `POST /api/v2/workspaces/{ws_id}/invites` 일괄 초대 입력 (최대 50건).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInvitesInput {
    pub invites: Vec<CreateInviteItem>,
}

/// 초대 요약 DTO (`plan_invites`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to plan_invites 4 capability flags"
)]
pub struct PlanInviteSummary {
    pub id: String,
    pub workspace_id: String,
    pub plan_id: Option<String>,
    pub channel: String,
    pub email: Option<String>,
    pub member_type: String,
    pub role: String,
    pub cap_cost_view: bool,
    pub cap_share_create: bool,
    pub cap_export: bool,
    pub cap_baseline_manage: bool,
    pub status: String,
    pub invited_by: Option<String>,
    pub accepted_by: Option<String>,
    pub accepted_at: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub updated_at: String,
}

/// 초대 생성·재발송 결과 (원문 토큰 1회 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedInviteResult {
    #[serde(flatten)]
    pub invite: PlanInviteSummary,
    pub token: String,
}

/// `PATCH /api/v2/invites/{id}` 대기 중 초대 수정 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchInviteInput {
    pub role: Option<String>,
    pub member_type: Option<String>,
    pub cap_cost_view: Option<bool>,
    pub cap_share_create: Option<bool>,
    pub cap_export: Option<bool>,
    pub cap_baseline_manage: Option<bool>,
}

/// `GET /api/v2/invites/token/{token}` 비인증 안전 미리보기 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteTokenPreview {
    pub workspace_name: String,
    pub plan_name: Option<String>,
    pub inviter_name: Option<String>,
    pub role: String,
    pub member_type: String,
    pub status: String,
    pub expires_at: String,
}

/// `POST /api/v2/invites/token/{token}/accept` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptInviteResult {
    pub accepted: bool,
    pub workspace_id: String,
    pub plan_id: Option<String>,
    pub role: String,
    pub workspace_role: String,
    pub plan_role: Option<String>,
    pub linked_resource_count: usize,
}

/// 워크스페이스 공용 초대 링크 레코드 (`workspace_invite_links`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceInviteLinkRecord {
    pub id: String,
    pub workspace_id: String,
    pub token_hint: String,
    pub default_role: String,
    pub require_approval: bool,
    pub allowed_domains: Vec<String>,
    pub max_uses: Option<i64>,
    pub use_count: i64,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// `PUT /api/v2/workspaces/{ws_id}/invite-link` 설정 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertInviteLinkInput {
    pub enabled: bool,
    #[serde(default)]
    pub default_role: Option<String>,
    #[serde(default)]
    pub require_approval: Option<bool>,
    #[serde(default)]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(default)]
    pub max_uses: Option<i64>,
}

/// 공용 초대 링크 설정·회전 응답 (`token`은 최초 생성/회전 시 1회 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceInviteLinkResponse {
    pub link: Option<WorkspaceInviteLinkRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// `GET /api/v2/invite-links/{token}` 비인증 안전 미리보기 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteLinkPreview {
    pub workspace_id: String,
    pub workspace_name: String,
    pub default_role: String,
    pub require_approval: bool,
    pub active: bool,
}

/// `POST /api/v2/invite-links/{token}/request` 접근 요청 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAccessRequestInput {
    pub message: Option<String>,
}

/// 워크스페이스 접근 요청 레코드 (`workspace_access_requests`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessRequestRecord {
    pub id: String,
    pub workspace_id: String,
    pub invite_link_id: Option<String>,
    pub requester_user_id: Option<String>,
    pub requester_email: String,
    pub requester_domain: String,
    pub message: Option<String>,
    pub status: String,
    pub assigned_role: Option<String>,
    pub cooldown_until: Option<String>,
    pub is_blocked: bool,
    pub block_scope: Option<String>,
    pub reviewed_by: Option<String>,
    pub reviewed_at: Option<String>,
    pub review_note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// `POST /api/v2/workspaces/{ws_id}/access-requests/{id}/approve` 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAccessRequestInput {
    pub role: Option<String>,
}

/// `POST /api/v2/workspaces/{ws_id}/access-requests/{id}/reject` 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RejectAccessRequestInput {
    pub reason: Option<String>,
    #[serde(default)]
    pub block: bool,
    pub block_scope: Option<String>,
}

/// 외부 읽기 전용 공유 링크 메타 DTO (`plan_shares`, 해시 미포함).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanShareRecord {
    pub id: String,
    pub workspace_id: String,
    pub plan_id: String,
    pub mode: String,
    pub access_mode: String,
    pub token_hint: String,
    pub has_password: bool,
    pub label: String,
    pub permissions: Value,
    pub include_ws_shortcut: bool,
    pub max_views: Option<i64>,
    pub view_count: i64,
    pub expires_at: Option<String>,
    pub paused_at: Option<String>,
    pub revoked_at: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// 저장소 내부 외부 공유 레코드 (`password_hash`, `read_model_json` 포함).
#[derive(Debug, Clone, PartialEq)]
pub struct PlanShareInternal {
    pub record: PlanShareRecord,
    pub token_hash: String,
    pub password_hash: Option<String>,
    pub read_model: Value,
    pub plan_lifecycle: String,
}

/// `POST /api/v2/plans/{plan_id}/shares` 외부 공유 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePlanShareInput {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub access_mode: Option<String>,
    pub password: Option<String>,
    pub permissions: Option<Value>,
    #[serde(default)]
    pub screens: Option<Vec<String>>,
    pub expires_at: Option<String>,
    pub max_views: Option<i64>,
    #[serde(default)]
    pub include_ws_shortcut: bool,
}

/// `POST /api/v2/plans/{plan_id}/shares` 응답 (`shareToken` / `token` 1회 반환).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePlanShareResult {
    #[serde(flatten)]
    pub share: PlanShareRecord,
    pub token: String,
    pub share_token: String,
}

/// `PATCH /api/v2/shares/{id}` 공유 수정 입력 (일시중지/재개/만료연장/라벨/X20 소유권 이전).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchPlanShareInput {
    pub label: Option<String>,
    pub paused: Option<bool>,
    pub expires_at: Option<Option<String>>,
    pub max_views: Option<Option<i64>>,
    pub owner_user_id: Option<String>,
}

/// `POST /api/v2/shares/{id}/rotate` 응답.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotatePlanShareResult {
    #[serde(flatten)]
    pub share: PlanShareRecord,
    pub token: String,
    pub share_token: String,
}

/// `POST /api/v2/workspaces/{ws_id}/shares/bulk-pause` X12 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkPauseSharesResult {
    pub paused_count: usize,
}

/// `POST /api/v2/shares/public/{token}/open` 공개 공유 열람 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicShareOpenInput {
    pub password: Option<String>,
    #[serde(default)]
    pub session_key: Option<String>,
}

/// `POST /api/v2/shares/public/{token}/open` 응답 (S4 민감 재무 키 완전 제거).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicShareOpenResult {
    pub share_id: String,
    pub plan_id: String,
    pub label: String,
    pub mode: String,
    pub include_ws_shortcut: bool,
    pub view_count: i64,
    pub read_model: Value,
}

/// 워크스페이스 멤버 목록 항목 DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMemberRecord {
    pub id: String,
    pub workspace_id: String,
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub role: String,
    pub member_type: String,
    pub status: String,
    pub joined_at: String,
}

/// `GET /api/v2/workspaces/{ws_id}/members/{user_id}/impact` T2 영향도 조회 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberImpactSummary {
    pub user_id: String,
    pub owned_plans_count: i64,
    pub active_shares_count: i64,
    pub assigned_tasks_count: i64,
    pub is_sole_workspace_owner: bool,
}

/// `PATCH /api/v2/workspaces/{ws_id}/members/{user_id}` 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchWorkspaceMemberInput {
    pub role: Option<String>,
    pub status: Option<String>,
}

/// 플랜 멤버 목록 항목 DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to plan_members 4 capability columns"
)]
pub struct PlanMemberRecord {
    pub id: String,
    pub plan_id: String,
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub cap_cost_view: bool,
    #[serde(rename = "capBaselineManage", alias = "capBaselineApprove")]
    pub cap_baseline_approve: bool,
    pub cap_export: bool,
    pub cap_share_create: bool,
    pub admin_grant_until: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// `PUT/PATCH /api/v2/plans/{plan_id}/members/{user_id}` 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertPlanMemberInput {
    pub role: Option<String>,
    pub cap_cost_view: Option<bool>,
    #[serde(alias = "capBaselineManage")]
    pub cap_baseline_approve: Option<bool>,
    pub cap_export: Option<bool>,
    pub cap_share_create: Option<bool>,
}

/// `POST /api/v2/plans/{plan_id}/break-glass` X19 임시 접근 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BreakGlassInput {
    pub reason: String,
    #[serde(default)]
    pub duration_hours: Option<u32>,
}

/// `POST /api/v2/plans/{plan_id}/break-glass` 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BreakGlassResult {
    pub plan_id: String,
    pub user_id: String,
    pub role: String,
    pub admin_grant_until: String,
    pub reason: String,
}

/// `POST /api/v2/workspaces/{ws_id}/transfer-ownership` & `plans/{plan_id}/transfer-ownership` 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferOwnershipInput {
    pub target_user_id: String,
    pub reauth_token: String,
}

/// `GET /api/v2/workspaces/{ws_id}/audit-logs` 필터 쿼리.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogQuery {
    pub action: Option<String>,
    pub actor_id: Option<String>,
    pub target_type: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub format: Option<String>,
}

/// 감사 로그 조회 응답 항목 DTO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogItem {
    pub id: String,
    pub workspace_id: Option<String>,
    pub plan_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub action: String,
    pub detail: Value,
    pub ip_address: Option<String>,
    pub created_at: String,
}
