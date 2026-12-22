//! Wave 2 Groups 03 & 04 도메인 모델:
//! - Group 03: 워크스페이스 생성/수정/수명주기 · 조직(팀/리소스/S4 단가) · 플랜 수정/복제/가져오기 · 전역 뷰 7종 · 개인 Chrome
//! - Group 04: 체크리스트 · 반복 작업 · 엔티티 링크/담당자/라벨 · Intake A3.2 · RAID A3.3 · 문서 워크플로우 · 거버넌스(이해관계자/RACI/인력배정) · S4 재무 4테이블 · 주간보고 · 히스토리/Undo · 실시간 WS 이벤트.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

// =============================================================================
// Group 03: Workspace, Org (Teams / Resources / S4 Rates), Plan Lifecycle, Global Views, Chrome
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorkspaceInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchWorkspaceInput {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub description: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub icon: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub color: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub image_url: Option<Option<String>>,
    pub template: Option<String>,
    pub policy: Option<Value>,
    pub doc_templates: Option<Value>,
    pub lifecycle: Option<String>,
}

/// `POST /api/v2/workspaces/{ws_id}/trash` T3 재인증 요청 입력.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashWorkspaceInput {
    #[serde(default)]
    pub reauth_token: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceChromePayload {
    #[serde(default)]
    pub open_plan_ids: Vec<String>,
    #[serde(default)]
    pub active_plan_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamRecord {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub description: Option<String>,
    pub leader_resource_id: Option<String>,
    pub color: Option<String>,
    pub icon: Option<String>,
    #[serde(default)]
    pub member_resource_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTeamInput {
    pub id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub leader_resource_id: Option<String>,
    pub color: Option<String>,
    pub icon: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchTeamInput {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub leader_resource_id: Option<Option<String>>,
    pub color: Option<Option<String>>,
    pub icon: Option<Option<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetTeamMembersInput {
    pub resource_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRecord {
    pub id: String,
    pub workspace_id: String,
    pub team_id: Option<String>,
    pub linked_user_id: Option<String>,
    #[serde(rename = "name", alias = "displayName")]
    pub display_name: String,
    pub email: Option<String>,
    #[serde(rename = "role", alias = "roleTitle")]
    pub role_title: Option<String>,
    pub employment_type: String,
    pub grade: Option<String>,
    pub skills: Vec<String>,
    pub notes: Option<String>,
    #[serde(rename = "active", alias = "isActive")]
    pub is_active: bool,
    pub account_deleted: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateResourceInput {
    pub id: Option<String>,
    #[serde(alias = "name")]
    pub display_name: String,
    pub team_id: Option<String>,
    pub linked_user_id: Option<String>,
    pub email: Option<String>,
    #[serde(alias = "role")]
    pub role_title: Option<String>,
    pub employment_type: Option<String>,
    pub grade: Option<String>,
    #[serde(default)]
    pub skills: Option<Vec<String>>,
    pub notes: Option<String>,
    #[serde(alias = "active")]
    pub is_active: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkUpsertResourcesInput {
    pub resources: Vec<CreateResourceInput>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchResourceInput {
    #[serde(alias = "name")]
    pub display_name: Option<String>,
    pub team_id: Option<Option<String>>,
    pub linked_user_id: Option<Option<String>>,
    pub email: Option<Option<String>>,
    #[serde(alias = "role")]
    pub role_title: Option<Option<String>>,
    pub employment_type: Option<String>,
    pub grade: Option<Option<String>>,
    pub skills: Option<Vec<String>>,
    pub notes: Option<Option<String>>,
    #[serde(alias = "active")]
    pub is_active: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRateRecord {
    pub resource_id: String,
    pub workspace_id: String,
    pub default_monthly_rate: Option<i64>,
    pub default_daily_rate: Option<i64>,
    pub currency: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertResourceRateInput {
    pub default_monthly_rate: Option<i64>,
    pub default_daily_rate: Option<i64>,
    pub currency: Option<String>,
}

#[expect(
    clippy::option_option,
    reason = "distinguishes omitted JSON field from explicit null in PATCH payloads"
)]
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchPlanInput {
    pub name: Option<String>,
    pub lifecycle: Option<String>,
    pub visibility: Option<String>,
    pub viewer_can_comment: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub status_override: Option<Option<String>>,
    pub start_date: Option<String>,
    pub status_date: Option<String>,
    pub calendar: Option<Value>,
    pub settings: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub active_baseline_id: Option<Option<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClonePlanInput {
    pub name: Option<String>,
    pub target_workspace_id: Option<String>,
    #[serde(default)]
    pub include_financials: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPlanInput {
    pub plan_id: Option<String>,
    pub meta: Value,
    #[serde(default)]
    pub body: Value,
    #[serde(default)]
    pub chrome: Option<Value>,
    #[serde(default)]
    pub financial: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPlanResult {
    pub plan_id: String,
    pub current_seq: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalQueryParams {
    pub assignee: Option<String>,
    pub status: Option<String>,
    pub plan_id: Option<String>,
    pub q: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalListResponse {
    pub items: Vec<Value>,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalHomeResponse {
    pub workspace_id: String,
    pub plans: Vec<crate::PlanSummary>,
    pub summary: Value,
    pub recent_activity: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalPortfolioResponse {
    pub workspace_id: String,
    pub plans: Vec<Value>,
    pub summary: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberProfileResponse {
    pub user_id: String,
    pub email: Option<String>,
    pub display_name: String,
    pub role: String,
    pub resource: Option<ResourceRecord>,
    pub assignments: Vec<Value>,
    pub tasks: Vec<Value>,
    pub activity: Vec<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanChromePayload {
    #[serde(default)]
    pub collapsed: Option<Vec<String>>,
    #[serde(default)]
    pub last_tab: Option<String>,
    #[serde(default)]
    pub ui: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanChromeRecord {
    pub plan_id: String,
    pub collapsed: Vec<String>,
    pub last_tab: Option<String>,
    pub ui: Value,
    pub updated_at: String,
}

// =============================================================================
// Group 04: Checklists, Links, Assignees, Labels, Workflows, Governance, S4, Weekly, History/Undo, WS
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChecklistItemRecord {
    pub id: String,
    pub plan_id: String,
    pub owner_type: String,
    pub owner_id: String,
    #[serde(rename = "title", alias = "label")]
    pub label: String,
    pub state: String,
    pub done: bool,
    pub dev_checked: bool,
    pub fail_reason: Option<String>,
    pub assignee: Option<String>,
    pub due_date: Option<String>,
    pub rank: String,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateChecklistItemInput {
    pub owner_type: Option<String>,
    #[serde(alias = "executionTaskId", alias = "gateId")]
    pub owner_id: String,
    #[serde(alias = "title")]
    pub label: String,
    pub state: Option<String>,
    #[serde(default)]
    pub dev_checked: bool,
    pub fail_reason: Option<String>,
    pub assignee: Option<String>,
    pub due_date: Option<String>,
    pub rank: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchChecklistItemInput {
    #[serde(alias = "title")]
    pub label: Option<String>,
    pub state: Option<String>,
    pub done: Option<bool>,
    pub dev_checked: Option<bool>,
    pub fail_reason: Option<Option<String>>,
    pub assignee: Option<Option<String>>,
    pub due_date: Option<Option<String>>,
    pub rank: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityLinkRecord {
    pub id: String,
    pub plan_id: String,
    pub source_type: String,
    pub source_id: String,
    pub target_type: String,
    pub target_id: String,
    pub relation_type: String,
    pub meta: Value,
    pub missing_at: Option<String>,
    pub created_by: Option<String>,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateEntityLinkInput {
    pub source_type: String,
    pub source_id: String,
    pub target_type: String,
    pub target_id: String,
    #[serde(alias = "relation")]
    pub relation_type: Option<String>,
    pub meta: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityAssigneeRecord {
    pub plan_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub assignee_ref: String,
    pub updated_seq: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutEntityAssigneesInput {
    pub entity_type: String,
    pub entity_id: String,
    pub assignees: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityLabelRecord {
    pub plan_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub label_id: String,
    pub updated_seq: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutEntityLabelsInput {
    pub entity_type: String,
    pub entity_id: String,
    pub label_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchIntakeInput {
    pub title: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub target_wbs_task_id: Option<Option<String>>,
    pub gate_tag_type: Option<Option<String>>,
    pub acceptance_criteria: Option<Vec<String>>,
    pub review_note: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptIntakeToTaskResult {
    pub intake: crate::IntakeItem,
    pub task: crate::ExecutionTaskRecord,
    pub checklist_count: usize,
    pub link: EntityLinkRecord,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaiseIssueInput {
    pub title: Option<String>,
    pub severity: Option<String>,
    pub due_date: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupersedeRecordInput {
    pub title: String,
    pub sections: Option<Value>,
    pub due_date: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTaskFromRecordInput {
    pub title: Option<String>,
    pub priority: Option<String>,
    pub bucket_id: Option<String>,
    pub due_date: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorkFromDocumentInput {
    pub work_type: Option<String>,
    pub title: String,
    pub kind: Option<String>,
    pub priority: Option<String>,
    pub due_date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StakeholderRecord {
    pub id: String,
    pub plan_id: String,
    pub name: String,
    pub org: String,
    pub role: String,
    pub interest: String,
    pub influence: String,
    pub email: Option<String>,
    pub memo: Option<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateStakeholderInput {
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub role: String,
    pub interest: Option<String>,
    pub influence: Option<String>,
    pub email: Option<String>,
    pub memo: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchStakeholderInput {
    pub name: Option<String>,
    pub org: Option<String>,
    pub role: Option<String>,
    pub interest: Option<String>,
    pub influence: Option<String>,
    pub email: Option<Option<String>>,
    pub memo: Option<Option<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutStakeholdersBatchInput {
    #[serde(default)]
    pub stakeholders: Vec<CreateStakeholderInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaciEntryRecord {
    pub id: String,
    pub plan_id: String,
    pub stakeholder_id: String,
    pub wbs_task_id: String,
    pub letter: String,
    pub updated_seq: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutRaciEntryInput {
    pub id: Option<String>,
    pub stakeholder_id: String,
    #[serde(alias = "taskId")]
    pub wbs_task_id: String,
    pub letter: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutRaciBatchInput {
    pub entries: Vec<PutRaciEntryInput>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceAssignmentRecord {
    pub id: String,
    pub plan_id: String,
    pub resource_id: String,
    pub project_role: String,
    pub access_role: String,
    pub start_date: String,
    pub end_date: String,
    pub allocation_ratio: f64,
    pub planned_mm: f64,
    pub monthly_overrides: Option<Value>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateResourceAssignmentInput {
    pub id: Option<String>,
    pub resource_id: String,
    #[serde(default)]
    pub project_role: String,
    pub access_role: Option<String>,
    pub start_date: String,
    pub end_date: String,
    pub allocation_ratio: Option<f64>,
    #[serde(alias = "plannedMM")]
    pub planned_mm: Option<f64>,
    pub monthly_overrides: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutResourceAssignmentsBatchInput {
    #[serde(default)]
    pub assignments: Vec<CreateResourceAssignmentInput>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchResourceAssignmentInput {
    pub project_role: Option<String>,
    pub access_role: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub allocation_ratio: Option<f64>,
    #[serde(alias = "plannedMM")]
    pub planned_mm: Option<f64>,
    pub monthly_overrides: Option<Option<Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCostActualInput {
    pub id: Option<String>,
    #[serde(alias = "taskId")]
    pub wbs_task_id: Option<String>,
    pub period_start: String,
    pub period_end: String,
    pub amount: i64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutCostActualsBatchInput {
    #[serde(default)]
    pub items: Vec<CreateCostActualInput>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchCostActualInput {
    pub wbs_task_id: Option<Option<String>>,
    pub period_start: Option<String>,
    pub period_end: Option<String>,
    pub amount: Option<i64>,
    pub note: Option<Option<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertTaskCostInput {
    pub wbs_task_id: String,
    pub actual_cost: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutTaskCostsInput {
    pub task_actual_costs: HashMap<String, i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSolutionInput {
    pub id: Option<String>,
    pub name: String,
    pub category: Option<String>,
    #[serde(default)]
    pub vendor: String,
    pub billing_cycle: Option<String>,
    #[serde(default)]
    pub unit_cost: i64,
    pub quantity: Option<f64>,
    pub total_cost: Option<i64>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub assigned_resource_id: Option<String>,
    pub status: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutSolutionsBatchInput {
    #[serde(default)]
    pub items: Vec<CreateSolutionInput>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchSolutionInput {
    pub name: Option<String>,
    pub category: Option<String>,
    pub vendor: Option<String>,
    pub billing_cycle: Option<String>,
    pub unit_cost: Option<i64>,
    pub quantity: Option<f64>,
    pub total_cost: Option<i64>,
    pub start_date: Option<Option<String>>,
    pub end_date: Option<Option<String>>,
    pub assigned_resource_id: Option<Option<String>>,
    pub status: Option<String>,
    pub notes: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinanceAssignmentRateRecord {
    pub assignment_id: String,
    pub plan_id: String,
    pub monthly_rate: Option<i64>,
    pub daily_rate: Option<i64>,
    pub billing_rate: Option<i64>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertAssignmentRateInput {
    pub assignment_id: Option<String>,
    pub monthly_rate: Option<i64>,
    pub daily_rate: Option<i64>,
    pub billing_rate: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutAssignmentRatesInput {
    pub assignment_rates: HashMap<String, UpsertAssignmentRateInput>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeeklyDraftRecord {
    pub id: String,
    pub plan_id: String,
    pub status_date: String,
    pub draft: Value,
    pub row_version: i64,
    pub updated_seq: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutWeeklyDraftInput {
    pub status_date: String,
    #[serde(alias = "payload")]
    pub draft: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseWeeklyInput {
    pub status_date: String,
    pub note: Option<String>,
    pub payload: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanHistoryQuery {
    pub actor_id: Option<String>,
    pub entity_type: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanHistoryResponse {
    pub plan_id: String,
    pub items: Vec<crate::OpLogEntry>,
    pub total: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoPlanInput {
    pub tx_id: Option<String>,
    pub client_op_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoPlanResult {
    pub plan_id: String,
    pub tx_id: String,
    pub reverted_tx_id: String,
    pub applied_seq: i64,
    pub reverted_ops: usize,
}

/// WebSocket 실시간 브로드캐스트 이벤트 (`GET /api/v2/plans/{plan_id}/ws`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRealtimeEvent {
    pub plan_id: String,
    pub seq: i64,
    pub actor_id: String,
    pub op_type: String,
}
