//! 확장 도메인 모델 (`BL-SYNC-005`, `BL-SYNC-006`):
//! 실행 작업, QA Gate, RAID 기록, 요구사항(Intake), 문서(목록/상세 분리), 댓글, S4 재무, 통합 스냅샷.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 실행 작업 카드 레코드 (`execution_tasks`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionTaskRecord {
    pub id: String,
    pub plan_id: String,
    #[serde(default)]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_key: Option<String>,
    pub title: String,
    pub status: String,
    pub priority: Option<String>,
    pub bucket_id: Option<String>,
    pub rank: String,
    pub start_date: Option<String>,
    pub due_date: Option<String>,
    pub completed_at: Option<String>,
    pub notes: Option<String>,
    pub gates: Vec<GateTagRecord>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// 실행 작업의 QA/UAT 검수 게이트 레코드 (`gate_tags`, A3.1 Hard Lock).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateTagRecord {
    pub id: String,
    pub plan_id: String,
    pub execution_task_id: String,
    pub gate_type: String,
    #[serde(default)]
    pub required_role: Option<String>,
    pub title: String,
    pub status: String,
    pub fail_reason: Option<String>,
    pub verified_by: Option<String>,
    pub verified_at: Option<String>,
    pub rank: String,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// RAID 기록 레코드 (`records`, 서버 `plan_counters` 채번).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordItem {
    pub id: String,
    pub plan_id: String,
    pub kind: String,
    pub seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_key: Option<String>,
    pub title: String,
    pub author_user_id: Option<String>,
    pub status: String,
    pub severity: Option<String>,
    pub probability: Option<i64>,
    pub impact_score: Option<i64>,
    pub due_date: Option<String>,
    pub sections: Value,
    pub closed_at: Option<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// 요구사항 접수(Intake) 레코드 (`intakes`, 서버 `plan_counters` 채번).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntakeItem {
    pub id: String,
    pub plan_id: String,
    pub seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_key: Option<String>,
    pub title: String,
    pub description: String,
    pub source: String,
    pub intake_type: String,
    pub status: String,
    pub priority: String,
    pub requester: Option<String>,
    pub target_wbs_task_id: Option<String>,
    pub gate_tag_type: Option<String>,
    pub acceptance_criteria: Vec<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// 문서 목록 요약 DTO (`blocks_json` 제외 — 경량 목록 조회용).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentSummary {
    pub id: String,
    pub plan_id: String,
    pub seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_key: Option<String>,
    pub title: String,
    pub kind: String,
    pub visibility: String,
    pub author_user_id: Option<String>,
    pub held_at: Option<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// 문서 상세 DTO (본문 `blocks` 포함 — 단건 열람 시에만 로드).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentDetail {
    pub summary: DocumentSummary,
    pub blocks: Value,
    pub plain_text: String,
}

/// 전 도메인 공용 스레드 댓글 레코드 (`comments`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommentRecord {
    pub id: String,
    pub plan_id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub parent_comment_id: Option<String>,
    pub author_user_id: Option<String>,
    pub body: String,
    pub row_version: i64,
    pub updated_seq: i64,
    pub deleted_seq: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

/// [S4 민감] 플랜 총예산 레코드 (`finance_budgets`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinanceBudgetRecord {
    pub plan_id: String,
    pub total_budget: i64,
    pub target_labor_cost: i64,
    pub target_solution_cost: i64,
    pub target_expense_cost: i64,
    pub contingency_cost: i64,
    pub currency: String,
    pub cost_options: Value,
    pub row_version: i64,
    pub updated_seq: i64,
    pub updated_at: String,
}

/// [S4 민감] 기간별 실제 집행 원가 (`finance_cost_actuals`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinanceCostActualRecord {
    pub id: String,
    pub plan_id: String,
    pub wbs_task_id: Option<String>,
    pub period_start: String,
    pub period_end: String,
    pub amount: i64,
    pub note: Option<String>,
    pub row_version: i64,
    pub updated_seq: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// [S4 민감] WBS 작업 단위 직접 투입 원가 (`finance_task_costs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinanceTaskCostRecord {
    pub wbs_task_id: String,
    pub plan_id: String,
    pub actual_cost: i64,
    pub row_version: i64,
    pub updated_seq: i64,
    pub updated_at: String,
}

/// [S4 민감] 솔루션·클라우드 도입 비용 (`finance_solutions`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinanceSolutionRecord {
    pub id: String,
    pub plan_id: String,
    pub name: String,
    pub category: String,
    pub vendor: String,
    pub billing_cycle: String,
    pub unit_cost: i64,
    pub quantity: f64,
    pub total_cost: i64,
    pub status: String,
    pub row_version: i64,
    pub updated_seq: i64,
}

/// [S4 민감] `GET /api/v2/plans/{id}/financials` 통합 응답 (`cost.view` 필수).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanFinancialsResponse {
    pub plan_id: String,
    pub budget: Option<FinanceBudgetRecord>,
    pub cost_actuals: Vec<FinanceCostActualRecord>,
    pub task_costs: Vec<FinanceTaskCostRecord>,
    pub solutions: Vec<FinanceSolutionRecord>,
}

/// 기준선 · 체크포인트 · 마감 주간보고 · 자동 컴팩션 통합 불변 스냅샷 (`plan_snapshots`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSnapshotRecord {
    pub id: String,
    pub plan_id: String,
    pub kind: String,
    pub at_seq: i64,
    pub name: String,
    pub period_key: Option<String>,
    pub version: i64,
    pub note: Option<String>,
    pub payload: Value,
    pub created_by: Option<String>,
    pub created_at: String,
}

/// 실행 작업 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateExecutionTaskInput {
    pub title: String,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub bucket_id: Option<String>,
    pub rank: String,
    pub start_date: Option<String>,
    pub due_date: Option<String>,
    pub notes: Option<String>,
}

/// 실행 작업 부분 수정 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchExecutionTaskInput {
    pub title: Option<String>,
    pub status: Option<String>,
    pub priority: Option<String>,
    pub bucket_id: Option<String>,
    pub rank: Option<String>,
    pub due_date: Option<String>,
    pub notes: Option<String>,
}

/// QA Gate 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGateTagInput {
    pub gate_type: Option<String>,
    #[serde(default)]
    pub required_role: Option<String>,
    pub title: String,
    pub rank: String,
}

/// QA Gate 상태 전이 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchGateTagInput {
    pub status: String,
    pub fail_reason: Option<String>,
}

/// RAID 기록 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRecordInput {
    pub kind: String,
    pub title: String,
    pub status: String,
    pub severity: Option<String>,
    pub probability: Option<i64>,
    pub impact_score: Option<i64>,
    pub due_date: Option<String>,
    pub sections: Option<Value>,
}

/// RAID 기록 상태·내용 수정 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchRecordInput {
    pub title: Option<String>,
    pub status: Option<String>,
    pub severity: Option<String>,
    pub sections: Option<Value>,
}

/// 요구사항(Intake) 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateIntakeInput {
    pub title: String,
    pub description: Option<String>,
    pub source: Option<String>,
    pub intake_type: Option<String>,
    pub priority: Option<String>,
    pub requester: Option<String>,
    pub target_wbs_task_id: Option<String>,
    pub gate_tag_type: Option<String>,
    pub acceptance_criteria: Option<Vec<String>>,
}

/// 문서 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDocumentInput {
    pub title: String,
    pub kind: Option<String>,
    pub visibility: Option<String>,
    pub blocks: Option<Value>,
    pub plain_text: Option<String>,
    pub held_at: Option<String>,
}

/// 문서 수정 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchDocumentInput {
    pub title: Option<String>,
    pub visibility: Option<String>,
    pub blocks: Option<Value>,
    pub plain_text: Option<String>,
}

/// 댓글 작성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCommentInput {
    pub parent_comment_id: Option<String>,
    pub body: String,
}

/// [S4 민감] 플랜 예산 업서트 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertFinanceBudgetInput {
    pub total_budget: i64,
    pub target_labor_cost: i64,
    pub target_solution_cost: i64,
    pub target_expense_cost: i64,
    pub contingency_cost: i64,
    pub currency: Option<String>,
    pub cost_options: Option<Value>,
}

/// 통합 스냅샷 생성 입력.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSnapshotInput {
    pub kind: String,
    pub name: String,
    pub period_key: Option<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub payload: Value,
}
