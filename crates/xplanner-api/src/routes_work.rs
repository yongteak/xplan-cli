//! Wave 2 Group 04 HTTP 라우터:
//! 도메인 DELETE/복원/영구삭제 · 체크리스트/반복작업 · 링크/담당자/라벨 · A3.2/A3.3 워크플로우 ·
//! 거버넌스(이해관계자/RACI/인력배정) · S4 재무 4테이블 · 주간보고 · 히스토리/Undo · 실시간 WebSocket Hub.

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use xplanner_domain::{
    AcceptIntakeToTaskResult, ChecklistItemRecord, CloseWeeklyInput, CommentRecord,
    CreateChecklistItemInput, CreateCostActualInput, CreateEntityLinkInput,
    CreateResourceAssignmentInput, CreateSolutionInput, CreateStakeholderInput,
    CreateTaskFromRecordInput, CreateWorkFromDocumentInput, DocumentDetail, EntityAssigneeRecord,
    EntityLabelRecord, EntityLinkRecord, ExecutionTaskRecord, FinanceAssignmentRateRecord,
    FinanceBudgetRecord, FinanceCostActualRecord, FinanceSolutionRecord, FinanceTaskCostRecord,
    IntakeItem, PatchChecklistItemInput, PatchCostActualInput, PatchIntakeInput,
    PatchResourceAssignmentInput, PatchSolutionInput, PatchStakeholderInput, PlanHistoryQuery,
    PlanHistoryResponse, PlanSnapshotRecord, PutAssignmentRatesInput, PutCostActualsBatchInput,
    PutEntityAssigneesInput, PutEntityLabelsInput, PutRaciBatchInput,
    PutResourceAssignmentsBatchInput, PutSolutionsBatchInput, PutStakeholdersBatchInput,
    PutTaskCostsInput, PutWeeklyDraftInput, RaciEntryRecord, RaiseIssueInput, RecordItem,
    ResourceAssignmentRecord, StakeholderRecord, SupersedeRecordInput, UndoPlanInput,
    UndoPlanResult, UpsertAssignmentRateInput, UpsertFinanceBudgetInput, UpsertTaskCostInput,
    WeeklyDraftRecord,
};

use crate::plan_ws::plan_ws_upgrade;
use crate::{authenticate, ApiError, ApiState};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChecklistQuery {
    execution_task_id: Option<String>,
    owner_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntityFilterQuery {
    entity_type: Option<String>,
    entity_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WeeklyDraftQuery {
    #[serde(alias = "status_date")]
    status_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PatchCommentRequest {
    body: String,
}

pub(crate) fn work_routes() -> Router<ApiState> {
    workflow_and_checklist_routes()
        .merge(governance_and_finance_routes())
        .merge(weekly_history_and_ws_routes())
}

fn workflow_and_checklist_routes() -> Router<ApiState> {
    Router::new()
        // Checklists & Recurrence
        .route(
            "/api/v2/plans/{plan_id}/checklists",
            get(list_checklists).post(create_checklist),
        )
        .route(
            "/api/v2/plans/{plan_id}/checklists/{id}",
            patch(patch_checklist).delete(delete_checklist),
        )
        .route(
            "/api/v2/plans/{plan_id}/checklists/{id}/convert-to-task",
            post(convert_checklist_to_task),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{id}/spawn-recurrence",
            post(spawn_recurrence),
        )
        // Common Relations
        .route(
            "/api/v2/plans/{plan_id}/entity-links",
            get(list_entity_links).post(create_entity_link),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-links/{id}",
            delete(delete_entity_link),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-assignees",
            get(list_entity_assignees).put(put_entity_assignees),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-labels",
            get(list_entity_labels).put(put_entity_labels),
        )
        // Atomic Cross-Domain Workflows + Intake/Comment/Document Extra Endpoints
        .route(
            "/api/v2/plans/{plan_id}/intakes/{id}",
            patch(patch_intake).delete(delete_intake),
        )
        .route(
            "/api/v2/plans/{plan_id}/intakes/{id}/accept-to-task",
            post(accept_intake_to_task),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/raise-issue",
            post(raise_issue_from_risk),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/supersede",
            post(supersede_record),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/create-task",
            post(create_task_from_record),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/restore",
            post(restore_document),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/purge",
            post(purge_document),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/create-work",
            post(create_work_from_document),
        )
        .route(
            "/api/v2/plans/{plan_id}/comments/{id}",
            patch(patch_comment).delete(delete_comment),
        )
        .route(
            "/api/v2/plans/{plan_id}/snapshots/{id}",
            delete(delete_snapshot),
        )
}

fn governance_and_finance_routes() -> Router<ApiState> {
    Router::new()
        // Governance
        .route(
            "/api/v2/plans/{plan_id}/stakeholders",
            get(list_stakeholders)
                .post(create_stakeholder)
                .put(put_stakeholders_batch),
        )
        .route(
            "/api/v2/plans/{plan_id}/stakeholders/{id}",
            patch(patch_stakeholder).delete(delete_stakeholder),
        )
        .route("/api/v2/plans/{plan_id}/raci", get(list_raci).put(put_raci))
        .route("/api/v2/plans/{plan_id}/raci/{id}", delete(delete_raci))
        .route(
            "/api/v2/plans/{plan_id}/resource-assignments",
            get(list_resource_assignments)
                .post(create_resource_assignment)
                .put(put_resource_assignments_batch),
        )
        .route(
            "/api/v2/plans/{plan_id}/resource-assignments/{id}",
            patch(patch_resource_assignment).delete(delete_resource_assignment),
        )
        // S4 Financial Endpoints (budget alias + 4 tables)
        .route("/api/v2/plans/{plan_id}/budget", put(put_budget_alias))
        .route(
            "/api/v2/plans/{plan_id}/finance/cost-actuals",
            get(list_cost_actuals)
                .post(create_cost_actual)
                .put(put_cost_actuals_batch),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/cost-actuals/{id}",
            patch(patch_cost_actual).delete(delete_cost_actual),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/task-costs",
            get(list_task_costs)
                .post(upsert_task_cost)
                .put(put_task_costs),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/task-costs/{wbs_task_id}",
            delete(delete_task_cost),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/solutions",
            get(list_solutions)
                .post(create_solution)
                .put(put_solutions_batch),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/solutions/{id}",
            patch(patch_solution).delete(delete_solution),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/assignment-rates",
            get(list_assignment_rates).put(put_assignment_rates),
        )
        .route(
            "/api/v2/plans/{plan_id}/finance/assignment-rates/{assignment_id}",
            put(upsert_assignment_rate)
                .patch(upsert_assignment_rate)
                .delete(delete_assignment_rate),
        )
}

fn weekly_history_and_ws_routes() -> Router<ApiState> {
    Router::new()
        // Weekly Reports
        .route(
            "/api/v2/plans/{plan_id}/weekly/draft",
            get(get_weekly_draft).put(put_weekly_draft),
        )
        .route(
            "/api/v2/plans/{plan_id}/weekly/draft/generate",
            get(generate_weekly_draft),
        )
        .route(
            "/api/v2/plans/{plan_id}/weekly/close",
            post(close_weekly_draft),
        )
        .route(
            "/api/v2/plans/{plan_id}/weekly/closed",
            get(list_weekly_closed),
        )
        // History, Undo & Realtime WebSocket Hub
        .route("/api/v2/plans/{plan_id}/history", get(get_plan_history))
        .route("/api/v2/plans/{plan_id}/undo", post(undo_plan))
        .route("/api/v2/plans/{plan_id}/ws", get(plan_ws_upgrade))
}

// =============================================================================
// Domain DELETEs (hooked into routes_domains.rs & here)
// =============================================================================

pub(crate) async fn delete_execution_task(
    State(state): State<ApiState>,
    AxumPath((plan_id, task_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state
        .service
        .delete_execution_task(&plan_id, &task_id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

pub(crate) async fn delete_gate_tag(
    State(state): State<ApiState>,
    AxumPath((plan_id, gate_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state
        .service
        .delete_gate_tag(&plan_id, &gate_id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

pub(crate) async fn delete_record(
    State(state): State<ApiState>,
    AxumPath((plan_id, record_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state
        .service
        .delete_record(&plan_id, &record_id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

pub(crate) async fn delete_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, doc_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state.service.delete_document(&plan_id, &doc_id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

async fn patch_intake(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchIntakeInput>,
) -> Result<Json<IntakeItem>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.patch_intake(&plan_id, &id, &user.id, &req)?,
    ))
}

async fn delete_intake(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state.service.delete_intake(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

async fn restore_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<DocumentDetail>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.restore_document(&plan_id, &id, &user.id)?,
    ))
}

async fn purge_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let purged = state.service.purge_document(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "purged": purged })))
}

async fn patch_comment(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchCommentRequest>,
) -> Result<Json<CommentRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_comment(&plan_id, &id, &user.id, &req.body)?,
    ))
}

async fn delete_comment(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state.service.delete_comment(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

async fn delete_snapshot(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state
        .service
        .delete_plan_snapshot(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

// =============================================================================
// Checklists, Recurrence & Common Relations Handlers
// =============================================================================

async fn list_checklists(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<ChecklistQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<ChecklistItemRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let owner = query
        .owner_id
        .as_deref()
        .or(query.execution_task_id.as_deref());
    Ok(Json(
        state
            .service
            .list_checklist_items(&plan_id, owner, &user.id)?,
    ))
}

async fn create_checklist(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateChecklistItemInput>,
) -> Result<(StatusCode, Json<ChecklistItemRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let item = state
        .service
        .create_checklist_item(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(item)))
}

async fn patch_checklist(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchChecklistItemInput>,
) -> Result<Json<ChecklistItemRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_checklist_item(&plan_id, &id, &user.id, &req)?,
    ))
}

async fn delete_checklist(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let seq = state
        .service
        .delete_checklist_item(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deletedSeq": seq })))
}

async fn convert_checklist_to_task(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<ExecutionTaskRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let task = state
        .service
        .convert_checklist_to_task(&plan_id, &id, &user.id)?;
    Ok((StatusCode::CREATED, Json(task)))
}

async fn spawn_recurrence(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<ExecutionTaskRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let task = state
        .service
        .spawn_execution_task_recurrence(&plan_id, &id, &user.id)?;
    Ok((StatusCode::CREATED, Json(task)))
}

async fn list_entity_links(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<EntityLinkRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_entity_links(&plan_id, &user.id)?))
}

async fn create_entity_link(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateEntityLinkInput>,
) -> Result<(StatusCode, Json<EntityLinkRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let link = state.service.create_entity_link(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(link)))
}

async fn delete_entity_link(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_entity_link(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_entity_assignees(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<EntityFilterQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<EntityAssigneeRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_entity_assignees(
        &plan_id,
        q.entity_type.as_deref(),
        q.entity_id.as_deref(),
        &user.id,
    )?))
}

async fn put_entity_assignees(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutEntityAssigneesInput>,
) -> Result<Json<Vec<EntityAssigneeRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_entity_assignees(&plan_id, &user.id, &req)?,
    ))
}

async fn list_entity_labels(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<EntityFilterQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<EntityLabelRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_entity_labels(
        &plan_id,
        q.entity_type.as_deref(),
        q.entity_id.as_deref(),
        &user.id,
    )?))
}

async fn put_entity_labels(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutEntityLabelsInput>,
) -> Result<Json<Vec<EntityLabelRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.put_entity_labels(&plan_id, &user.id, &req)?,
    ))
}

// =============================================================================
// Atomic Cross-Domain Workflow Handlers
// =============================================================================

async fn accept_intake_to_task(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<AcceptIntakeToTaskResult>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let res = state
        .service
        .accept_intake_to_task(&plan_id, &id, &user.id)?;
    Ok((StatusCode::CREATED, Json(res)))
}

async fn raise_issue_from_risk(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    req: Option<Json<RaiseIssueInput>>,
) -> Result<(StatusCode, Json<RecordItem>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let rec = state
        .service
        .raise_issue_from_risk(&plan_id, &id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn supersede_record(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<SupersedeRecordInput>,
) -> Result<(StatusCode, Json<RecordItem>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state
        .service
        .supersede_record(&plan_id, &id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn create_task_from_record(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    req: Option<Json<CreateTaskFromRecordInput>>,
) -> Result<(StatusCode, Json<ExecutionTaskRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let task = state
        .service
        .create_task_from_record(&plan_id, &id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(task)))
}

async fn create_work_from_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<CreateWorkFromDocumentInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let val = state
        .service
        .create_work_from_document(&plan_id, &id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(val)))
}

// =============================================================================
// Governance & S4 Financial Handlers
// =============================================================================

async fn list_stakeholders(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<StakeholderRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_stakeholders(&plan_id, &user.id)?))
}

async fn create_stakeholder(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateStakeholderInput>,
) -> Result<(StatusCode, Json<StakeholderRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state.service.create_stakeholder(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn patch_stakeholder(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchStakeholderInput>,
) -> Result<Json<StakeholderRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_stakeholder(&plan_id, &id, &user.id, &req)?,
    ))
}

async fn delete_stakeholder(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_stakeholder(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_raci(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<RaciEntryRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_raci_entries(&plan_id, &user.id)?))
}

async fn put_raci(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutRaciBatchInput>,
) -> Result<Json<Vec<RaciEntryRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.put_raci_entries(&plan_id, &user.id, &req)?,
    ))
}

async fn delete_raci(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_raci_entry(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_resource_assignments(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceAssignmentRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .list_resource_assignments(&plan_id, &user.id)?,
    ))
}

async fn create_resource_assignment(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceAssignmentInput>,
) -> Result<(StatusCode, Json<ResourceAssignmentRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state
        .service
        .create_resource_assignment(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn patch_resource_assignment(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchResourceAssignmentInput>,
) -> Result<Json<ResourceAssignmentRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.patch_resource_assignment(
        &plan_id, &id, &user.id, &req,
    )?))
}

async fn delete_resource_assignment(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state
        .service
        .delete_resource_assignment(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn put_budget_alias(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<UpsertFinanceBudgetInput>,
) -> Result<Json<FinanceBudgetRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .upsert_finance_budget(&plan_id, &user.id, &req)?,
    ))
}

async fn list_cost_actuals(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<FinanceCostActualRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_cost_actuals(&plan_id, &user.id)?))
}

async fn create_cost_actual(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateCostActualInput>,
) -> Result<(StatusCode, Json<FinanceCostActualRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state.service.create_cost_actual(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn patch_cost_actual(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchCostActualInput>,
) -> Result<Json<FinanceCostActualRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_cost_actual(&plan_id, &id, &user.id, &req)?,
    ))
}

async fn delete_cost_actual(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_cost_actual(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_task_costs(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<FinanceTaskCostRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_task_costs(&plan_id, &user.id)?))
}

async fn upsert_task_cost(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<UpsertTaskCostInput>,
) -> Result<Json<FinanceTaskCostRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.upsert_task_cost(&plan_id, &user.id, &req)?,
    ))
}

async fn put_task_costs(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutTaskCostsInput>,
) -> Result<Json<Vec<FinanceTaskCostRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_task_costs_batch(&plan_id, &user.id, &req)?,
    ))
}

async fn delete_task_cost(
    State(state): State<ApiState>,
    AxumPath((plan_id, wbs_task_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state
        .service
        .delete_task_cost(&plan_id, &wbs_task_id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_solutions(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<FinanceSolutionRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_solutions(&plan_id, &user.id)?))
}

async fn create_solution(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateSolutionInput>,
) -> Result<(StatusCode, Json<FinanceSolutionRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state.service.create_solution(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn patch_solution(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchSolutionInput>,
) -> Result<Json<FinanceSolutionRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_solution(&plan_id, &id, &user.id, &req)?,
    ))
}

async fn delete_solution(
    State(state): State<ApiState>,
    AxumPath((plan_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_solution(&plan_id, &id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_assignment_rates(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<FinanceAssignmentRateRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.list_assignment_rates(&plan_id, &user.id)?,
    ))
}

async fn upsert_assignment_rate(
    State(state): State<ApiState>,
    AxumPath((plan_id, assignment_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<UpsertAssignmentRateInput>,
) -> Result<Json<FinanceAssignmentRateRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.upsert_assignment_rate(
        &plan_id,
        &assignment_id,
        &user.id,
        &req,
    )?))
}

async fn put_assignment_rates(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutAssignmentRatesInput>,
) -> Result<Json<Vec<FinanceAssignmentRateRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_assignment_rates_batch(&plan_id, &user.id, &req)?,
    ))
}

async fn delete_assignment_rate(
    State(state): State<ApiState>,
    AxumPath((plan_id, assignment_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state
        .service
        .delete_assignment_rate(&plan_id, &assignment_id, &user.id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

// =============================================================================
// Weekly, History, Undo & Realtime WebSocket Hub
// =============================================================================

async fn get_weekly_draft(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<WeeklyDraftQuery>,
    headers: HeaderMap,
) -> Result<Json<Option<WeeklyDraftRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_weekly_draft(
        &plan_id,
        q.status_date.as_deref(),
        &user.id,
    )?))
}

async fn generate_weekly_draft(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<WeeklyDraftQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.generate_weekly_draft(
        &plan_id,
        q.status_date.as_deref(),
        &user.id,
        Some(&user.display_name),
    )?))
}

async fn put_weekly_draft(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutWeeklyDraftInput>,
) -> Result<Json<WeeklyDraftRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.put_weekly_draft(&plan_id, &user.id, &req)?,
    ))
}

async fn close_weekly_draft(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CloseWeeklyInput>,
) -> Result<(StatusCode, Json<PlanSnapshotRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let snap = state.service.close_weekly_draft(&plan_id, &user.id, &req)?;
    Ok((StatusCode::CREATED, Json(snap)))
}

async fn list_weekly_closed(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanSnapshotRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_weekly_closed(&plan_id, &user.id)?))
}

async fn get_plan_history(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<PlanHistoryQuery>,
    headers: HeaderMap,
) -> Result<Json<PlanHistoryResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_plan_history(&plan_id, &user.id, &q)?,
    ))
}

async fn undo_plan(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    req: Option<Json<UndoPlanInput>>,
) -> Result<Json<UndoPlanResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let input = req.map(|Json(v)| v).unwrap_or_default();
    Ok(Json(
        state
            .service
            .undo_plan_transaction(&plan_id, &user.id, &input)?,
    ))
}

async fn put_stakeholders_batch(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutStakeholdersBatchInput>,
) -> Result<Json<Vec<StakeholderRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_stakeholders_batch(&plan_id, &user.id, &req)?,
    ))
}

async fn put_resource_assignments_batch(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutResourceAssignmentsBatchInput>,
) -> Result<Json<Vec<ResourceAssignmentRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.put_resource_assignments_batch(
        &plan_id, &user.id, &req,
    )?))
}

async fn put_cost_actuals_batch(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutCostActualsBatchInput>,
) -> Result<Json<Vec<FinanceCostActualRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_cost_actuals_batch(&plan_id, &user.id, &req)?,
    ))
}

async fn put_solutions_batch(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PutSolutionsBatchInput>,
) -> Result<Json<Vec<FinanceSolutionRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_solutions_batch(&plan_id, &user.id, &req)?,
    ))
}
