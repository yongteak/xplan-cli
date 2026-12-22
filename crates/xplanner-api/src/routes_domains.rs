//! 확장 도메인 HTTP 라우터 (`BL-SYNC-005` & `BL-SYNC-006`).

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use xplanner_domain::{
    CommentRecord, CreateCommentInput, CreateDocumentInput, CreateExecutionTaskInput,
    CreateGateTagInput, CreateIntakeInput, CreateRecordInput, CreateSnapshotInput, DocumentDetail,
    DocumentSummary, ExecutionTaskRecord, FinanceBudgetRecord, GateTagRecord, IntakeItem,
    PatchDocumentInput, PatchExecutionTaskInput, PatchGateTagInput, PatchRecordInput,
    PlanFinancialsResponse, PlanSnapshotRecord, RecordItem, UpsertFinanceBudgetInput,
};

use crate::{authenticate, routes_work, ApiError, ApiState};

#[derive(Debug, Deserialize)]
struct SnapshotQuery {
    kind: Option<String>,
}

pub(crate) fn domain_routes() -> Router<ApiState> {
    Router::new()
        // 실행 작업 & QA Gate
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks",
            get(list_execution_tasks).post(create_execution_task),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{task_id}",
            patch(patch_execution_task).delete(routes_work::delete_execution_task),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{task_id}/gates",
            post(create_gate_tag),
        )
        .route(
            "/api/v2/plans/{plan_id}/gates/{gate_id}",
            patch(patch_gate_tag).delete(routes_work::delete_gate_tag),
        )
        // RAID 기록 & Intake
        .route(
            "/api/v2/plans/{plan_id}/records",
            get(list_records).post(create_record),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{record_id}",
            patch(patch_record).delete(routes_work::delete_record),
        )
        .route(
            "/api/v2/plans/{plan_id}/intakes",
            get(list_intakes).post(create_intake),
        )
        // 문서 (목록 요약 / 단건 본문 분리)
        .route(
            "/api/v2/plans/{plan_id}/documents",
            get(list_documents).post(create_document),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{doc_id}",
            get(get_document)
                .patch(patch_document)
                .delete(routes_work::delete_document),
        )
        // 공용 스레드 댓글
        .route(
            "/api/v2/plans/{plan_id}/entities/{entity_type}/{entity_id}/comments",
            get(list_comments).post(create_comment),
        )
        // S4 민감 재무 (cost.view / admin+ 가드)
        .route("/api/v2/plans/{plan_id}/financials", get(get_financials))
        .route(
            "/api/v2/plans/{plan_id}/financials/budget",
            axum::routing::put(upsert_budget),
        )
        // 통합 불변 스냅샷 (baseline / checkpoint / weekly_closed)
        .route(
            "/api/v2/plans/{plan_id}/snapshots",
            get(list_snapshots).post(create_snapshot),
        )
}

async fn list_execution_tasks(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ExecutionTaskRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.list_execution_tasks(&plan_id, &user.id)?,
    ))
}

async fn create_execution_task(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<CreateExecutionTaskInput>,
) -> Result<(StatusCode, Json<ExecutionTaskRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let task = state
        .service
        .create_execution_task(&plan_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(task)))
}

async fn patch_execution_task(
    State(state): State<ApiState>,
    AxumPath((plan_id, task_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<PatchExecutionTaskInput>,
) -> Result<Json<ExecutionTaskRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.patch_execution_task(
        &plan_id, &task_id, &user.id, &input,
    )?))
}

async fn create_gate_tag(
    State(state): State<ApiState>,
    AxumPath((plan_id, task_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<CreateGateTagInput>,
) -> Result<(StatusCode, Json<GateTagRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let gate = state
        .service
        .create_gate_tag(&plan_id, &task_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(gate)))
}

async fn patch_gate_tag(
    State(state): State<ApiState>,
    AxumPath((plan_id, gate_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<PatchGateTagInput>,
) -> Result<Json<GateTagRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_gate_tag(&plan_id, &gate_id, &user.id, &input)?,
    ))
}

async fn list_records(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<RecordItem>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_records(&plan_id, &user.id)?))
}

async fn create_record(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<CreateRecordInput>,
) -> Result<(StatusCode, Json<RecordItem>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state.service.create_record(&plan_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn patch_record(
    State(state): State<ApiState>,
    AxumPath((plan_id, record_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<PatchRecordInput>,
) -> Result<Json<RecordItem>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_record(&plan_id, &record_id, &user.id, &input)?,
    ))
}

async fn list_intakes(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<IntakeItem>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_intakes(&plan_id, &user.id)?))
}

async fn create_intake(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<CreateIntakeInput>,
) -> Result<(StatusCode, Json<IntakeItem>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let item = state.service.create_intake(&plan_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(item)))
}

async fn list_documents(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<DocumentSummary>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_documents(&plan_id, &user.id)?))
}

async fn get_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, doc_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<DocumentDetail>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_document(&plan_id, &doc_id, &user.id)?,
    ))
}

async fn create_document(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<CreateDocumentInput>,
) -> Result<(StatusCode, Json<DocumentDetail>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let doc = state.service.create_document(&plan_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(doc)))
}

async fn patch_document(
    State(state): State<ApiState>,
    AxumPath((plan_id, doc_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<PatchDocumentInput>,
) -> Result<Json<DocumentDetail>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .patch_document(&plan_id, &doc_id, &user.id, &input)?,
    ))
}

async fn list_comments(
    State(state): State<ApiState>,
    AxumPath((plan_id, entity_type, entity_id)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<Vec<CommentRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_comments(
        &plan_id,
        &entity_type,
        &entity_id,
        &user.id,
    )?))
}

async fn create_comment(
    State(state): State<ApiState>,
    AxumPath((plan_id, entity_type, entity_id)): AxumPath<(String, String, String)>,
    headers: HeaderMap,
    Json(input): Json<CreateCommentInput>,
) -> Result<(StatusCode, Json<CommentRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let comment =
        state
            .service
            .create_comment(&plan_id, &entity_type, &entity_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(comment)))
}

async fn get_financials(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<PlanFinancialsResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_plan_financials(&plan_id, &user.id)?))
}

async fn upsert_budget(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<UpsertFinanceBudgetInput>,
) -> Result<Json<FinanceBudgetRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .upsert_finance_budget(&plan_id, &user.id, &input)?,
    ))
}

async fn list_snapshots(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<SnapshotQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanSnapshotRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_plan_snapshots(
        &plan_id,
        &user.id,
        query.kind.as_deref(),
    )?))
}

async fn create_snapshot(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(input): Json<CreateSnapshotInput>,
) -> Result<(StatusCode, Json<PlanSnapshotRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let snap = state
        .service
        .create_plan_snapshot(&plan_id, &user.id, &input)?;
    Ok((StatusCode::CREATED, Json(snap)))
}
