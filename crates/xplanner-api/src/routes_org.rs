//! Wave 2 Group 03 HTTP 라우터:
//! 워크스페이스 생성/수정/수명주기 · 조직(팀/리소스/S4 단가) · 플랜 수정/복제/가져오기 ·
//! 크로스플랜 전역 뷰 7종 · 개인 Chrome(`current_seq` 무간섭).

use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use xplanner_domain::{
    BulkUpsertResourcesInput, ClonePlanInput, CreateResourceInput, CreateTeamInput,
    CreateWorkspaceInput, GlobalHomeResponse, GlobalListResponse, GlobalPortfolioResponse,
    GlobalQueryParams, ImportPlanInput, ImportPlanResult, MemberProfileResponse, PatchPlanInput,
    PatchResourceInput, PatchTeamInput, PatchWorkspaceInput, PlanChromePayload, PlanChromeRecord,
    PlanSummary, ResourceRateRecord, ResourceRecord, SetTeamMembersInput, TeamRecord,
    TrashWorkspaceInput, UpsertResourceRateInput, WorkspaceChromePayload, WorkspaceSummary,
};

use crate::{authenticate, extract_client_ip, ApiError, ApiState};

pub(crate) fn org_routes(max_request_body_mb: u64) -> Router<ApiState> {
    workspace_and_org_routes().merge(plan_global_and_chrome_routes(max_request_body_mb))
}

fn workspace_and_org_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v2/workspaces/{ws_id}", patch(patch_workspace))
        .route(
            "/api/v2/workspaces/{ws_id}/archive",
            post(archive_workspace),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/restore",
            post(restore_workspace),
        )
        .route("/api/v2/workspaces/{ws_id}/trash", post(trash_workspace))
        .route(
            "/api/v2/workspaces/{ws_id}/restore-trash",
            post(restore_trashed_workspace),
        )
        // Teams
        .route(
            "/api/v2/workspaces/{ws_id}/teams",
            get(list_teams).post(create_team),
        )
        .route("/api/v2/teams/{id}", patch(patch_team).delete(delete_team))
        .route("/api/v2/teams/{id}/members", post(set_team_members))
        // Resources & S4 Resource Rates
        .route(
            "/api/v2/workspaces/{ws_id}/resources",
            get(list_resources).post(create_resource),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/resources/bulk-upsert",
            post(bulk_upsert_resources),
        )
        .route(
            "/api/v2/resources/{id}",
            patch(patch_resource).delete(delete_resource),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/resource-rates",
            get(list_resource_rates),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/resource-rates/{resource_id}",
            get(get_resource_rate)
                .put(upsert_resource_rate)
                .delete(delete_resource_rate),
        )
}

fn plan_global_and_chrome_routes(max_request_body_mb: u64) -> Router<ApiState> {
    let import_body_limit =
        usize::try_from(max_request_body_mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
    Router::new()
        // Plan Meta, Lifecycle, Clone & Import
        .route("/api/v2/plans/{plan_id}", patch(patch_plan_meta))
        .route("/api/v2/plans/{plan_id}/clone", post(clone_plan))
        .route(
            "/api/v2/workspaces/{ws_id}/plans/import",
            post(import_plan).layer(DefaultBodyLimit::max(import_body_limit)),
        )
        // Cross-Plan Global Views
        .route("/api/v2/workspaces/{ws_id}/tasks", get(global_tasks))
        .route("/api/v2/workspaces/{ws_id}/home", get(global_home))
        .route(
            "/api/v2/workspaces/{ws_id}/portfolio",
            get(global_portfolio),
        )
        .route("/api/v2/workspaces/{ws_id}/docs", get(global_docs))
        .route("/api/v2/workspaces/{ws_id}/files", get(global_files))
        .route("/api/v2/workspaces/{ws_id}/activity", get(global_activity))
        .route(
            "/api/v2/workspaces/{ws_id}/members/{user_id}/profile",
            get(member_profile),
        )
        // Personal Chrome (Non-seq-bumping)
        .route(
            "/api/v2/plans/{plan_id}/chrome",
            get(get_plan_chrome).put(put_plan_chrome),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/me/chrome",
            put(put_workspace_my_chrome),
        )
}

// =============================================================================
// Workspace Handlers
// =============================================================================

pub(crate) async fn create_workspace(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<CreateWorkspaceInput>,
) -> Result<(StatusCode, Json<WorkspaceSummary>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let ws = state.service.create_workspace(&user.id, &req, ip)?;
    Ok((StatusCode::CREATED, Json(ws)))
}

async fn patch_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchWorkspaceInput>,
) -> Result<Json<WorkspaceSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state.service.patch_workspace(&user.id, &ws_id, &req, ip)?,
    ))
}

async fn archive_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.transition_workspace_lifecycle(
        &user.id, &ws_id, "archive", None, ip,
    )?))
}

async fn restore_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.transition_workspace_lifecycle(
        &user.id, &ws_id, "restore", None, ip,
    )?))
}

async fn trash_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    body: Option<Json<TrashWorkspaceInput>>,
) -> Result<Json<WorkspaceSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let header_token = headers
        .get("x-reauth-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let reauth_token = body.and_then(|Json(v)| v.reauth_token).or(header_token);
    Ok(Json(state.service.transition_workspace_lifecycle(
        &user.id,
        &ws_id,
        "trash",
        reauth_token.as_deref(),
        ip,
    )?))
}

async fn restore_trashed_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.transition_workspace_lifecycle(
        &user.id,
        &ws_id,
        "restore-trash",
        None,
        ip,
    )?))
}

// =============================================================================
// Teams, Resources & S4 Resource Rates Handlers
// =============================================================================

async fn list_teams(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<TeamRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_workspace_teams(&user.id, &ws_id)?))
}

async fn create_team(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateTeamInput>,
) -> Result<(StatusCode, Json<TeamRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let team = state.service.create_team(&user.id, &ws_id, &req)?;
    Ok((StatusCode::CREATED, Json(team)))
}

async fn patch_team(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchTeamInput>,
) -> Result<Json<TeamRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.patch_team(&user.id, &id, &req)?))
}

async fn delete_team(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted = state.service.delete_team(&user.id, &id)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn set_team_members(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<SetTeamMembersInput>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let updated = state.service.set_team_members(&user.id, &id, &req)?;
    Ok(Json(json!({ "updated": updated })))
}

async fn list_resources(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.list_workspace_resources(&user.id, &ws_id)?,
    ))
}

async fn create_resource(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceInput>,
) -> Result<(StatusCode, Json<ResourceRecord>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let rec = state.service.create_resource(&user.id, &ws_id, &req)?;
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn bulk_upsert_resources(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<BulkUpsertResourcesInput>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let resources = state
        .service
        .bulk_upsert_resources(&user.id, &ws_id, &req)?;
    Ok(Json(json!({
        "upserted": resources.len(),
        "resources": resources
    })))
}

async fn patch_resource(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchResourceInput>,
) -> Result<Json<ResourceRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.patch_resource(&user.id, &id, &req)?))
}

async fn delete_resource(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let deleted = state.service.delete_resource(&user.id, &id, ip)?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn list_resource_rates(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<ResourceRateRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .list_workspace_resource_rates(&user.id, &ws_id)?,
    ))
}

async fn get_resource_rate(
    State(state): State<ApiState>,
    AxumPath((ws_id, resource_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<ResourceRateRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_resource_rate(
        &user.id,
        &ws_id,
        &resource_id,
    )?))
}

async fn upsert_resource_rate(
    State(state): State<ApiState>,
    AxumPath((ws_id, resource_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<UpsertResourceRateInput>,
) -> Result<Json<ResourceRateRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.upsert_resource_rate(
        &user.id,
        &ws_id,
        &resource_id,
        &req,
        ip,
    )?))
}

async fn delete_resource_rate(
    State(state): State<ApiState>,
    AxumPath((ws_id, resource_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let deleted = state
        .service
        .delete_resource_rate(&user.id, &ws_id, &resource_id, ip)?;
    Ok(Json(json!({ "deleted": deleted })))
}

// =============================================================================
// Plan Meta, Clone, Import, Global Views & Chrome Handlers
// =============================================================================

async fn patch_plan_meta(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchPlanInput>,
) -> Result<Json<PlanSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state
            .service
            .patch_plan_meta(&user.id, &plan_id, &req, ip)?,
    ))
}

async fn clone_plan(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    req: Option<Json<ClonePlanInput>>,
) -> Result<(StatusCode, Json<PlanSummary>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let cloned = state.service.clone_plan(&user.id, &plan_id, &input, ip)?;
    Ok((StatusCode::CREATED, Json(cloned)))
}

async fn import_plan(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<ImportPlanInput>,
) -> Result<(StatusCode, Json<ImportPlanResult>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let res = state.service.import_plan(&user.id, &ws_id, &req, ip)?;
    Ok((StatusCode::CREATED, Json(res)))
}

async fn global_tasks(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<GlobalQueryParams>,
    headers: HeaderMap,
) -> Result<Json<GlobalListResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_global_tasks(&user.id, &ws_id, &query)?,
    ))
}

async fn global_home(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<GlobalQueryParams>,
    headers: HeaderMap,
) -> Result<Json<GlobalHomeResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_global_home(&user.id, &ws_id, &query)?,
    ))
}

async fn global_portfolio(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<GlobalPortfolioResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_global_portfolio(&user.id, &ws_id)?))
}

async fn global_docs(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<GlobalQueryParams>,
    headers: HeaderMap,
) -> Result<Json<GlobalListResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_global_docs(&user.id, &ws_id, &query)?,
    ))
}

async fn global_files(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<GlobalQueryParams>,
    headers: HeaderMap,
) -> Result<Json<GlobalListResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_global_files(&user.id, &ws_id, &query)?,
    ))
}

async fn global_activity(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<GlobalQueryParams>,
    headers: HeaderMap,
) -> Result<Json<GlobalListResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .get_global_activity(&user.id, &ws_id, &query)?,
    ))
}

async fn member_profile(
    State(state): State<ApiState>,
    AxumPath((ws_id, target_user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<MemberProfileResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_member_profile(
        &user.id,
        &ws_id,
        &target_user_id,
    )?))
}

async fn get_plan_chrome(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<PlanChromeRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_plan_chrome(&user.id, &plan_id)?))
}

async fn put_plan_chrome(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PlanChromePayload>,
) -> Result<Json<PlanChromeRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.put_plan_chrome(&user.id, &plan_id, &req)?,
    ))
}

async fn put_workspace_my_chrome(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<WorkspaceChromePayload>,
) -> Result<Json<WorkspaceChromePayload>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_workspace_my_chrome(&user.id, &ws_id, &req)?,
    ))
}
