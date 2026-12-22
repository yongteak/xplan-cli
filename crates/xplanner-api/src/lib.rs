//! `XPlanner` v2 HTTP API 어댑터 (Axum).
//!
//! 고정 불변 경계: 이 크레이트는 순수 API 서버이며 프론트엔드 정적 자산(`dist/`)을 포함하지 않는다.

mod attachments;
mod plan_ws;
mod routes_access;
mod routes_domains;
mod routes_notifications;
mod routes_org;
mod routes_work;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use xplanner_domain::{
    DomainError, MetaCapabilitiesResponse, MutationBatch, PlanBriefResponse, PlanChangesResponse,
    PlanCoreResponse, PlanSummary, ResolveKeyResponse, UserProfile, WorkspaceBootstrapResponse,
    WorkspaceSummary,
};
use xplanner_service::{
    locale_from_accept_language, AppService, AuthCreatedResult, AuthLoginResult, AuthStatus,
    AuthenticatedActor, CreatePlanInput, LoginInput, PasswordRecoveryResult, RecoverPasswordInput,
    ServiceError, SetupOwnerInput, SignupInput,
};
use xplanner_storage::StorageError;

/// Maximum concurrent in-process pure-Rust thumbnail resize jobs (`BL-CLI-030`).
const MAX_CONCURRENT_THUMB_JOBS: usize = 4;

/// API 상태 컨테이너.
#[derive(Debug, Clone)]
pub struct ApiState {
    pub service: AppService,
    pub(crate) thumb_semaphore: Arc<Semaphore>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiErrorBody {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
}

/// 서비스 에러를 일관된 HTTP 상태 코드와 JSON 본문으로 변환한다.
#[derive(Debug)]
pub(crate) struct ApiError(ServiceError);

impl From<ServiceError> for ApiError {
    fn from(value: ServiceError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ServiceError::ConflictWithDetails {
            code,
            message,
            details,
        } = self.0
        {
            let mut body = serde_json::Map::new();
            body.insert(
                "code".to_string(),
                serde_json::Value::String(code.to_string()),
            );
            body.insert("message".to_string(), serde_json::Value::String(message));
            if let serde_json::Value::Object(map) = &details {
                for (k, v) in map {
                    body.insert(k.clone(), v.clone());
                }
            }
            body.insert("details".to_string(), details);
            return (StatusCode::CONFLICT, Json(serde_json::Value::Object(body))).into_response();
        }

        if let ServiceError::ValidationWithDetails {
            code,
            message,
            details,
        } = self.0
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiErrorBody {
                    code,
                    message,
                    details: Some(details),
                }),
            )
                .into_response();
        }

        if let ServiceError::Storage(StorageError::Domain(DomainError::ValidationDetails {
            message,
            field,
            allowed_values,
            reason,
        })) = self.0
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiErrorBody {
                    code: "validation_error",
                    message,
                    details: Some(serde_json::json!({
                        "field": field,
                        "allowedValues": allowed_values,
                        "reason": reason,
                    })),
                }),
            )
                .into_response();
        }

        let (status, code) = match &self.0 {
            ServiceError::ValidationCode { code, .. } => (StatusCode::BAD_REQUEST, *code),
            ServiceError::Validation(_)
            | ServiceError::BlockedExtension(_)
            | ServiceError::Storage(StorageError::Domain(DomainError::Validation(_))) => {
                (StatusCode::BAD_REQUEST, "validation_error")
            }
            ServiceError::Storage(StorageError::Domain(
                DomainError::CycleDetected(_) | DomainError::GateHardLockViolation(_),
            )) => (StatusCode::CONFLICT, "invariant_violation"),
            ServiceError::FileTooLarge { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "file_too_large"),
            ServiceError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ServiceError::UnauthorizedCode { code, .. } => (StatusCode::UNAUTHORIZED, *code),
            ServiceError::Forbidden(_)
            | ServiceError::Storage(StorageError::Domain(DomainError::Forbidden(_))) => {
                (StatusCode::FORBIDDEN, "forbidden")
            }
            ServiceError::Gone { code, .. } => (StatusCode::GONE, *code),
            ServiceError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            ServiceError::Storage(StorageError::Conflict(_)) => (StatusCode::CONFLICT, "conflict"),
            ServiceError::Storage(StorageError::NotFound(_)) => {
                (StatusCode::NOT_FOUND, "not_found")
            }
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        };

        (
            status,
            Json(ApiErrorBody {
                code,
                message: self.0.to_string(),
                details: None,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
    db_driver: &'static str,
    storage_provider: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemInfoResponse {
    service: &'static str,
    version: &'static str,
    db_driver: &'static str,
    storage_provider: &'static str,
    conflict_policy: String,
    embeds_frontend_dist: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupRequest {
    email: String,
    password: String,
    display_name: String,
    workspace_name: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    device_label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignupRequest {
    email: String,
    password: String,
    display_name: String,
    invite_token: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    device_label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginRequest {
    email: String,
    password: String,
    device_label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    refresh_token: String,
    device_label: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogoutRequest {
    refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LogoutResponse {
    revoked: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoverRequest {
    email: String,
    recovery_key: String,
    new_password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatePlanRequest {
    name: String,
    #[serde(default)]
    visibility: Option<String>,
    start_date: String,
    status_date: String,
}

#[derive(Debug, Deserialize)]
struct ChangesQuery {
    #[serde(default)]
    since_seq: Option<i64>,
    #[serde(default, rename = "sinceSeq")]
    since_seq_camel: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct MutationsQuery {
    #[serde(default, rename = "dryRun")]
    dry_run_camel: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct CapabilitiesQuery {
    #[serde(default, rename = "workspaceId")]
    workspace_id_camel: Option<String>,
    #[serde(default)]
    workspace_id: Option<String>,
    #[serde(default, rename = "planId")]
    plan_id_camel: Option<String>,
    #[serde(default)]
    plan_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResolveKeyQuery {
    key: String,
    #[serde(default, rename = "entityType")]
    entity_type_camel: Option<String>,
    #[serde(default)]
    entity_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PlanBriefQuery {
    #[serde(default, rename = "maxTokens")]
    max_tokens_camel: Option<usize>,
    #[serde(default)]
    max_tokens: Option<usize>,
    #[serde(default)]
    include: Option<String>,
}

/// `XPlanner` v2 Axum 라우터를 생성한다.
pub fn build_router(service: AppService) -> Router {
    let state = ApiState {
        service,
        thumb_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_THUMB_JOBS)),
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v2/health", get(healthz))
        .route("/api/v2/system/info", get(system_info))
        .route("/api/v2/meta/capabilities", get(get_meta_capabilities))
        // 인증 · 회원가입 · 1줄 복구 키
        .route("/api/v2/auth/status", get(auth_status))
        .route("/api/v2/auth/setup", post(auth_setup))
        .route("/api/v2/auth/signup", post(auth_signup))
        .route("/api/v2/auth/login", post(auth_login))
        .route("/api/v2/auth/refresh", post(auth_refresh))
        .route("/api/v2/auth/logout", post(auth_logout))
        .route("/api/v2/auth/recover", post(auth_recover))
        .route(
            "/api/v2/auth/me",
            get(auth_me).patch(routes_access::patch_me),
        )
        // 워크스페이스 · 플랜 부트스트랩
        .route(
            "/api/v2/workspaces",
            get(list_workspaces).post(routes_org::create_workspace),
        )
        .route(
            "/api/v2/workspaces/{workspace_id}/bootstrap",
            get(workspace_bootstrap),
        )
        .route("/api/v2/workspaces/{workspace_id}/plans", post(create_plan))
        // Schedule Core Read · 원자적 MutationBatch · 증분 Changes Pull
        .route("/api/v2/plans/{plan_id}/core", get(get_plan_core))
        .route("/api/v2/plans/{plan_id}/mutations", post(apply_mutations))
        .route("/api/v2/plans/{plan_id}/changes", get(get_plan_changes))
        .route("/api/v2/plans/{plan_id}/resolve", get(resolve_plan_key))
        .route("/api/v2/plans/{plan_id}/brief", get(get_plan_brief))
        .merge(attachments::attachment_routes(
            state.service.config().storage.max_file_size_mb,
        ))
        .merge(routes_access::access_routes())
        .merge(routes_domains::domain_routes())
        .merge(routes_notifications::notification_routes())
        .merge(routes_org::org_routes(
            state.service.config().server.max_request_body_mb,
        ))
        .merge(routes_work::work_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            pat_scope_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            client_ip_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors_middleware,
        ))
        .with_state(state)
}

async fn healthz(State(state): State<ApiState>) -> (StatusCode, Json<HealthResponse>) {
    let db_ok = state.service.storage().ping().is_ok();
    let status_code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status_code,
        Json(HealthResponse {
            status: if db_ok { "ok" } else { "degraded" },
            db_driver: state.service.storage().driver_name(),
            storage_provider: state.service.blob_store().provider().as_str(),
        }),
    )
}

async fn system_info(State(state): State<ApiState>) -> Json<SystemInfoResponse> {
    Json(SystemInfoResponse {
        service: "xplanner-api",
        version: env!("CARGO_PKG_VERSION"),
        db_driver: state.service.storage().driver_name(),
        storage_provider: state.service.blob_store().provider().as_str(),
        conflict_policy: format!("{:?}", state.service.config().sync.conflict_policy),
        embeds_frontend_dist: false,
    })
}

async fn auth_status(State(state): State<ApiState>) -> Result<Json<AuthStatus>, ApiError> {
    Ok(Json(state.service.auth_status()?))
}

async fn auth_setup(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SetupRequest>,
) -> Result<(StatusCode, Json<AuthCreatedResult>), ApiError> {
    let resolved_locale = req.locale.as_deref().or_else(|| {
        locale_from_accept_language(
            headers
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
        )
    });
    let res = state.service.setup_initial_owner_with_locale(
        SetupOwnerInput {
            email: req.email,
            password: req.password,
            display_name: req.display_name,
            workspace_name: req.workspace_name,
            device_label: req.device_label,
            ip_address: extract_client_ip(&headers),
        },
        resolved_locale,
    )?;
    Ok((StatusCode::CREATED, Json(res)))
}

async fn auth_signup(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SignupRequest>,
) -> Result<(StatusCode, Json<AuthCreatedResult>), ApiError> {
    let resolved_locale = req.locale.as_deref().or_else(|| {
        locale_from_accept_language(
            headers
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
        )
    });
    let res = state.service.signup_with_locale(
        SignupInput {
            email: req.email,
            password: req.password,
            display_name: req.display_name,
            invite_token: req.invite_token,
            device_label: req.device_label,
            ip_address: extract_client_ip(&headers),
        },
        resolved_locale,
    )?;
    Ok((StatusCode::CREATED, Json(res)))
}

async fn auth_login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthLoginResult>, ApiError> {
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state
        .service
        .check_rate_limit("auth.login", &client_key, 20, 60)?;
    let res = state.service.login(LoginInput {
        email: req.email,
        password: req.password,
        device_label: req.device_label,
        ip_address: ip,
    })?;
    Ok(Json(res))
}

async fn auth_refresh(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<AuthLoginResult>, ApiError> {
    let res = state.service.refresh_session(
        &req.refresh_token,
        req.device_label,
        extract_client_ip(&headers),
    )?;
    Ok(Json(res))
}

async fn auth_logout(
    State(state): State<ApiState>,
    headers: HeaderMap,
    req: Option<Json<LogoutRequest>>,
) -> Result<Json<LogoutResponse>, ApiError> {
    if let Some(rt) = req.and_then(|Json(r)| r.refresh_token) {
        if !rt.trim().is_empty() {
            let revoked = state.service.logout(&rt)?;
            return Ok(Json(LogoutResponse { revoked }));
        }
    }
    if let Some(raw_token) = extract_bearer_token(&headers) {
        let revoked = state.service.logout_pat_token(raw_token)?;
        return Ok(Json(LogoutResponse { revoked }));
    }
    Ok(Json(LogoutResponse { revoked: false }))
}

async fn auth_recover(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<RecoverRequest>,
) -> Result<Json<PasswordRecoveryResult>, ApiError> {
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state
        .service
        .check_rate_limit("auth.recover", &client_key, 10, 60)?;
    let res = state.service.recover_password(RecoverPasswordInput {
        email: req.email,
        recovery_key: req.recovery_key,
        new_password: req.new_password,
        ip_address: ip,
    })?;
    Ok(Json(res))
}

async fn auth_me(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<UserProfile>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(user))
}

async fn list_workspaces(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Vec<WorkspaceSummary>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_workspaces(&user.id)?))
}

async fn workspace_bootstrap(
    State(state): State<ApiState>,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceBootstrapResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .get_workspace_bootstrap(&workspace_id, &user.id)?,
    ))
}

async fn create_plan(
    State(state): State<ApiState>,
    AxumPath(workspace_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreatePlanRequest>,
) -> Result<(StatusCode, Json<PlanSummary>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let plan = state.service.create_plan(
        &user.id,
        &CreatePlanInput {
            workspace_id,
            name: req.name,
            visibility: req.visibility,
            start_date: req.start_date,
            status_date: req.status_date,
        },
    )?;
    Ok((StatusCode::CREATED, Json(plan)))
}

async fn get_plan_core(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<PlanCoreResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_plan_core(&plan_id, &user.id)?))
}

async fn get_meta_capabilities(
    State(state): State<ApiState>,
    Query(query): Query<CapabilitiesQuery>,
    headers: HeaderMap,
) -> Result<Json<MetaCapabilitiesResponse>, ApiError> {
    let actor = authenticate_actor(&state, &headers)?;
    let ws_id = query.workspace_id_camel.or(query.workspace_id);
    let plan_id = query.plan_id_camel.or(query.plan_id);
    Ok(Json(state.service.get_meta_capabilities(
        &actor,
        ws_id.as_deref(),
        plan_id.as_deref(),
    )?))
}

async fn apply_mutations(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<MutationsQuery>,
    headers: HeaderMap,
    Json(batch): Json<MutationBatch>,
) -> Result<Response, ApiError> {
    let user = authenticate(&state, &headers)?;
    let is_dry_run = query.dry_run_camel.or(query.dry_run).unwrap_or(false);
    if is_dry_run {
        let res = state
            .service
            .dry_run_plan_mutations(&plan_id, &user.id, &batch)?;
        Ok(Json(res).into_response())
    } else {
        let res = state
            .service
            .apply_plan_mutations(&plan_id, &user.id, &batch)?;
        Ok(Json(res).into_response())
    }
}

async fn resolve_plan_key(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<ResolveKeyQuery>,
    headers: HeaderMap,
) -> Result<Json<ResolveKeyResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let expected_type = query.entity_type_camel.or(query.entity_type);
    Ok(Json(state.service.resolve_plan_key(
        &plan_id,
        &user.id,
        &query.key,
        expected_type.as_deref(),
    )?))
}

async fn get_plan_brief(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<PlanBriefQuery>,
    headers: HeaderMap,
) -> Result<Json<PlanBriefResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let max_tokens = query.max_tokens_camel.or(query.max_tokens);
    Ok(Json(state.service.get_plan_brief(
        &plan_id,
        &user.id,
        max_tokens,
        query.include.as_deref(),
    )?))
}

async fn get_plan_changes(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(query): Query<ChangesQuery>,
    headers: HeaderMap,
) -> Result<Json<PlanChangesResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let since_seq = query.since_seq_camel.or(query.since_seq).unwrap_or(0);
    Ok(Json(
        state
            .service
            .get_plan_changes(&plan_id, &user.id, since_seq)?,
    ))
}

/// Internal header carrying the client IP resolved by `client_ip_middleware`.
/// The middleware drops any inbound copy, so handlers can trust it.
const CLIENT_IP_HEADER: &str = "x-xplanflow-client-ip";

/// Resolves the rate-limit and audit client IP.
///
/// `trusted_proxy_hops == 0` ignores client-supplied forwarding headers entirely. Otherwise the
/// Nth `X-Forwarded-For` entry from the right is used, because entries left of the proxies we run
/// are written by the client and can be anything.
fn resolve_client_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted_proxy_hops: usize,
) -> Option<String> {
    if trusted_proxy_hops > 0 {
        let hops: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(ip) = hops
            .len()
            .checked_sub(trusted_proxy_hops)
            .and_then(|i| hops.get(i))
        {
            return Some((*ip).to_string());
        }
    }
    peer.map(|addr| addr.ip().to_string())
}

async fn client_ip_middleware(
    State(state): State<ApiState>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let ip = resolve_client_ip(
        req.headers(),
        peer,
        state.service.config().server.trusted_proxy_hops,
    );
    let headers = req.headers_mut();
    headers.remove(CLIENT_IP_HEADER);
    if let Some(value) = ip.and_then(|ip| HeaderValue::from_str(&ip).ok()) {
        headers.insert(CLIENT_IP_HEADER, value);
    }
    next.run(req).await
}

pub(crate) fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    headers
        .get(CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub(crate) fn authenticate_actor(
    state: &ApiState,
    headers: &HeaderMap,
) -> Result<AuthenticatedActor, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError(ServiceError::Unauthorized(
                "Authorization Bearer 헤더가 필요합니다".to_string(),
            ))
        })?;
    let token = raw.strip_prefix("Bearer ").map(str::trim).ok_or_else(|| {
        ApiError(ServiceError::Unauthorized(
            "Bearer 토큰 형식이 아닙니다".to_string(),
        ))
    })?;
    if token.is_empty() {
        return Err(ApiError(ServiceError::Unauthorized(
            "액세스 토큰이 비어 있습니다".to_string(),
        )));
    }
    Ok(state.service.authenticate_bearer(token)?)
}

pub(crate) fn authenticate_optional(
    state: &ApiState,
    headers: &HeaderMap,
) -> Option<AuthenticatedActor> {
    extract_bearer_token(headers).and_then(|t| state.service.authenticate_bearer(t).ok())
}

pub(crate) fn authenticate(state: &ApiState, headers: &HeaderMap) -> Result<UserProfile, ApiError> {
    Ok(authenticate_actor(state, headers)?.user)
}

fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == "http://localhost"
        || lower == "http://127.0.0.1"
        || lower == "tauri://localhost"
        || lower == "http://tauri.localhost"
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://[::1]:")
}

fn is_origin_allowed(origin: &str, allowed_origins: &[String], bind_host: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    if allowed_origins
        .iter()
        .any(|o| o.trim() == "*" || o.trim().eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    let loopback_binding = matches!(
        bind_host.trim().to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    );
    let allows_local = allowed_origins.is_empty()
        || loopback_binding
        || allowed_origins.iter().any(|o| is_loopback_origin(o));
    allows_local && is_loopback_origin(trimmed)
}

fn apply_cors_headers(headers: &mut HeaderMap, origin: &str, is_preflight: bool) {
    if let Ok(origin_val) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin_val);
    }
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Content-Disposition, X-Request-Id"),
    );
    if is_preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, X-Reauth-Token"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("86400"),
        );
    }
}

async fn cors_middleware(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let server_cfg = &state.service.config().server;
    let allowed_origin = origin
        .as_deref()
        .filter(|o| is_origin_allowed(o, &server_cfg.allowed_origins, &server_cfg.host))
        .map(str::to_string);

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(ref ok_origin) = allowed_origin {
            apply_cors_headers(resp.headers_mut(), ok_origin, true);
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if let Some(ref ok_origin) = allowed_origin {
        apply_cors_headers(resp.headers_mut(), ok_origin, false);
    }
    resp
}

fn required_pat_scope(method: &Method, path: &str) -> &'static str {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return "read";
    }
    if path.starts_with("/api/v2/shares/public/") && path.ends_with("/open") {
        return "read";
    }
    let is_admin_path = path.starts_with("/api/v2/auth/pats")
        || path.starts_with("/api/v2/auth/account")
        || path.starts_with("/api/v2/auth/password")
        || path.starts_with("/api/v2/auth/recovery-key")
        || path.starts_with("/api/v2/auth/sessions")
        || path.contains("/break-glass")
        || path.contains("/transfer-ownership")
        || path.ends_with("/trash")
        || path.ends_with("/purge")
        || path.ends_with("/policy")
        || path.contains("/blocklist")
        || path.contains("/shares/bulk-pause")
        || path.contains("/shares/transfer")
        || path.contains("/members/")
        // These mint credentials or grant roles, so a write PAT must not reach them.
        || path == "/api/v2/auth/device/approve"
        || path.ends_with("/invites")
        || (path.starts_with("/api/v2/invites/") && !path.starts_with("/api/v2/invites/token/"))
        || path.ends_with("/invite-link")
        || path.ends_with("/invite-link/rotate")
        || path.contains("/access-requests/");
    if is_admin_path {
        "admin"
    } else {
        "write"
    }
}

fn pat_scopes_satisfy(scopes: &[String], required: &str) -> bool {
    match required {
        "read" => scopes
            .iter()
            .any(|s| matches!(s.as_str(), "read" | "write" | "admin")),
        "write" => scopes
            .iter()
            .any(|s| matches!(s.as_str(), "write" | "admin")),
        "admin" => scopes.iter().any(|s| s == "admin"),
        _ => false,
    }
}

fn extract_pat_token_from_request(req: &Request) -> Option<String> {
    if let Some(token) = extract_bearer_token(req.headers()) {
        if token.starts_with("xp_pat_") {
            return Some(token.to_string());
        }
    }
    if req.uri().path().ends_with("/ws") {
        if let Some(query) = req.uri().query() {
            for pair in query.split('&') {
                if let Some(val) = pair.strip_prefix("token=") {
                    let trimmed = val.trim();
                    if trimmed.starts_with("xp_pat_") {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

async fn pat_scope_middleware(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    if let Some(pat_token) = extract_pat_token_from_request(&req) {
        let actor = match state.service.authenticate_bearer(&pat_token) {
            Ok(a) => a,
            Err(err) => return ApiError(err).into_response(),
        };
        if let Some(ref scopes) = actor.pat_scopes {
            let required = required_pat_scope(req.method(), req.uri().path());
            if !pat_scopes_satisfy(scopes, required) {
                return ApiError(ServiceError::Forbidden(format!(
                    "PAT 토큰에 필요한 권한({required})이 없습니다"
                )))
                .into_response();
            }
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_domain_forbidden_and_gate_hard_lock_to_expected_http_statuses() {
        let forbidden_resp = ApiError(ServiceError::Storage(StorageError::Domain(
            DomainError::Forbidden("plan -> private denied".to_string()),
        )))
        .into_response();
        assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

        let hard_lock_resp = ApiError(ServiceError::Storage(StorageError::Domain(
            DomainError::GateHardLockViolation("gate blocked".to_string()),
        )))
        .into_response();
        assert_eq!(hard_lock_resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn maps_wave1_access_error_variants_to_exact_http_statuses() {
        let gone_resp = ApiError(ServiceError::Gone {
            code: "share_unavailable",
            message: "unavailable".to_string(),
        })
        .into_response();
        assert_eq!(gone_resp.status(), StatusCode::GONE);

        let unauth_resp = ApiError(ServiceError::UnauthorizedCode {
            code: "password_required",
            message: "pw required".to_string(),
        })
        .into_response();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        let rate_resp = ApiError(ServiceError::RateLimited("too many".to_string())).into_response();
        assert_eq!(rate_resp.status(), StatusCode::TOO_MANY_REQUESTS);

        let conflict_resp = ApiError(ServiceError::ConflictWithDetails {
            code: "sole_owner_workspace",
            message: "blocked".to_string(),
            details: serde_json::json!({ "blockingWorkspaceIds": ["ws_1"] }),
        })
        .into_response();
        assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn resolves_client_ip_from_peer_unless_proxy_hops_are_trusted() {
        let peer: Option<SocketAddr> = "192.0.2.10:5555".parse().ok();
        let mut headers = HeaderMap::new();
        assert_eq!(resolve_client_ip(&headers, None, 0), None);
        assert_eq!(
            resolve_client_ip(&headers, peer, 1).as_deref(),
            Some("192.0.2.10")
        );

        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.7"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("6.6.6.6, 203.0.113.42, 10.0.0.1"),
        );
        assert_eq!(
            resolve_client_ip(&headers, peer, 0).as_deref(),
            Some("192.0.2.10")
        );
        assert_eq!(
            resolve_client_ip(&headers, peer, 1).as_deref(),
            Some("10.0.0.1")
        );
        assert_eq!(
            resolve_client_ip(&headers, peer, 2).as_deref(),
            Some("203.0.113.42")
        );
        assert_eq!(
            resolve_client_ip(&headers, peer, 4).as_deref(),
            Some("192.0.2.10")
        );
    }

    #[test]
    fn builds_full_v2_router_with_zero_route_conflicts() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = xplanner_service::AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;
        let _router = build_router(svc);
        Ok(())
    }

    async fn raw_http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<(u16, String, String), Box<dyn std::error::Error>> {
        use std::fmt::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let payload = body.unwrap_or("");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        for (k, v) in extra_headers {
            let _ = write!(req, "{k}: {v}\r\n");
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            let _ = write!(req, "Content-Length: {}\r\n", payload.len());
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((status, head.to_ascii_lowercase(), body_part.to_string()))
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "live HTTP integration test verifies CORS, dual sinceSeq, PUT batches, PAT scopes, and visibility"
    )]
    async fn live_router_enforces_cors_dual_changes_query_put_batches_pat_scopes_and_visibility(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = xplanner_service::AppConfig::default();
        cfg.server.host = "127.0.0.1".to_string();
        cfg.server.allowed_origins = vec!["http://127.0.0.1:4193".to_string()];
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let bearer = format!("Bearer {}", owner.tokens.access_token);
        let readonly_pat = svc.create_pat(
            &svc.authenticate_bearer(&owner.tokens.access_token)?,
            &xplanner_domain::CreatePatInput {
                name: "readonly".to_string(),
                scopes: Some(vec!["read".to_string()]),
                expires_in_days: Some(30),
            },
            None,
        )?;
        let write_pat = svc.create_pat(
            &svc.authenticate_bearer(&owner.tokens.access_token)?,
            &xplanner_domain::CreatePatInput {
                name: "readwrite".to_string(),
                scopes: Some(vec!["read".to_string(), "write".to_string()]),
                expires_in_days: Some(30),
            },
            None,
        )?;
        let res = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &xplanner_domain::CreateResourceInput {
                id: None,
                display_name: "개발자".to_string(),
                team_id: None,
                linked_user_id: None,
                email: None,
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = build_router(svc);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. CORS Preflight + Allowed Origin + Exposed Content-Disposition + Evil Origin Blocked
        let (st, hdrs, _) = raw_http_request(
            addr,
            "OPTIONS",
            "/api/v2/auth/setup",
            &[
                ("Origin", "http://127.0.0.1:4193"),
                ("Access-Control-Request-Method", "POST"),
                (
                    "Access-Control-Request-Headers",
                    "Authorization, Content-Type",
                ),
            ],
            None,
        )
        .await?;
        assert_eq!(st, 204);
        assert!(hdrs.contains("access-control-allow-origin: http://127.0.0.1:4193"));
        assert!(hdrs.contains("content-disposition"));

        let (st_evil, hdrs_evil, _) = raw_http_request(
            addr,
            "OPTIONS",
            "/api/v2/auth/setup",
            &[("Origin", "https://evil.example.com")],
            None,
        )
        .await?;
        assert_eq!(st_evil, 204);
        assert!(!hdrs_evil.contains("access-control-allow-origin"));

        // 2. Create Private Plan via HTTP (visibility preserved!)
        let create_body = r#"{"name":"비공개 HTTP 플랜","visibility":"private","startDate":"2026-01-01","statusDate":"2026-01-05"}"#;
        let (st_plan, hdrs_plan, body_plan) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/workspaces/{ws_id}/plans"),
            &[
                ("Authorization", &bearer),
                ("Origin", "http://127.0.0.1:4193"),
            ],
            Some(create_body),
        )
        .await?;
        assert_eq!(st_plan, 201, "create plan failed: {body_plan}");
        assert!(hdrs_plan.contains("access-control-allow-origin: http://127.0.0.1:4193"));
        let created_plan: serde_json::Value = serde_json::from_str(&body_plan)?;
        assert_eq!(created_plan["visibility"], "private");
        let plan_id = created_plan["id"].as_str().ok_or("plan id missing")?;

        // 3. Dual ?sinceSeq=0&since_seq=0 succeeds with 200 OK
        let (st_chg, _, body_chg) = raw_http_request(
            addr,
            "GET",
            &format!("/api/v2/plans/{plan_id}/changes?sinceSeq=0&since_seq=0"),
            &[("Authorization", &bearer)],
            None,
        )
        .await?;
        assert_eq!(st_chg, 200, "dual sinceSeq query failed: {body_chg}");

        // 4. All 4 Batch PUT Routes work (200 OK)
        let (st_stk, _, body_stk) = raw_http_request(
            addr,
            "PUT",
            &format!("/api/v2/plans/{plan_id}/stakeholders"),
            &[("Authorization", &bearer)],
            Some(r#"{"stakeholders":[{"name":"고객 PM","org":"클라이언트","role":"PM"}]}"#),
        )
        .await?;
        assert_eq!(st_stk, 200, "PUT stakeholders failed: {body_stk}");

        let asg_body = format!(
            r#"{{"assignments":[{{"resourceId":"{}","projectRole":"개발","startDate":"2026-01-01","endDate":"2026-03-31","plannedMM":2.5}}]}}"#,
            res.id
        );
        let (st_asg, _, body_asg) = raw_http_request(
            addr,
            "PUT",
            &format!("/api/v2/plans/{plan_id}/resource-assignments"),
            &[("Authorization", &bearer)],
            Some(&asg_body),
        )
        .await?;
        assert_eq!(st_asg, 200, "PUT resource-assignments failed: {body_asg}");

        let (st_ca, _, body_ca) = raw_http_request(
            addr,
            "PUT",
            &format!("/api/v2/plans/{plan_id}/finance/cost-actuals"),
            &[("Authorization", &bearer)],
            Some(r#"{"items":[{"periodStart":"2026-01-01","periodEnd":"2026-01-31","amount":1500000,"note":"1월"}]}"#),
        )
        .await?;
        assert_eq!(st_ca, 200, "PUT cost-actuals failed: {body_ca}");

        let (st_sol, _, body_sol) = raw_http_request(
            addr,
            "PUT",
            &format!("/api/v2/plans/{plan_id}/finance/solutions"),
            &[("Authorization", &bearer)],
            Some(r#"{"items":[{"name":"Cloud DB","vendor":"AWS","unitCost":200000}]}"#),
        )
        .await?;
        assert_eq!(st_sol, 200, "PUT solutions failed: {body_sol}");

        // 5. PAT Scopes Strictly Enforced
        let readonly_hdr = format!("Bearer {}", readonly_pat.token);
        let write_hdr = format!("Bearer {}", write_pat.token);
        let (st_ro_get, _, _) = raw_http_request(
            addr,
            "GET",
            "/api/v2/workspaces",
            &[("Authorization", &readonly_hdr)],
            None,
        )
        .await?;
        assert_eq!(st_ro_get, 200);
        let (st_readonly_post, _, _) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/workspaces/{ws_id}/plans"),
            &[("Authorization", &readonly_hdr)],
            Some(create_body),
        )
        .await?;
        assert_eq!(
            st_readonly_post, 403,
            "read-only PAT MUST be blocked on POST"
        );

        let (st_write_post, _, _) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/workspaces/{ws_id}/plans"),
            &[("Authorization", &write_hdr)],
            Some(create_body),
        )
        .await?;
        assert_eq!(
            st_write_post, 201,
            "read+write PAT should allow normal POST"
        );

        let (st_write_admin, _, _) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/workspaces/{ws_id}/trash"),
            &[("Authorization", &write_hdr)],
            Some("{}"),
        )
        .await?;
        assert_eq!(
            st_write_admin, 403,
            "read+write PAT without admin scope MUST be blocked on /trash"
        );

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "live HTTP E2E test verifies BL-CLI-010/012/013 endpoints and CEGIS invariants over real TCP"
    )]
    async fn live_router_cli_v030_extensions_end_to_end() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = tempfile::tempdir()?;
        let mut cfg = xplanner_service::AppConfig::default();
        cfg.server.host = "127.0.0.1".to_string();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "API 확장 플랜".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-10".to_string(),
            },
        )?;
        let owner_jwt = format!("Bearer {}", owner.tokens.access_token);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = build_router(svc);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. Device Auth CLI init -> approve -> poll -> GET /auth/pats?clientType=cli
        let (st_init, _, body_init) = raw_http_request(
            addr,
            "POST",
            "/api/v2/auth/device/init",
            &[],
            Some(
                r#"{"clientType":"cli","deviceName":"Dev-Mac","requestedScopes":["read","write"]}"#,
            ),
        )
        .await?;
        assert_eq!(st_init, 201, "device init failed: {body_init}");
        let init_json: serde_json::Value = serde_json::from_str(&body_init)?;
        assert_eq!(init_json["clientType"], "cli");
        assert!(init_json["verifyPath"]
            .as_str()
            .is_some_and(|p| p.contains("client=cli")));

        let approve_body = serde_json::json!({
            "connectToken": init_json["connectToken"],
            "numericCode": init_json["numericCode"]
        })
        .to_string();
        let (st_app, _, body_app) = raw_http_request(
            addr,
            "POST",
            "/api/v2/auth/device/approve",
            &[("Authorization", &owner_jwt)],
            Some(&approve_body),
        )
        .await?;
        assert_eq!(st_app, 200, "device approve failed: {body_app}");

        let poll_body =
            serde_json::json!({ "connectToken": init_json["connectToken"] }).to_string();
        let (st_poll, _, body_poll) = raw_http_request(
            addr,
            "POST",
            "/api/v2/auth/device/poll",
            &[],
            Some(&poll_body),
        )
        .await?;
        assert_eq!(st_poll, 200, "device poll failed: {body_poll}");
        let poll_json: serde_json::Value = serde_json::from_str(&body_poll)?;
        let cli_pat = poll_json["patToken"].as_str().ok_or("patToken missing")?;
        let cli_auth = format!("Bearer {cli_pat}");

        let (st_pats, _, body_pats) = raw_http_request(
            addr,
            "GET",
            "/api/v2/auth/pats?clientType=cli",
            &[("Authorization", &owner_jwt)],
            None,
        )
        .await?;
        assert_eq!(st_pats, 200, "list pats failed: {body_pats}");
        let pats_json: serde_json::Value = serde_json::from_str(&body_pats)?;
        assert_eq!(pats_json.as_array().map(Vec::len), Some(1));
        assert_eq!(pats_json[0]["clientType"], "cli");
        assert_eq!(pats_json[0]["deviceName"], "Dev-Mac");

        // 2. GET /api/v2/meta/capabilities (CLI PAT: read+write -> canManageMembers=false)
        let (st_caps, _, body_caps) = raw_http_request(
            addr,
            "GET",
            &format!(
                "/api/v2/meta/capabilities?workspaceId={ws_id}&planId={}",
                plan.id
            ),
            &[("Authorization", &cli_auth)],
            None,
        )
        .await?;
        assert_eq!(st_caps, 200, "capabilities failed: {body_caps}");
        let caps_json: serde_json::Value = serde_json::from_str(&body_caps)?;
        assert_eq!(caps_json["embedsFrontendDist"], false);
        assert_eq!(caps_json["actor"]["clientType"], "cli");
        assert_eq!(caps_json["plan"]["capabilities"]["canWriteSchedule"], true);
        assert_eq!(caps_json["plan"]["capabilities"]["canManageMembers"], false);

        // 3. POST /api/v2/plans/{id}/mutations?dryRun=true
        let dry_body = r#"{"txId":"tx-http-dry","baseSeq":0,"commands":[{"op":"wbs_task_create","task_id":"t1","parent_id":null,"rank":"a0","name":"작업1","duration":3,"custom_code":"WBS-API-01"}]}"#;
        let (st_dry, _, body_dry) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/plans/{}/mutations?dryRun=true", plan.id),
            &[("Authorization", &cli_auth)],
            Some(dry_body),
        )
        .await?;
        assert_eq!(st_dry, 200, "dryRun failed: {body_dry}");
        let dry_json: serde_json::Value = serde_json::from_str(&body_dry)?;
        assert_eq!(dry_json["dryRun"], true);
        assert_eq!(dry_json["expectedNextSeq"], 1);
        assert_eq!(dry_json["wouldCreate"], 1);

        // 실제 반영 후 resolve & brief 확인
        let (st_apply, _, body_apply) = raw_http_request(
            addr,
            "POST",
            &format!("/api/v2/plans/{}/mutations", plan.id),
            &[("Authorization", &cli_auth)],
            Some(dry_body),
        )
        .await?;
        assert_eq!(st_apply, 200, "apply failed: {body_apply}");

        // 4. GET /api/v2/plans/{id}/resolve
        let (st_res_ok, _, body_res_ok) = raw_http_request(
            addr,
            "GET",
            &format!("/api/v2/plans/{}/resolve?key=WBS-API-01", plan.id),
            &[("Authorization", &cli_auth)],
            None,
        )
        .await?;
        assert_eq!(st_res_ok, 200, "resolve failed: {body_res_ok}");
        let res_json: serde_json::Value = serde_json::from_str(&body_res_ok)?;
        assert_eq!(res_json["entityId"], "t1");
        assert_eq!(res_json["humanKey"], "WBS-API-01");

        let (st_res_bad, _, body_res_bad) = raw_http_request(
            addr,
            "GET",
            &format!("/api/v2/plans/{}/resolve?key=TASK-012", plan.id),
            &[("Authorization", &cli_auth)],
            None,
        )
        .await?;
        assert_eq!(st_res_bad, 400, "malformed key must be 400: {body_res_bad}");
        let bad_json: serde_json::Value = serde_json::from_str(&body_res_bad)?;
        assert_eq!(bad_json["code"], "validation_failed");

        // 5. GET /api/v2/plans/{id}/brief
        let (st_brief, _, body_brief) = raw_http_request(
            addr,
            "GET",
            &format!(
                "/api/v2/plans/{}/brief?maxTokens=4000&include=wbs,tasks,risks,gates,weekly",
                plan.id
            ),
            &[("Authorization", &cli_auth)],
            None,
        )
        .await?;
        assert_eq!(st_brief, 200, "brief failed: {body_brief}");
        let brief_json: serde_json::Value = serde_json::from_str(&body_brief)?;
        assert_eq!(brief_json["plan"]["currentSeq"], 1);
        assert!(brief_json.get("financialSummary").is_some());

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "HTTP regression test for DEF-31 contributor PATCH on resource-linked execution task"
    )]
    async fn def31_contributor_http_patch_resource_linked_execution_task(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = xplanner_service::AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner-http-def31@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let contrib = svc.signup(xplanner_service::SignupInput {
            email: "contrib-http-def31@corp.kr".to_string(),
            password: "contrib-password-123".to_string(),
            display_name: "기여자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;

        let plan = svc.create_plan(
            &owner.user.id,
            &xplanner_service::CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "DEF-31 HTTP 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;
        let invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &xplanner_domain::CreateInvitesInput {
                invites: vec![xplanner_domain::CreateInviteItem {
                    email: "contrib-http-def31@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "contributor".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: false,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&contrib.user.id, &invs[0].token, None)?;
        let contrib_res = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &xplanner_domain::CreateResourceInput {
                id: None,
                display_name: "기여자 리소스".to_string(),
                team_id: None,
                linked_user_id: Some(contrib.user.id.clone()),
                email: Some("contrib-http-def31@corp.kr".to_string()),
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        let assigned_task = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &xplanner_domain::CreateExecutionTaskInput {
                title: "배정 작업".to_string(),
                status: Some("notStarted".to_string()),
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        let unassigned_task = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &xplanner_domain::CreateExecutionTaskInput {
                title: "미배정 작업".to_string(),
                status: Some("notStarted".to_string()),
                priority: None,
                bucket_id: None,
                rank: "a1".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        svc.put_entity_assignees(
            &plan.id,
            &owner.user.id,
            &xplanner_domain::PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: assigned_task.id.clone(),
                assignees: vec![contrib_res.id.clone()],
            },
        )?;

        let owner_auth = format!("Bearer {}", owner.tokens.access_token);
        let contrib_auth = format!("Bearer {}", contrib.tokens.access_token);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = build_router(svc);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // 1. Contributor PATCH on resource-linked execution task -> 200 OK
        let (st_ok, _, body_ok) = raw_http_request(
            addr,
            "PATCH",
            &format!(
                "/api/v2/plans/{}/execution-tasks/{}",
                plan.id, assigned_task.id
            ),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"title":"기여자 수정 완료","status":"inProgress"}"#),
        )
        .await?;
        assert_eq!(
            st_ok, 200,
            "contributor PATCH assigned task failed: {body_ok}"
        );
        let ok_json: serde_json::Value = serde_json::from_str(&body_ok)?;
        assert_eq!(ok_json["title"], "기여자 수정 완료");
        assert_eq!(ok_json["status"], "inProgress");

        // 2. Contributor POST/PATCH QA gate on resource-linked task -> 201 / 200
        let (st_gate_create, _, body_gate_create) = raw_http_request(
            addr,
            "POST",
            &format!(
                "/api/v2/plans/{}/execution-tasks/{}/gates",
                plan.id, assigned_task.id
            ),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"gateType":"qa","title":"검증 게이트","rank":"a0"}"#),
        )
        .await?;
        assert_eq!(
            st_gate_create, 201,
            "contributor POST gate failed: {body_gate_create}"
        );
        let gate_json: serde_json::Value = serde_json::from_str(&body_gate_create)?;
        let gate_id = gate_json["id"].as_str().ok_or("gate id missing")?;

        let (st_gate_ready, _, body_gate_ready) = raw_http_request(
            addr,
            "PATCH",
            &format!("/api/v2/plans/{}/gates/{gate_id}", plan.id),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"status":"ready"}"#),
        )
        .await?;
        assert_eq!(
            st_gate_ready, 200,
            "contributor PATCH gate ready failed: {body_gate_ready}"
        );
        let (st_gate_patch, _, body_gate_patch) = raw_http_request(
            addr,
            "PATCH",
            &format!("/api/v2/plans/{}/gates/{gate_id}", plan.id),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"status":"passed"}"#),
        )
        .await?;
        assert_eq!(
            st_gate_patch, 200,
            "contributor PATCH gate passed failed: {body_gate_patch}"
        );

        // 3. Contributor PATCH on unassigned task -> 403 Forbidden
        let (st_forbid, _, body_forbid) = raw_http_request(
            addr,
            "PATCH",
            &format!(
                "/api/v2/plans/{}/execution-tasks/{}",
                plan.id, unassigned_task.id
            ),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"title":"권한 없는 수정"}"#),
        )
        .await?;
        assert_eq!(
            st_forbid, 403,
            "unassigned task must return 403: {body_forbid}"
        );

        // 4. Delete linked resource, then Contributor PATCH -> 403 Forbidden
        let (st_del, _, body_del) = raw_http_request(
            addr,
            "DELETE",
            &format!("/api/v2/resources/{}", contrib_res.id),
            &[("Authorization", &owner_auth)],
            None,
        )
        .await?;
        assert_eq!(st_del, 200, "delete resource failed: {body_del}");

        let (st_after_del, _, body_after_del) = raw_http_request(
            addr,
            "PATCH",
            &format!(
                "/api/v2/plans/{}/execution-tasks/{}",
                plan.id, assigned_task.id
            ),
            &[("Authorization", &contrib_auth)],
            Some(r#"{"title":"삭제 리소스 수정 시도"}"#),
        )
        .await?;
        assert_eq!(
            st_after_del, 403,
            "deleted linked resource must return 403: {body_after_del}"
        );

        server_task.abort();
        Ok(())
    }
}
