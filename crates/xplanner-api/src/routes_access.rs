//! Wave 1 Groups 01 & 02 HTTP 라우터:
//! - Group 01: 프로필·비밀번호·복구키 회전·세션·T3 재인증·X17 탈퇴·PAT(`xp_pat_`)·6자리 기기 연결
//! - Group 02: 직접 초대·공용 초대 링크·접근 요청·외부 공유·공개 뷰어(`/s/:token`)·멤버 관리·X19 Break-Glass·소유권 이전·감사 로그.

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use xplanner_domain::{
    AcceptInviteResult, AccessRequestRecord, ApproveAccessRequestInput, AuditLogQuery,
    BreakGlassInput, BreakGlassResult, BulkPauseSharesResult, CancelAccountDeletionInput,
    ChangePasswordInput, CreateAccessRequestInput, CreateInvitesInput, CreatePatInput,
    CreatePatResult, CreatePlanShareInput, CreatePlanShareResult, CreatedInviteResult,
    DeleteAccountRequestInput, DeleteAccountRequestResult, DeviceApproveInput, DeviceApproveResult,
    DeviceInitInput, DeviceInitResult, DevicePollInput, DevicePollResult, InviteLinkPreview,
    InviteTokenPreview, MemberImpactSummary, PatSummary, PatchInviteInput, PatchPlanShareInput,
    PatchProfileInput, PatchWorkspaceMemberInput, PlanInviteSummary, PlanMemberRecord,
    PlanShareRecord, PublicShareOpenInput, PublicShareOpenResult, ReauthInput, ReauthResult,
    RejectAccessRequestInput, RotatePlanShareResult, RotateRecoveryKeyInput,
    RotateRecoveryKeyResult, SessionSummary, TransferOwnershipInput, UpsertInviteLinkInput,
    UpsertPlanMemberInput, UserProfile, WorkspaceInviteLinkRecord, WorkspaceMemberRecord,
};
use xplanner_service::access::format_audit_logs_csv;

use crate::{
    authenticate, authenticate_actor, authenticate_optional, extract_client_ip, ApiError, ApiState,
};

const RATE_LIMIT_WINDOW_SECS: u64 = 60;
const RATE_LIMIT_DEVICE_INIT: usize = 30;
const RATE_LIMIT_DEVICE_APPROVE: usize = 20;
const RATE_LIMIT_DEVICE_POLL: usize = 120;
const RATE_LIMIT_PUBLIC_SHARE: usize = 30;
/// Matches the `auth.login` limit so password checks outside login are not a cheaper oracle.
const RATE_LIMIT_PASSWORD_CHECK: usize = 20;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListInvitesQuery {
    plan_id: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ListPatsQuery {
    #[serde(default, rename = "clientType")]
    client_type_camel: Option<String>,
    #[serde(default)]
    client_type: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateInvitesResponse {
    invites: Vec<CreatedInviteResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceInviteLinkPayload {
    workspace_id: String,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_hint: Option<String>,
    default_role: String,
    require_approval: bool,
    allowed_domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_uses: Option<i64>,
    use_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
    link: Option<WorkspaceInviteLinkRecord>,
}

fn build_invite_link_payload(
    workspace_id: &str,
    link: Option<WorkspaceInviteLinkRecord>,
    token: Option<String>,
) -> WorkspaceInviteLinkPayload {
    if let Some(rec) = link {
        WorkspaceInviteLinkPayload {
            workspace_id: rec.workspace_id.clone(),
            enabled: rec.revoked_at.is_none(),
            token,
            token_hint: Some(rec.token_hint.clone()),
            default_role: rec.default_role.clone(),
            require_approval: rec.require_approval,
            allowed_domains: rec.allowed_domains.clone(),
            max_uses: rec.max_uses,
            use_count: rec.use_count,
            updated_at: Some(rec.updated_at.clone()),
            link: Some(rec),
        }
    } else {
        WorkspaceInviteLinkPayload {
            workspace_id: workspace_id.to_string(),
            enabled: false,
            token: None,
            token_hint: None,
            default_role: "viewer".to_string(),
            require_approval: true,
            allowed_domains: Vec::new(),
            max_uses: None,
            use_count: 0,
            updated_at: None,
            link: None,
        }
    }
}

/// Wave 1 Groups 01 & 02 전용 하위 라우터.
pub(crate) fn access_routes() -> Router<ApiState> {
    group01_routes()
        .merge(invite_and_share_routes())
        .merge(member_and_audit_routes())
}

fn group01_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v2/auth/password/change", post(change_password))
        .route(
            "/api/v2/auth/recovery-key/rotate",
            post(rotate_recovery_key),
        )
        .route("/api/v2/auth/sessions", get(list_sessions))
        .route("/api/v2/auth/sessions/{id}", delete(revoke_session))
        .route("/api/v2/auth/reauth", post(reauth))
        .route(
            "/api/v2/auth/account/delete-request",
            post(request_account_deletion),
        )
        .route(
            "/api/v2/auth/account/delete-cancel",
            post(cancel_account_deletion),
        )
        .route("/api/v2/auth/pats", get(list_pats).post(create_pat))
        .route("/api/v2/auth/pats/{id}", delete(revoke_pat))
        .route("/api/v2/auth/device/init", post(device_init))
        .route("/api/v2/auth/device/approve", post(device_approve))
        .route("/api/v2/auth/device/poll", post(device_poll))
}

fn invite_and_share_routes() -> Router<ApiState> {
    Router::new()
        // Group 02: Direct Invites
        .route(
            "/api/v2/workspaces/{ws_id}/invites",
            get(list_workspace_invites).post(create_workspace_invites),
        )
        .route(
            "/api/v2/invites/{id}",
            patch(patch_invite).delete(revoke_invite),
        )
        .route("/api/v2/invites/{id}/resend", post(resend_invite))
        .route("/api/v2/invites/token/{token}", get(preview_invite_token))
        .route(
            "/api/v2/invites/token/{token}/accept",
            post(accept_invite_token),
        )
        .route(
            "/api/v2/invites/token/{token}/decline",
            post(decline_invite_token),
        )
        // Group 02: Public Workspace Invite Links & Access Requests
        .route(
            "/api/v2/workspaces/{ws_id}/invite-link",
            get(get_workspace_invite_link).put(upsert_workspace_invite_link),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/invite-link/rotate",
            post(rotate_workspace_invite_link),
        )
        .route("/api/v2/invite-links/{token}", get(preview_invite_link))
        .route(
            "/api/v2/invite-links/{token}/request",
            post(submit_access_request),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/access-requests",
            get(list_access_requests),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/access-requests/{id}/approve",
            post(approve_access_request),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/access-requests/{id}/reject",
            post(reject_access_request),
        )
        // Group 02: External Shares & Public Viewer
        .route(
            "/api/v2/plans/{plan_id}/shares",
            get(list_plan_shares).post(create_plan_share),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/shares",
            get(list_workspace_shares),
        )
        .route(
            "/api/v2/shares/{id}",
            patch(patch_plan_share).delete(revoke_plan_share),
        )
        .route("/api/v2/shares/{id}/rotate", post(rotate_plan_share))
        .route(
            "/api/v2/workspaces/{ws_id}/shares/bulk-pause",
            post(bulk_pause_workspace_shares),
        )
        .route(
            "/api/v2/shares/public/{token}/open",
            post(open_public_share),
        )
}

fn member_and_audit_routes() -> Router<ApiState> {
    Router::new()
        // Group 02: Member Admin, Break-Glass, Ownership Transfer, Audit Logs
        .route(
            "/api/v2/workspaces/{ws_id}/members",
            get(list_workspace_members),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/members/{user_id}/impact",
            get(get_member_impact),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/members/{user_id}",
            patch(patch_workspace_member).delete(remove_workspace_member),
        )
        .route("/api/v2/workspaces/{ws_id}/leave", post(leave_workspace))
        .route("/api/v2/plans/{plan_id}/members", get(list_plan_members))
        .route(
            "/api/v2/plans/{plan_id}/members/{user_id}",
            put(upsert_plan_member)
                .patch(upsert_plan_member)
                .delete(delete_plan_member),
        )
        .route(
            "/api/v2/plans/{plan_id}/break-glass",
            post(grant_plan_break_glass),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/transfer-ownership",
            post(transfer_workspace_ownership),
        )
        .route(
            "/api/v2/plans/{plan_id}/transfer-ownership",
            post(transfer_plan_ownership),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/audit-logs",
            get(query_audit_logs),
        )
}

// =============================================================================
// Group 01 Handlers
// =============================================================================

pub(crate) async fn patch_me(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<PatchProfileInput>,
) -> Result<Json<UserProfile>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.patch_profile(&user.id, &req)?))
}

async fn change_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordInput>,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate_actor(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.password.change",
        &client_key,
        RATE_LIMIT_PASSWORD_CHECK,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    let revoked =
        state
            .service
            .change_password(&actor.user.id, actor.session_id.as_deref(), &req, ip)?;
    Ok(Json(json!({
        "changed": true,
        "otherSessionsRevoked": revoked > 0,
        "revokedCount": revoked
    })))
}

async fn rotate_recovery_key(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<RotateRecoveryKeyInput>,
) -> Result<Json<RotateRecoveryKeyResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.rotate_recovery_key(&user.id, &req, ip)?))
}

async fn list_sessions(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Vec<SessionSummary>>, ApiError> {
    let actor = authenticate_actor(&state, &headers)?;
    Ok(Json(state.service.list_sessions(
        &actor.user.id,
        actor.session_id.as_deref(),
    )?))
}

async fn revoke_session(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let revoked = state.service.revoke_session(&user.id, &id, ip)?;
    Ok(Json(json!({ "revoked": revoked })))
}

async fn reauth(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<ReauthInput>,
) -> Result<Json<ReauthResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.reauth",
        &client_key,
        RATE_LIMIT_PASSWORD_CHECK,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    Ok(Json(state.service.create_reauth_token(&user.id, &req, ip)?))
}

async fn request_account_deletion(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountRequestInput>,
) -> Result<Json<DeleteAccountRequestResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state.service.request_account_deletion(&user.id, &req, ip)?,
    ))
}

async fn cancel_account_deletion(
    State(state): State<ApiState>,
    headers: HeaderMap,
    req: Option<Json<CancelAccountDeletionInput>>,
) -> Result<Json<Value>, ApiError> {
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.account.delete_cancel",
        &client_key,
        RATE_LIMIT_PASSWORD_CHECK,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    let actor = authenticate_optional(&state, &headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let user = state.service.cancel_account_deletion(
        actor.as_ref().map(|a| a.user.id.as_str()),
        &input,
        ip,
    )?;
    Ok(Json(json!({ "cancelled": true, "user": user })))
}

async fn list_pats(
    State(state): State<ApiState>,
    Query(query): Query<ListPatsQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<PatSummary>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let client_type = query.client_type_camel.or(query.client_type);
    Ok(Json(
        state.service.list_pats(&user.id, client_type.as_deref())?,
    ))
}

async fn create_pat(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<CreatePatInput>,
) -> Result<(StatusCode, Json<CreatePatResult>), ApiError> {
    let actor = authenticate_actor(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let created = state.service.create_pat(&actor, &req, ip)?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn revoke_pat(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let revoked = state.service.revoke_pat(&user.id, &id, ip)?;
    Ok(Json(json!({ "revoked": revoked })))
}

async fn device_init(
    State(state): State<ApiState>,
    headers: HeaderMap,
    req: Option<Json<DeviceInitInput>>,
) -> Result<(StatusCode, Json<DeviceInitResult>), ApiError> {
    let client_key = extract_client_ip(&headers).unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.device.init",
        &client_key,
        RATE_LIMIT_DEVICE_INIT,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    let input = req.map(|Json(v)| v).unwrap_or_default();
    Ok((
        StatusCode::CREATED,
        Json(state.service.device_auth_init(&input)?),
    ))
}

async fn device_approve(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<DeviceApproveInput>,
) -> Result<Json<DeviceApproveResult>, ApiError> {
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.device.approve",
        &client_key,
        RATE_LIMIT_DEVICE_APPROVE,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    let actor = authenticate_actor(&state, &headers)?;
    Ok(Json(state.service.device_auth_approve(&actor, &req, ip)?))
}

async fn device_poll(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<DevicePollInput>,
) -> Result<Json<DevicePollResult>, ApiError> {
    let client_key = extract_client_ip(&headers).unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "auth.device.poll",
        &client_key,
        RATE_LIMIT_DEVICE_POLL,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    Ok(Json(state.service.device_auth_poll(&req)?))
}

// =============================================================================
// Group 02 Handlers: Direct Invites
// =============================================================================

async fn create_workspace_invites(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreateInvitesInput>,
) -> Result<(StatusCode, Json<CreateInvitesResponse>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let invites = state
        .service
        .create_invites_batch(&user.id, &ws_id, &req, ip)?;
    Ok((StatusCode::CREATED, Json(CreateInvitesResponse { invites })))
}

async fn list_workspace_invites(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<ListInvitesQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanInviteSummary>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_workspace_invites(
        &user.id,
        &ws_id,
        query.plan_id.as_deref(),
        query.status.as_deref(),
    )?))
}

async fn patch_invite(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchInviteInput>,
) -> Result<Json<PlanInviteSummary>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.patch_invite(&user.id, &id, &req, ip)?))
}

async fn resend_invite(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<CreatedInviteResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.resend_invite(&user.id, &id, ip)?))
}

async fn revoke_invite(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let revoked = state.service.revoke_invite(&user.id, &id, ip)?;
    Ok(Json(json!({ "revoked": revoked })))
}

async fn preview_invite_token(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
) -> Result<Json<InviteTokenPreview>, ApiError> {
    Ok(Json(state.service.preview_invite_token(&token)?))
}

async fn accept_invite_token(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<AcceptInviteResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state.service.accept_invite_token(&user.id, &token, ip)?,
    ))
}

async fn decline_invite_token(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate_optional(&state, &headers);
    let ip = extract_client_ip(&headers);
    let declined = state.service.decline_invite_token(
        actor.as_ref().map(|a| a.user.id.as_str()),
        &token,
        ip,
    )?;
    Ok(Json(json!({ "declined": declined })))
}

// =============================================================================
// Group 02 Handlers: Public Invite Links & Access Requests
// =============================================================================

async fn get_workspace_invite_link(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceInviteLinkPayload>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let link = state.service.get_workspace_invite_link(&user.id, &ws_id)?;
    Ok(Json(build_invite_link_payload(&ws_id, link, None)))
}

async fn upsert_workspace_invite_link(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<UpsertInviteLinkInput>,
) -> Result<Json<WorkspaceInviteLinkPayload>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let res = state
        .service
        .upsert_workspace_invite_link(&user.id, &ws_id, &req, ip)?;
    Ok(Json(build_invite_link_payload(&ws_id, res.link, res.token)))
}

async fn rotate_workspace_invite_link(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceInviteLinkPayload>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let res = state
        .service
        .rotate_workspace_invite_link(&user.id, &ws_id, ip)?;
    Ok(Json(build_invite_link_payload(&ws_id, res.link, res.token)))
}

async fn preview_invite_link(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
) -> Result<Json<InviteLinkPreview>, ApiError> {
    Ok(Json(state.service.preview_invite_link(&token)?))
}

async fn submit_access_request(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
    req: Option<Json<CreateAccessRequestInput>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let rec = state
        .service
        .submit_access_request(&user.id, &token, &input, ip)?;
    let response_status = if rec.status == "approved" {
        "joined"
    } else {
        "requested"
    };
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": response_status,
            "requestId": rec.id,
            "workspaceId": rec.workspace_id,
            "role": rec.assigned_role,
            "request": rec
        })),
    ))
}

async fn list_access_requests(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccessRequestRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_access_requests(&user.id, &ws_id)?))
}

async fn approve_access_request(
    State(state): State<ApiState>,
    AxumPath((ws_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    req: Option<Json<ApproveAccessRequestInput>>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let rec = state
        .service
        .approve_access_request(&user.id, &ws_id, &id, &input, ip)?;
    Ok(Json(json!({ "approved": true, "request": rec })))
}

async fn reject_access_request(
    State(state): State<ApiState>,
    AxumPath((ws_id, id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    req: Option<Json<RejectAccessRequestInput>>,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    let rec = state
        .service
        .reject_access_request(&user.id, &ws_id, &id, &input, ip)?;
    Ok(Json(json!({
        "rejected": true,
        "cooldownUntil": rec.cooldown_until,
        "request": rec
    })))
}

// =============================================================================
// Group 02 Handlers: External Shares & Public Viewer
// =============================================================================

async fn list_plan_shares(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanShareRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_plan_shares(&user.id, &plan_id)?))
}

async fn create_plan_share(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<CreatePlanShareInput>,
) -> Result<(StatusCode, Json<CreatePlanShareResult>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let created = state
        .service
        .create_plan_share(&user.id, &plan_id, &req, ip)?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_workspace_shares(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanShareRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_workspace_shares(&user.id, &ws_id)?))
}

async fn patch_plan_share(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<PatchPlanShareInput>,
) -> Result<Json<PlanShareRecord>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state.service.patch_plan_share(&user.id, &id, &req, ip)?,
    ))
}

async fn rotate_plan_share(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<RotatePlanShareResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.rotate_plan_share(&user.id, &id, ip)?))
}

async fn revoke_plan_share(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let revoked = state.service.revoke_plan_share(&user.id, &id, ip)?;
    Ok(Json(json!({ "revoked": revoked })))
}

async fn bulk_pause_workspace_shares(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<BulkPauseSharesResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state
            .service
            .bulk_pause_workspace_shares(&user.id, &ws_id, ip)?,
    ))
}

async fn open_public_share(
    State(state): State<ApiState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
    req: Option<Json<PublicShareOpenInput>>,
) -> Result<Json<PublicShareOpenResult>, ApiError> {
    let ip = extract_client_ip(&headers);
    let client_key = ip.clone().unwrap_or_else(|| "unknown".to_string());
    state.service.check_rate_limit(
        "shares.public.open",
        &client_key,
        RATE_LIMIT_PUBLIC_SHARE,
        RATE_LIMIT_WINDOW_SECS,
    )?;
    let actor = authenticate_optional(&state, &headers);
    let input = req.map(|Json(v)| v).unwrap_or_default();
    Ok(Json(state.service.open_public_share(
        &token,
        &input,
        actor.as_ref().map(|a| a.user.id.as_str()),
        ip.as_deref(),
    )?))
}

// =============================================================================
// Group 02 Handlers: Member Admin, Break-Glass, Ownership Transfer, Audit Logs
// =============================================================================

async fn list_workspace_members(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<WorkspaceMemberRecord>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.list_workspace_members(&user.id, &ws_id)?,
    ))
}

async fn get_member_impact(
    State(state): State<ApiState>,
    AxumPath((ws_id, user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<MemberImpactSummary>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .get_member_impact(&actor.id, &ws_id, &user_id)?,
    ))
}

async fn patch_workspace_member(
    State(state): State<ApiState>,
    AxumPath((ws_id, user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<PatchWorkspaceMemberInput>,
) -> Result<Json<WorkspaceMemberRecord>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.patch_workspace_member(
        &actor.id, &ws_id, &user_id, &req, ip,
    )?))
}

async fn remove_workspace_member(
    State(state): State<ApiState>,
    AxumPath((ws_id, user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let removed = state
        .service
        .remove_workspace_member(&actor.id, &ws_id, &user_id, ip)?;
    Ok(Json(json!({ "removed": removed })))
}

async fn leave_workspace(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let left = state.service.leave_workspace(&actor.id, &ws_id, ip)?;
    Ok(Json(json!({ "left": left })))
}

async fn list_plan_members(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<PlanMemberRecord>>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    Ok(Json(state.service.list_plan_members(&actor.id, &plan_id)?))
}

async fn upsert_plan_member(
    State(state): State<ApiState>,
    AxumPath((plan_id, user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
    Json(req): Json<UpsertPlanMemberInput>,
) -> Result<Json<PlanMemberRecord>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(state.service.upsert_plan_member(
        &actor.id, &plan_id, &user_id, &req, ip,
    )?))
}

async fn delete_plan_member(
    State(state): State<ApiState>,
    AxumPath((plan_id, user_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let removed = state
        .service
        .delete_plan_member(&actor.id, &plan_id, &user_id, ip)?;
    Ok(Json(json!({ "removed": removed })))
}

async fn grant_plan_break_glass(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<BreakGlassInput>,
) -> Result<Json<BreakGlassResult>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    Ok(Json(
        state
            .service
            .grant_plan_break_glass(&actor.id, &plan_id, &req, ip)?,
    ))
}

async fn transfer_workspace_ownership(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<TransferOwnershipInput>,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let target = req.target_user_id.clone();
    state
        .service
        .transfer_workspace_ownership(&actor.id, &ws_id, &req, ip)?;
    Ok(Json(json!({
        "transferred": true,
        "newOwnerUserId": target,
        "previousOwnerRole": "admin"
    })))
}

async fn transfer_plan_ownership(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<TransferOwnershipInput>,
) -> Result<Json<Value>, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let ip = extract_client_ip(&headers);
    let target = req.target_user_id.clone();
    state
        .service
        .transfer_plan_ownership(&actor.id, &plan_id, &req, ip)?;
    Ok(Json(json!({
        "transferred": true,
        "newOwnerUserId": target,
        "previousOwnerRole": "admin"
    })))
}

async fn query_audit_logs(
    State(state): State<ApiState>,
    AxumPath(ws_id): AxumPath<String>,
    Query(query): Query<AuditLogQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = authenticate(&state, &headers)?;
    let items = state.service.query_audit_logs(&actor.id, &ws_id, &query)?;
    if query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("csv"))
    {
        let csv = format_audit_logs_csv(&items);
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        resp_headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"audit-logs.csv\""),
        );
        return Ok((StatusCode::OK, resp_headers, csv).into_response());
    }
    Ok(Json(items).into_response())
}
