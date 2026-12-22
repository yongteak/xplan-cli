//! 개인 알림 수신함 HTTP 라우트 (`/api/v2/notifications*`, `BL-NOTIF-001`).

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use xplanner_domain::{
    NotificationActionResult, NotificationCategory, NotificationListQuery,
    NotificationListResponse, NotificationPreferencesResponse, NotificationReadAllInput,
    NotificationReadAllResult, PutNotificationPreferencesInput,
};
use xplanner_service::ServiceError;

use crate::{authenticate, ApiError, ApiState};

pub(crate) fn notification_routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v2/notifications", get(list_notifications))
        .route(
            "/api/v2/notifications/preferences",
            get(get_notification_preferences).put(put_notification_preferences),
        )
        .route(
            "/api/v2/notifications/read-all",
            post(read_all_notifications),
        )
        .route("/api/v2/notifications/{id}/read", post(read_notification))
        .route(
            "/api/v2/notifications/{id}/archive",
            post(archive_notification),
        )
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListNotificationsQueryParams {
    category: Option<String>,
    unread_only: Option<bool>,
    workspace_id: Option<String>,
    limit: Option<u32>,
    /// 직전 응답 `nextCursor`, 이 항목보다 오래된 알림만 반환한다.
    before: Option<String>,
}

async fn list_notifications(
    State(state): State<ApiState>,
    Query(params): Query<ListNotificationsQueryParams>,
    headers: HeaderMap,
) -> Result<Json<NotificationListResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    // 쉼표로 여러 카테고리를 줄 수 있다 (예: `mention,assignment`), `all` 또는 빈 값은 전체.
    let mut categories = Vec::new();
    for raw in params
        .category
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
    {
        let parsed = NotificationCategory::parse(raw)
            .map_err(|e| ApiError(ServiceError::Validation(e.to_string())))?;
        if !categories.contains(&parsed) {
            categories.push(parsed);
        }
    }
    let query = NotificationListQuery {
        categories,
        unread_only: params.unread_only.unwrap_or(false),
        workspace_id: params
            .workspace_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        limit: params.limit.unwrap_or(30),
        before: params
            .before
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };
    Ok(Json(state.service.list_my_notifications(&user.id, &query)?))
}

async fn get_notification_preferences(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<NotificationPreferencesResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.get_my_notification_preferences(&user.id)?,
    ))
}

async fn put_notification_preferences(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(input): Json<PutNotificationPreferencesInput>,
) -> Result<Json<NotificationPreferencesResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state
            .service
            .put_my_notification_preferences(&user.id, &input)?,
    ))
}

async fn read_notification(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<NotificationActionResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.mark_my_notification_read(&user.id, &id)?,
    ))
}

async fn read_all_notifications(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Option<Json<NotificationReadAllInput>>,
) -> Result<Json<NotificationReadAllResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let input = body.map(|Json(v)| v).unwrap_or_default();
    Ok(Json(
        state
            .service
            .mark_all_my_notifications_read(&user.id, &input)?,
    ))
}

async fn archive_notification(
    State(state): State<ApiState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<NotificationActionResult>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.archive_my_notification(&user.id, &id)?))
}

#[cfg(test)]
mod tests {
    use crate::build_router;
    use serde_json::Value;
    use xplanner_domain::{
        CreateExecutionTaskInput, PutEntityAssigneesInput, UpsertPlanMemberInput,
    };
    use xplanner_service::{AppConfig, AppService, CreatePlanInput, SetupOwnerInput, SignupInput};

    async fn http_req(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> Result<(u16, String), Box<dyn std::error::Error>> {
        use std::fmt::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let payload = body.unwrap_or("");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(tok) = bearer {
            let _ = write!(req, "Authorization: Bearer {tok}\r\n");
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
        Ok((status, body_part.to_string()))
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "HTTP integration test verifies auth, list, cross-user 404 isolation, read, read-all, and archive"
    )]
    async fn notifications_http_routes_enforce_auth_isolation_and_read_lifecycle(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("notif-api.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@api.test".to_string(),
            password: "StrongPassword123!".to_string(),
            display_name: "Owner".to_string(),
            workspace_name: Some("WS".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let member = svc.signup(SignupInput {
            email: "member@api.test".to_string(),
            password: "StrongPassword123!".to_string(),
            display_name: "Member".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id,
                name: "Alpha Plan".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-12-01".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        svc.upsert_plan_member(
            &owner.user.id,
            &plan.id,
            &member.user.id,
            &UpsertPlanMemberInput {
                role: Some("editor".to_string()),
                cap_cost_view: None,
                cap_baseline_approve: None,
                cap_export: None,
                cap_share_create: None,
            },
            None,
        )?;
        let task = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "Ship Notifications".to_string(),
                status: Some("notStarted".to_string()),
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        svc.put_entity_assignees(
            &plan.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: task.id.clone(),
                assignees: vec![member.user.id.clone()],
            },
        )?;

        let app = build_router(svc);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Unauthenticated -> 401
        let (st_unauth, _) = http_req(addr, "GET", "/api/v2/notifications", None, None).await?;
        assert_eq!(st_unauth, 401);

        // 2. Member sees 1 unread notification
        let (st_list, body_list) = http_req(
            addr,
            "GET",
            "/api/v2/notifications?limit=20",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_list, 200);
        let parsed: Value = serde_json::from_str(&body_list)?;
        assert_eq!(parsed["unreadCount"], 1);
        let notif_id = parsed["items"][0]["id"]
            .as_str()
            .ok_or("missing notification id")?
            .to_string();

        // 3. Owner cannot read or archive Member's notification -> 404
        let (st_cross, _) = http_req(
            addr,
            "POST",
            &format!("/api/v2/notifications/{notif_id}/read"),
            Some(&owner.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_cross, 404);

        // 4. Member marks read -> 200, unreadCount == 0
        let (st_read, body_read) = http_req(
            addr,
            "POST",
            &format!("/api/v2/notifications/{notif_id}/read"),
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_read, 200);
        let read_val: Value = serde_json::from_str(&body_read)?;
        assert_eq!(read_val["unreadCount"], 0);

        // 5. Read-all with empty body -> 200, updatedCount == 0
        let (st_all, body_all) = http_req(
            addr,
            "POST",
            "/api/v2/notifications/read-all",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_all, 200);
        let all_val: Value = serde_json::from_str(&body_all)?;
        assert_eq!(all_val["updatedCount"], 0);

        // 6. Archive -> 200, subsequent list returns 0 items
        let (st_arch, _) = http_req(
            addr,
            "POST",
            &format!("/api/v2/notifications/{notif_id}/archive"),
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_arch, 200);

        let (st_after, body_after) = http_req(
            addr,
            "GET",
            "/api/v2/notifications",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_after, 200);
        let after_val: Value = serde_json::from_str(&body_after)?;
        assert_eq!(after_val["items"].as_array().map(Vec::len), Some(0));
        assert!(after_val["nextCursor"].is_null());

        // 6-1. 쉼표 구분 다중 카테고리 필터와 잘못된 카테고리(400)
        let (st_multi, _) = http_req(
            addr,
            "GET",
            "/api/v2/notifications?category=mention,assignment",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_multi, 200);
        let (st_bad_cat, _) = http_req(
            addr,
            "GET",
            "/api/v2/notifications?category=nope",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_bad_cat, 400);

        // 7. 잘못된 커서 -> 400
        let (st_bad_cursor, _) = http_req(
            addr,
            "GET",
            "/api/v2/notifications?before=garbage",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_bad_cursor, 400);

        // 8. 수신 설정: 인증 필요, 저장 후 조회, 잘못된 입력은 400
        let (st_pref_unauth, _) =
            http_req(addr, "GET", "/api/v2/notifications/preferences", None, None).await?;
        assert_eq!(st_pref_unauth, 401);
        let (st_put, body_put) = http_req(
            addr,
            "PUT",
            "/api/v2/notifications/preferences",
            Some(&member.tokens.access_token),
            Some(r#"{"items":[{"workspaceId":"*","category":"progress","inAppEnabled":false}]}"#),
        )
        .await?;
        assert_eq!(st_put, 200);
        let put_val: Value = serde_json::from_str(&body_put)?;
        assert_eq!(put_val["items"][0]["inAppEnabled"], false);
        let (st_get, body_get) = http_req(
            addr,
            "GET",
            "/api/v2/notifications/preferences",
            Some(&member.tokens.access_token),
            None,
        )
        .await?;
        assert_eq!(st_get, 200);
        let get_val: Value = serde_json::from_str(&body_get)?;
        assert_eq!(get_val["items"][0]["category"], "progress");
        let (st_empty, _) = http_req(
            addr,
            "PUT",
            "/api/v2/notifications/preferences",
            Some(&member.tokens.access_token),
            Some(r#"{"items":[]}"#),
        )
        .await?;
        assert_eq!(st_empty, 400);

        server.abort();
        Ok(())
    }
}
