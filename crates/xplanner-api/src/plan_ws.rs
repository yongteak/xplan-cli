//! 플랜 실시간 변경 알림 WebSocket (`GET /api/v2/plans/{plan_id}/ws`).
//!
//! 소켓은 같은 자격으로 지금 다시 연결할 수 있는 동안에만 열려 있다(`BL-QA-016`). 이벤트를
//! 보내기 직전과 일정 주기마다 토큰과 플랜 접근 권한을 다시 확인하므로, 로그아웃, PAT 폐기,
//! 멤버 제외뿐 아니라 다른 프로세스(`xplan server admin reset-password`)의 초기화도 반영된다.
//! Access 토큰이 만료되거나 리프레시로 회전해도 닫히며, 클라이언트는 새 토큰으로 다시 연결한다.

use std::time::Duration;

use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::Response;
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;
use xplanner_service::{AppService, ServiceError};
use xplanner_storage::StorageError;

use crate::{ApiError, ApiState};

/// 이벤트가 없는 소켓을 다시 확인하는 주기.
const RECHECK_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Deserialize)]
pub(crate) struct WsTokenQuery {
    token: Option<String>,
}

pub(crate) async fn plan_ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    Query(q): Query<WsTokenQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| q.token.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .ok_or_else(|| {
            ApiError(ServiceError::Unauthorized(
                "WebSocket 연결에는 Bearer 또는 ?token 인증이 필요합니다".to_string(),
            ))
        })?
        .to_string();
    authorize(&state.service, &token, &plan_id)?;

    Ok(ws.on_upgrade(move |socket| handle_plan_ws(socket, state.service, token, plan_id)))
}

fn authorize(service: &AppService, token: &str, plan_id: &str) -> Result<(), ServiceError> {
    let actor = service.authenticate_bearer(token)?;
    service.require_plan_access(plan_id, &actor.user.id)?;
    Ok(())
}

async fn handle_plan_ws(
    mut socket: WebSocket,
    service: AppService,
    token: String,
    plan_id: String,
) {
    let mut events = service.subscribe_plan_events();
    let mut recheck = tokio::time::interval(RECHECK_INTERVAL);
    let failure = loop {
        tokio::select! {
            event = events.recv() => {
                match event {
                    Ok(event) if event.plan_id == plan_id => {
                        if let Err(err) = authorize(&service, &token, &plan_id) {
                            break err;
                        }
                        if let Ok(text) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(text.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return,
                }
            }
            _ = recheck.tick() => {
                if let Err(err) = authorize(&service, &token, &plan_id) {
                    break err;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => {}
                }
            }
        }
    };
    // 상대가 이미 끊었다면 전송 실패는 무시해도 된다.
    let _ = socket
        .send(Message::Close(Some(close_frame(&failure))))
        .await;
}

/// 어느 쪽이든 닫되, 확인 자체가 실패한 경우(1011)를 권한 상실(1008)로 알리지 않는다.
fn close_frame(failure: &ServiceError) -> CloseFrame {
    let lost_access = matches!(
        failure,
        ServiceError::Unauthorized(_)
            | ServiceError::UnauthorizedCode { .. }
            | ServiceError::Forbidden(_)
            | ServiceError::Storage(StorageError::NotFound(_))
    );
    let (code, reason) = if lost_access {
        (close_code::POLICY, "authorization revoked")
    } else {
        (close_code::ERROR, "authorization check failed")
    };
    CloseFrame {
        code,
        reason: reason.into(),
    }
}
