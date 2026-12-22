use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{DomainError, Sensitivity};

/// 알림 대분류 카테고리 (`0003_notifications.sql` CHECK 제약과 1:1 일치).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationCategory {
    Delay,
    Progress,
    Mention,
    Assignment,
    Gate,
    Invite,
    System,
}

impl NotificationCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delay => "delay",
            Self::Progress => "progress",
            Self::Mention => "mention",
            Self::Assignment => "assignment",
            Self::Gate => "gate",
            Self::Invite => "invite",
            Self::System => "system",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "delay" => Ok(Self::Delay),
            "progress" => Ok(Self::Progress),
            "mention" => Ok(Self::Mention),
            "assignment" => Ok(Self::Assignment),
            "gate" => Ok(Self::Gate),
            "invite" => Ok(Self::Invite),
            "system" => Ok(Self::System),
            other => Err(DomainError::Validation(format!(
                "유효하지 않은 알림 카테고리입니다: {other}"
            ))),
        }
    }
}

/// 수신자별 개인 알림 레코드 (`GET /api/v2/notifications` 응답 항목).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationRecord {
    pub id: String,
    pub recipient_user_id: String,
    pub workspace_id: Option<String>,
    pub plan_id: Option<String>,
    pub plan_name: Option<String>,
    pub category: NotificationCategory,
    pub event_type: String,
    pub actor_user_id: Option<String>,
    pub actor_name: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub payload: Value,
    pub sensitivity: Sensitivity,
    pub read_at: Option<String>,
    pub archived_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// 신규 알림 생성 또는 `dedupe_key` 기준 멱등 UPSERT 입력.
#[derive(Debug, Clone)]
pub struct UpsertNotificationInput {
    pub id: String,
    pub recipient_user_id: String,
    pub workspace_id: Option<String>,
    pub plan_id: Option<String>,
    pub category: NotificationCategory,
    pub event_type: String,
    pub actor_user_id: Option<String>,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub dedupe_key: Option<String>,
    pub payload: Value,
    pub sensitivity: Sensitivity,
}

/// 알림 목록 조회 필터 파라미터.
#[derive(Debug, Clone, Default)]
pub struct NotificationListQuery {
    /// 포함할 카테고리 목록, 비어 있으면 전체 카테고리 (`BL-NOTIF-008` 서버 필터).
    pub categories: Vec<NotificationCategory>,
    pub unread_only: bool,
    pub workspace_id: Option<String>,
    pub limit: u32,
    /// 다음 페이지 커서(직전 응답의 `nextCursor`), 해당 항목보다 오래된 알림만 반환한다 (`BL-NOTIF-008`).
    pub before: Option<String>,
}

/// `GET /api/v2/notifications` 응답 페이로드.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationListResponse {
    pub unread_count: u64,
    pub items: Vec<NotificationRecord>,
    /// 다음 페이지 요청용 불투명 커서, 마지막 페이지이면 `null`.
    pub next_cursor: Option<String>,
}

/// 단건 읽음 또는 보관 처리 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationActionResult {
    pub ok: bool,
    pub unread_count: u64,
}

/// 일괄 읽음 요청 필터.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationReadAllInput {
    pub category: Option<NotificationCategory>,
    pub workspace_id: Option<String>,
}

/// 일괄 읽음 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationReadAllResult {
    pub updated_count: u64,
    pub unread_count: u64,
}

/// 알림 수신 설정 단건 (`notification_preferences` 행, 카테고리 단위).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPreference {
    /// 대상 워크스페이스 ID 또는 전역 기본값 `*` (예: `*`, `01JFA110WS0000000000000001`).
    pub workspace_id: String,
    pub category: NotificationCategory,
    /// 인앱 알림 수신 여부, `false`이면 음소거.
    pub in_app_enabled: bool,
}

/// `GET /api/v2/notifications/preferences` 응답 페이로드 (설정 행이 없으면 수신 상태).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPreferencesResponse {
    pub items: Vec<NotificationPreference>,
}

/// `PUT /api/v2/notifications/preferences` 입력, 지정한 항목만 갱신한다 (최대 64건).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutNotificationPreferencesInput {
    pub items: Vec<NotificationPreference>,
}

/// WBS 작업 패치 전 값 스냅샷, 변경 방향(지연 여부) 판정과 알림 제목에 사용한다.
#[derive(Debug, Clone, PartialEq)]
pub struct WbsTaskNotificationSnapshot {
    pub task_id: String,
    pub name: String,
    pub percent_complete: f64,
    pub duration: i64,
    pub deadline: Option<String>,
    pub constraint_date: Option<String>,
}

/// 알림 보존 기간 정리 기준 시각 (모두 UTC RFC3339, 이 시각보다 오래된 행이 대상).
#[derive(Debug, Clone)]
pub struct NotificationRetentionCutoffs {
    /// 읽음 처리 후 경과 기준 (기본 90일).
    pub read_before: String,
    /// 보관 처리 후 경과 기준 (기본 30일).
    pub archived_before: String,
    /// 미읽음 상태로 갱신 없이 방치된 기준 (기본 365일).
    pub unread_before: String,
    /// 1회 정리 최대 행 수.
    pub batch_limit: u32,
}
