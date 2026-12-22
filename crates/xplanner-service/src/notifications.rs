//! 개인 알림 수신함 (`BL-NOTIF-001`~`010`) 조회, 읽음/보관/설정 처리 및 도메인 이벤트 팬아웃 서비스.
//!
//! 팬아웃 원칙:
//! - 알림 실패는 본 요청을 실패시키지 않는다(`INV-NOTIF-06`), 대신 `tracing::warn!`으로 남긴다.
//! - 한 요청의 알림은 수신자 1회 조회와 단일 트랜잭션 UPSERT로 처리한다.
//! - 값이 실제로 바뀐 경우에만 알림을 만들고, 지연 여부는 이전 값과 비교해 판정한다.
//! - 날짜 기반 중복 병합 키(`dedupe_key`)의 날짜 경계는 UTC이다.

use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{Duration, Utc};
use serde_json::{json, Value};
use uuid::Uuid;
use xplanner_domain::{
    DomainCommand, ExecutionTaskRecord, MutationBatch, NotificationActionResult,
    NotificationCategory, NotificationListQuery, NotificationListResponse, NotificationPreference,
    NotificationPreferencesResponse, NotificationReadAllInput, NotificationReadAllResult,
    NotificationRetentionCutoffs, PatchExecutionTaskInput, PutNotificationPreferencesInput,
    Sensitivity, UpsertNotificationInput, WbsTaskNotificationSnapshot,
};
use xplanner_storage::StorageError;

use crate::{AppService, ServiceError};

/// 수신 설정 1회 요청 최대 항목 수.
const MAX_PREFERENCE_ITEMS: usize = 64;
/// 읽은 알림 보존 일수.
const RETAIN_READ_DAYS: i64 = 90;
/// 보관(숨김)한 알림 보존 일수.
const RETAIN_ARCHIVED_DAYS: i64 = 30;
/// 미읽음으로 방치된 알림 보존 일수.
const RETAIN_UNREAD_DAYS: i64 = 365;
/// 1회 정리 최대 행 수.
const PURGE_BATCH_LIMIT: u32 = 500;
/// 보존 기간 정리 최소 간격(초), 프로세스당 팬아웃 경로에서만 기회적으로 실행한다.
const PURGE_MIN_INTERVAL_SECS: i64 = 3600;

static LAST_PURGE_EPOCH_SECS: AtomicI64 = AtomicI64::new(0);

fn utc_day_stamp(rfc3339_now: &str) -> &str {
    rfc3339_now.get(..10).unwrap_or("unknown-day")
}

/// 알림 수신 대상 범위, 어느 쪽이든 플랜 접근 가능 수신자와의 교집합만 실제 수신한다.
pub(crate) enum Audience {
    /// 플랜 접근 가능한 모든 팀원(행위자 제외).
    AllMembers,
    /// 지정한 사용자만(행위자 제외).
    Users(Vec<String>),
}

/// 한 건의 도메인 이벤트에서 만든 알림 초안.
pub(crate) struct NotificationDraft {
    pub audience: Audience,
    pub category: NotificationCategory,
    pub event_type: &'static str,
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub dedupe_key: Option<String>,
    pub payload: Value,
    pub sensitivity: Sensitivity,
}

/// 패치 `fields`의 문자열 필드 상태.
enum StrPatch {
    /// 키가 없어 변경하지 않음.
    Absent,
    /// 명시적 `null`로 값을 지움.
    Cleared,
    /// 새 값으로 설정.
    Set(String),
}

impl StrPatch {
    fn read(fields: &Value, camel: &str, snake: &str) -> Self {
        match fields.get(camel).or_else(|| fields.get(snake)) {
            None => Self::Absent,
            Some(v) => v
                .as_str()
                .map_or(Self::Cleared, |s| Self::Set(s.to_string())),
        }
    }

    /// 이전 값과 달라지는 변경인지 판정한다.
    fn changes(&self, prev: Option<&str>) -> bool {
        match self {
            Self::Absent => false,
            Self::Cleared => prev.is_some(),
            Self::Set(v) => prev != Some(v.as_str()),
        }
    }

    fn new_value(&self) -> Option<&str> {
        match self {
            Self::Set(v) => Some(v.as_str()),
            Self::Absent | Self::Cleared => None,
        }
    }
}

fn field_f64(fields: &Value, camel: &str, snake: &str) -> Option<f64> {
    fields
        .get(camel)
        .or_else(|| fields.get(snake))
        .and_then(Value::as_f64)
}

/// 날짜 문자열(ISO)이 이전보다 늦춰졌는지(두 값이 모두 있을 때만) 판정한다.
fn is_later(next: Option<&str>, prev: Option<&str>) -> bool {
    matches!((next, prev), (Some(n), Some(p)) if n > p)
}

/// WBS 패치 1건에서 알림 초안(진척, 일정)을 만든다 (`BL-NOTIF-005`).
fn wbs_patch_drafts(
    plan_id: &str,
    task_id: &str,
    fields: &Value,
    prev: &WbsTaskNotificationSnapshot,
    day: &str,
) -> Vec<NotificationDraft> {
    let mut drafts = Vec::new();

    if let Some(pct) = field_f64(fields, "percentComplete", "percent_complete") {
        if (pct - prev.percent_complete).abs() > 1e-6 {
            drafts.push(NotificationDraft {
                audience: Audience::AllMembers,
                category: NotificationCategory::Progress,
                event_type: "wbs.progress_updated",
                entity_type: Some("wbs_task".to_string()),
                entity_id: Some(task_id.to_string()),
                dedupe_key: Some(format!("wbs-progress:{plan_id}:{task_id}:{day}")),
                payload: json!({
                    "title": prev.name,
                    "prevPct": prev.percent_complete,
                    "nextPct": pct,
                }),
                sensitivity: Sensitivity::Normal,
            });
        }
    }

    let next_deadline = StrPatch::read(fields, "deadline", "deadline");
    let next_constraint = StrPatch::read(fields, "constraintDate", "constraint_date");
    let next_duration = field_f64(fields, "duration", "duration");

    let deadline_changed = next_deadline.changes(prev.deadline.as_deref());
    let constraint_changed = next_constraint.changes(prev.constraint_date.as_deref());
    #[expect(
        clippy::cast_precision_loss,
        reason = "영업일 수는 작은 정수라 f64 변환 손실이 없다"
    )]
    let prev_duration = prev.duration as f64;
    let duration_changed = next_duration.is_some_and(|n| (n - prev_duration).abs() > 1e-6);

    if deadline_changed || constraint_changed || duration_changed {
        let delayed = is_later(next_deadline.new_value(), prev.deadline.as_deref())
            || is_later(next_constraint.new_value(), prev.constraint_date.as_deref())
            || next_duration.is_some_and(|n| n > prev_duration + 1e-6);
        drafts.push(NotificationDraft {
            audience: Audience::AllMembers,
            category: if delayed {
                NotificationCategory::Delay
            } else {
                NotificationCategory::Progress
            },
            event_type: if delayed {
                "wbs.schedule_delayed"
            } else {
                "wbs.schedule_updated"
            },
            entity_type: Some("wbs_task".to_string()),
            entity_id: Some(task_id.to_string()),
            dedupe_key: Some(format!("wbs-schedule:{plan_id}:{task_id}:{day}")),
            payload: json!({
                "title": prev.name,
                "duration": next_duration,
                "prevDuration": prev.duration,
                "deadline": next_deadline.new_value(),
                "prevDeadline": prev.deadline,
            }),
            sensitivity: Sensitivity::Normal,
        });
    }
    drafts
}

impl AppService {
    /// 인증된 사용자 본인의 알림 목록 및 미읽음 건수를 조회한다 (`INV-NOTIF-01`).
    pub fn list_my_notifications(
        &self,
        user_id: &str,
        query: &NotificationListQuery,
    ) -> Result<NotificationListResponse, ServiceError> {
        let mut normalized = query.clone();
        if normalized.limit == 0 {
            normalized.limit = 30;
        }
        Ok(self.storage.list_notifications(user_id, &normalized)?)
    }

    /// 단건 알림 읽음 처리. 타인 소유 또는 미존재 ID는 `404 Not Found` (`INV-NOTIF-01`).
    pub fn mark_my_notification_read(
        &self,
        user_id: &str,
        notification_id: &str,
    ) -> Result<NotificationActionResult, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(unread_count) =
            self.storage
                .mark_notification_read(user_id, notification_id, &now)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "notification={notification_id}"
            ))));
        };
        Ok(NotificationActionResult {
            ok: true,
            unread_count,
        })
    }

    /// 조건별(전체 또는 특정 카테고리/워크스페이스) 일괄 읽음 처리.
    pub fn mark_all_my_notifications_read(
        &self,
        user_id: &str,
        input: &NotificationReadAllInput,
    ) -> Result<NotificationReadAllResult, ServiceError> {
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .mark_all_notifications_read(user_id, input, &now)?)
    }

    /// 단건 알림 보관(숨김). 타인 소유 또는 미존재 ID는 `404 Not Found` (`INV-NOTIF-01`).
    pub fn archive_my_notification(
        &self,
        user_id: &str,
        notification_id: &str,
    ) -> Result<NotificationActionResult, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(unread_count) =
            self.storage
                .archive_notification(user_id, notification_id, &now)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "notification={notification_id}"
            ))));
        };
        Ok(NotificationActionResult {
            ok: true,
            unread_count,
        })
    }

    /// 본인의 알림 수신 설정을 조회한다. 설정 행이 없는 카테고리는 수신 상태이다 (`BL-NOTIF-010`).
    pub fn get_my_notification_preferences(
        &self,
        user_id: &str,
    ) -> Result<NotificationPreferencesResponse, ServiceError> {
        Ok(NotificationPreferencesResponse {
            items: self.storage.list_notification_preferences(user_id)?,
        })
    }

    /// 본인의 알림 수신 설정을 갱신한다. 지정하지 않은 항목은 유지된다 (`BL-NOTIF-010`).
    ///
    /// `workspaceId`는 전역 기본값 `*` 또는 본인이 속한 워크스페이스여야 한다.
    pub fn put_my_notification_preferences(
        &self,
        user_id: &str,
        input: &PutNotificationPreferencesInput,
    ) -> Result<NotificationPreferencesResponse, ServiceError> {
        if input.items.is_empty() || input.items.len() > MAX_PREFERENCE_ITEMS {
            return Err(ServiceError::Validation(format!(
                "수신 설정은 1건 이상 {MAX_PREFERENCE_ITEMS}건 이하로 보내 주세요"
            )));
        }
        let mut normalized: Vec<NotificationPreference> = Vec::with_capacity(input.items.len());
        for item in &input.items {
            let workspace_id = item.workspace_id.trim();
            if workspace_id.is_empty() {
                return Err(ServiceError::Validation(
                    "workspaceId는 비워 둘 수 없습니다 (전역 기본값은 '*')".to_string(),
                ));
            }
            if workspace_id != "*"
                && self
                    .storage
                    .get_workspace_member_role_and_type(workspace_id, user_id)?
                    .is_none()
            {
                return Err(ServiceError::Forbidden(
                    "워크스페이스 멤버가 아닙니다".to_string(),
                ));
            }
            normalized.push(NotificationPreference {
                workspace_id: workspace_id.to_string(),
                category: item.category,
                in_app_enabled: item.in_app_enabled,
            });
        }
        let now = Utc::now().to_rfc3339();
        self.storage
            .put_notification_preferences(user_id, &normalized, &now)?;
        self.get_my_notification_preferences(user_id)
    }

    /// 보존 기간이 지난 알림을 정리하고 삭제 건수를 반환한다 (`BL-NOTIF-009`).
    ///
    /// 읽은 지 90일, 보관한 지 30일, 미읽음으로 365일 갱신이 없는 알림이 대상이며 1회 최대 500건이다.
    pub fn purge_expired_notifications(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<u64, ServiceError> {
        let cutoffs = NotificationRetentionCutoffs {
            read_before: (now - Duration::days(RETAIN_READ_DAYS)).to_rfc3339(),
            archived_before: (now - Duration::days(RETAIN_ARCHIVED_DAYS)).to_rfc3339(),
            unread_before: (now - Duration::days(RETAIN_UNREAD_DAYS)).to_rfc3339(),
            batch_limit: PURGE_BATCH_LIMIT,
        };
        Ok(self.storage.purge_expired_notifications(&cutoffs)?)
    }

    /// 팬아웃 경로에서 프로세스당 최대 1시간에 1회 기회적으로 보존 기간 정리를 실행한다.
    fn maybe_purge_notifications(&self) {
        let now = Utc::now();
        let now_secs = now.timestamp();
        let last = LAST_PURGE_EPOCH_SECS.load(Ordering::Relaxed);
        if now_secs - last < PURGE_MIN_INTERVAL_SECS
            || LAST_PURGE_EPOCH_SECS
                .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        if let Err(err) = self.purge_expired_notifications(now) {
            tracing::warn!(error = %err, "알림 보존 기간 정리 실패");
        }
    }

    /// 알림 초안들을 접근 가능한 수신자에게 한 번에 팬아웃한다 (`INV-NOTIF-03`, `INV-NOTIF-06`, `BL-NOTIF-006`).
    ///
    /// 수신자 조회는 1회, 기록은 단일 트랜잭션이며 실패해도 호출자 요청은 성공한다.
    pub(crate) fn fan_out_notifications(
        &self,
        workspace_id: &str,
        plan_id: &str,
        actor_user_id: &str,
        drafts: Vec<NotificationDraft>,
        now: &str,
    ) {
        // S4 재무 및 비공개 문서 민감 알림은 자동 팬아웃에서 원천 차단한다 (`INV-NOTIF-03`).
        let drafts: Vec<NotificationDraft> = drafts
            .into_iter()
            .filter(|d| d.sensitivity == Sensitivity::Normal)
            .collect();
        if drafts.is_empty() {
            return;
        }
        let recipients = match self
            .storage
            .list_plan_notification_recipients(plan_id, Some(actor_user_id))
        {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => return,
            Err(err) => {
                tracing::warn!(plan_id, error = %err, "알림 수신자 조회 실패");
                return;
            }
        };

        let mut inputs = Vec::new();
        for draft in &drafts {
            let targets: Vec<&String> = match &draft.audience {
                Audience::AllMembers => recipients.iter().collect(),
                Audience::Users(users) => {
                    recipients.iter().filter(|r| users.contains(*r)).collect()
                }
            };
            for recipient in targets {
                inputs.push(UpsertNotificationInput {
                    id: Uuid::now_v7().to_string(),
                    recipient_user_id: recipient.clone(),
                    workspace_id: Some(workspace_id.to_string()),
                    plan_id: Some(plan_id.to_string()),
                    category: draft.category,
                    event_type: draft.event_type.to_string(),
                    actor_user_id: Some(actor_user_id.to_string()),
                    entity_type: draft.entity_type.clone(),
                    entity_id: draft.entity_id.clone(),
                    dedupe_key: draft.dedupe_key.clone(),
                    payload: draft.payload.clone(),
                    sensitivity: draft.sensitivity,
                });
            }
        }
        if inputs.is_empty() {
            return;
        }
        if let Err(err) = self.storage.upsert_notifications_batch(&inputs, now) {
            tracing::warn!(plan_id, count = inputs.len(), error = %err, "알림 팬아웃 실패");
        }
        self.maybe_purge_notifications();
    }

    /// 실행 작업 패치 후 상태 및 마감일 변경 알림을 만든다 (`BL-NOTIF-005`).
    ///
    /// 값이 실제로 바뀐 경우에만 작업 참여자(담당자와 기존 댓글 작성자)에게 보낸다.
    /// 마감일은 이전보다 늦춰졌을 때만 `delay`, 앞당김이나 신규 지정은 `progress`이다.
    #[expect(
        clippy::too_many_arguments,
        reason = "서비스 컨텍스트(워크스페이스, 플랜, 행위자)와 전후 값, 입력, 시각을 모두 받는 알림 훅"
    )]
    pub(crate) fn notify_execution_task_patched(
        &self,
        workspace_id: &str,
        plan_id: &str,
        actor_user_id: &str,
        before: Option<&ExecutionTaskRecord>,
        after: &ExecutionTaskRecord,
        input: &PatchExecutionTaskInput,
        now: &str,
    ) {
        let status_changed =
            input.status.is_some() && before.is_none_or(|b| b.status != after.status);
        let due_changed =
            input.due_date.is_some() && before.is_none_or(|b| b.due_date != after.due_date);
        if !status_changed && !due_changed {
            return;
        }
        let participants = match self.storage.list_entity_participant_user_ids(
            plan_id,
            "execution_task",
            &after.id,
            true,
        ) {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(plan_id, error = %err, "알림 참여자 조회 실패");
                return;
            }
        };
        if participants.is_empty() {
            return;
        }
        let day = utc_day_stamp(now);
        let mut drafts = Vec::new();
        if status_changed {
            drafts.push(NotificationDraft {
                audience: Audience::Users(participants.clone()),
                category: NotificationCategory::Progress,
                event_type: "task.status_changed",
                entity_type: Some("execution_task".to_string()),
                entity_id: Some(after.id.clone()),
                dedupe_key: Some(format!("task-status:{plan_id}:{}:{day}", after.id)),
                payload: json!({
                    "title": after.title,
                    "prevStatus": before.map(|b| b.status.clone()),
                    "status": after.status,
                }),
                sensitivity: Sensitivity::Normal,
            });
        }
        if due_changed {
            let delayed = is_later(
                after.due_date.as_deref(),
                before.and_then(|b| b.due_date.as_deref()),
            );
            drafts.push(NotificationDraft {
                audience: Audience::Users(participants),
                category: if delayed {
                    NotificationCategory::Delay
                } else {
                    NotificationCategory::Progress
                },
                event_type: "task.due_date_changed",
                entity_type: Some("execution_task".to_string()),
                entity_id: Some(after.id.clone()),
                dedupe_key: Some(format!("task-due:{plan_id}:{}:{day}", after.id)),
                payload: json!({
                    "title": after.title,
                    "dueDate": after.due_date,
                    "prevDueDate": before.and_then(|b| b.due_date.clone()),
                }),
                sensitivity: Sensitivity::Normal,
            });
        }
        self.fan_out_notifications(workspace_id, plan_id, actor_user_id, drafts, now);
    }

    /// 댓글 작성 알림을 해당 엔티티 참여자(담당자와 기존 댓글 작성자)에게 보낸다 (`BL-NOTIF-005`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn notify_comment_created(
        &self,
        workspace_id: &str,
        plan_id: &str,
        actor_user_id: &str,
        entity_type: &str,
        entity_id: &str,
        body: &str,
        now: &str,
    ) {
        let participants = match self.storage.list_entity_participant_user_ids(
            plan_id,
            entity_type,
            entity_id,
            true,
        ) {
            Ok(list) => list,
            Err(err) => {
                tracing::warn!(plan_id, error = %err, "알림 참여자 조회 실패");
                return;
            }
        };
        if participants.is_empty() {
            return;
        }
        let preview: String = body.trim().chars().take(120).collect();
        self.fan_out_notifications(
            workspace_id,
            plan_id,
            actor_user_id,
            vec![NotificationDraft {
                audience: Audience::Users(participants),
                category: NotificationCategory::Mention,
                event_type: "comment.created",
                entity_type: Some(entity_type.to_string()),
                entity_id: Some(entity_id.to_string()),
                dedupe_key: None,
                payload: json!({ "preview": preview }),
                sensitivity: Sensitivity::Normal,
            }],
            now,
        );
    }

    /// 담당자 배정 변경 전 담당자 사용자 ID 목록(연동 계정 포함)을 조회한다. 실패 시 빈 목록.
    pub(crate) fn assignee_user_ids_best_effort(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Vec<String> {
        self.storage
            .list_entity_participant_user_ids(plan_id, entity_type, entity_id, false)
            .unwrap_or_else(|err| {
                tracing::warn!(plan_id, error = %err, "담당자 조회 실패");
                Vec::new()
            })
    }

    /// 담당자 배정 후 새로 배정된 사용자에게만 `assignment` 알림을 보낸다 (`BL-NOTIF-005`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn notify_assignees_added(
        &self,
        workspace_id: &str,
        plan_id: &str,
        actor_user_id: &str,
        entity_type: &str,
        entity_id: &str,
        before: &[String],
        now: &str,
    ) {
        let after = self.assignee_user_ids_best_effort(plan_id, entity_type, entity_id);
        let added: Vec<String> = after.into_iter().filter(|u| !before.contains(u)).collect();
        if added.is_empty() {
            return;
        }
        let title = if entity_type == "execution_task" {
            self.storage
                .list_execution_tasks(plan_id)
                .ok()
                .and_then(|tasks| tasks.into_iter().find(|t| t.id == entity_id))
                .map(|t| t.title)
        } else {
            None
        };
        self.fan_out_notifications(
            workspace_id,
            plan_id,
            actor_user_id,
            vec![NotificationDraft {
                audience: Audience::Users(added),
                category: NotificationCategory::Assignment,
                event_type: "task.assigned",
                entity_type: Some(entity_type.to_string()),
                entity_id: Some(entity_id.to_string()),
                dedupe_key: Some(format!("assign:{plan_id}:{entity_id}")),
                payload: json!({ "title": title }),
                sensitivity: Sensitivity::Normal,
            }],
            now,
        );
    }

    /// 배치 적용 전에 WBS 패치 대상의 이전 값을 읽어 둔다 (`BL-NOTIF-005`). 실패 시 빈 목록.
    pub(crate) fn snapshot_wbs_patch_targets(
        &self,
        plan_id: &str,
        batch: &MutationBatch,
    ) -> Vec<WbsTaskNotificationSnapshot> {
        let task_ids: Vec<String> = batch
            .commands
            .iter()
            .filter_map(|cmd| match cmd {
                DomainCommand::WbsTaskPatch { task_id, .. } => Some(task_id.clone()),
                _ => None,
            })
            .collect();
        if task_ids.is_empty() {
            return Vec::new();
        }
        self.storage
            .get_wbs_task_notification_snapshots(plan_id, &task_ids)
            .unwrap_or_else(|err| {
                tracing::warn!(plan_id, error = %err, "WBS 이전 값 조회 실패");
                Vec::new()
            })
    }

    /// `MutationBatch` 커밋 후 진척 및 일정 변경 알림을 한 번에 팬아웃한다 (`BL-NOTIF-005`, `BL-NOTIF-006`).
    ///
    /// 같은 작업을 한 배치에서 여러 번 패치하면 필드를 병합해 배치 전 값과 한 번만 비교한다.
    pub(crate) fn notify_wbs_mutations(
        &self,
        workspace_id: &str,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        snapshots: &[WbsTaskNotificationSnapshot],
        now: &str,
    ) {
        let day = utc_day_stamp(now);
        // 같은 작업에 대한 여러 패치는 나중 값이 이기도록 필드를 병합한다.
        let mut merged: Vec<(&str, serde_json::Map<String, Value>)> = Vec::new();
        for cmd in &batch.commands {
            let DomainCommand::WbsTaskPatch {
                task_id, fields, ..
            } = cmd
            else {
                continue;
            };
            let Some(obj) = fields.as_object() else {
                continue;
            };
            if let Some((_, acc)) = merged.iter_mut().find(|(id, _)| *id == task_id.as_str()) {
                acc.extend(obj.clone());
            } else {
                merged.push((task_id.as_str(), obj.clone()));
            }
        }
        let mut drafts = Vec::new();
        for (task_id, fields) in merged {
            let Some(prev) = snapshots.iter().find(|s| s.task_id == task_id) else {
                continue;
            };
            drafts.extend(wbs_patch_drafts(
                plan_id,
                task_id,
                &Value::Object(fields),
                prev,
                day,
            ));
        }
        self.fan_out_notifications(workspace_id, plan_id, actor_user_id, drafts, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppConfig, CreatePlanInput, SetupOwnerInput, SignupInput};
    use xplanner_domain::{
        CreateCommentInput, PatchExecutionTaskInput, PutEntityAssigneesInput, UpsertPlanMemberInput,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Fixture {
        _dir: tempfile::TempDir,
        svc: AppService,
        owner_id: String,
        member_id: String,
        ws_id: String,
        plan_id: String,
    }

    fn setup() -> Result<Fixture, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("notif.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@example.com".to_string(),
            password: "StrongPassword123!".to_string(),
            display_name: "Owner Kim".to_string(),
            workspace_name: Some("Core WS".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let owner_id = owner.user.id.clone();
        let ws_id = svc.list_workspaces(&owner_id)?[0].id.clone();
        let member = svc.signup(SignupInput {
            email: "member@example.com".to_string(),
            password: "StrongPassword123!".to_string(),
            display_name: "Member Lee".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let member_id = member.user.id.clone();
        let plan = svc.create_plan(
            &owner_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "ERP Rollout".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-12-01".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        svc.upsert_plan_member(
            &owner_id,
            &plan.id,
            &member_id,
            &UpsertPlanMemberInput {
                role: Some("editor".to_string()),
                cap_cost_view: None,
                cap_baseline_approve: None,
                cap_export: None,
                cap_share_create: None,
            },
            None,
        )?;
        Ok(Fixture {
            _dir: dir,
            svc,
            owner_id,
            member_id,
            ws_id,
            plan_id: plan.id,
        })
    }

    impl Fixture {
        fn new_task(&self, title: &str, rank: &str) -> Result<ExecutionTaskRecord, ServiceError> {
            self.svc.create_execution_task(
                &self.plan_id,
                &self.owner_id,
                &xplanner_domain::CreateExecutionTaskInput {
                    title: title.to_string(),
                    status: Some("inProgress".to_string()),
                    priority: None,
                    bucket_id: None,
                    rank: rank.to_string(),
                    start_date: None,
                    due_date: None,
                    notes: None,
                },
            )
        }

        fn assign_member(&self, task_id: &str) -> Result<(), ServiceError> {
            self.svc.put_entity_assignees(
                &self.plan_id,
                &self.owner_id,
                &PutEntityAssigneesInput {
                    entity_type: "execution_task".to_string(),
                    entity_id: task_id.to_string(),
                    assignees: vec![self.member_id.clone()],
                },
            )?;
            Ok(())
        }

        fn patch(
            &self,
            task_id: &str,
            status: Option<&str>,
            due_date: Option<&str>,
        ) -> Result<ExecutionTaskRecord, ServiceError> {
            self.svc.patch_execution_task(
                &self.plan_id,
                task_id,
                &self.owner_id,
                &PatchExecutionTaskInput {
                    title: None,
                    status: status.map(str::to_string),
                    priority: None,
                    bucket_id: None,
                    rank: None,
                    due_date: due_date.map(str::to_string),
                    notes: None,
                },
            )
        }

        fn member_inbox(&self) -> Result<NotificationListResponse, ServiceError> {
            self.svc
                .list_my_notifications(&self.member_id, &NotificationListQuery::default())
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end multi-actor invariant test covering isolation, dedupe, S4 guard, read order, and archive"
    )]
    fn isolation_dedupe_s4_guard_and_read_lifecycle() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Design API", "a0")?;

        // 담당자 없는 신규 작업은 아무에게도 알리지 않는다 (BL-NOTIF-005).
        assert_eq!(fx.member_inbox()?.unread_count, 0);
        assert_eq!(
            fx.svc
                .list_my_notifications(&fx.owner_id, &NotificationListQuery::default())?
                .unread_count,
            0
        );

        // 배정하면 새로 배정된 사용자에게만 assignment 알림이 간다.
        fx.assign_member(&task.id)?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.items.len(), 1);
        assert_eq!(inbox.items[0].category, NotificationCategory::Assignment);
        assert_eq!(inbox.items[0].plan_name.as_deref(), Some("ERP Rollout"));
        assert_eq!(inbox.items[0].actor_name.as_deref(), Some("Owner Kim"));
        // 같은 담당자로 다시 저장해도 새 알림은 없다.
        fx.assign_member(&task.id)?;
        assert_eq!(fx.member_inbox()?.items.len(), 1);

        // 값이 같은 상태 패치는 알림이 없다.
        fx.patch(&task.id, Some("inProgress"), None)?;
        assert_eq!(fx.member_inbox()?.items.len(), 1);

        // INV-NOTIF-02: 같은 날 상태 변경은 한 건으로 병합되고 최신 값을 담는다.
        fx.patch(&task.id, Some("done"), None)?;
        fx.patch(&task.id, Some("inProgress"), None)?;
        let progress = fx.svc.list_my_notifications(
            &fx.member_id,
            &NotificationListQuery {
                categories: vec![NotificationCategory::Progress],
                ..NotificationListQuery::default()
            },
        )?;
        assert_eq!(progress.items.len(), 1);
        assert_eq!(progress.items[0].payload["status"], json!("inProgress"));
        assert_eq!(progress.items[0].payload["prevStatus"], json!("done"));

        // INV-NOTIF-03: S4 민감 알림은 자동 팬아웃되지 않는다.
        fx.svc.fan_out_notifications(
            &fx.ws_id,
            &fx.plan_id,
            &fx.owner_id,
            vec![NotificationDraft {
                audience: Audience::AllMembers,
                category: NotificationCategory::System,
                event_type: "finance.budget_updated",
                entity_type: None,
                entity_id: None,
                dedupe_key: None,
                payload: json!({"amount": 999_999}),
                sensitivity: Sensitivity::S4Financial,
            }],
            &Utc::now().to_rfc3339(),
        );
        assert_eq!(fx.member_inbox()?.items.len(), 2);

        // 댓글은 작업 참여자(담당자)에게만 간다.
        fx.svc.create_comment(
            &fx.plan_id,
            "execution_task",
            &task.id,
            &fx.owner_id,
            &CreateCommentInput {
                body: "Please check schema".to_string(),
                parent_comment_id: None,
            },
        )?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.unread_count, 3);
        assert_eq!(inbox.items[0].category, NotificationCategory::Mention);

        // 여러 카테고리를 한 번에 거를 수 있다 (BL-NOTIF-008).
        let activity = fx.svc.list_my_notifications(
            &fx.member_id,
            &NotificationListQuery {
                categories: vec![
                    NotificationCategory::Mention,
                    NotificationCategory::Assignment,
                ],
                ..NotificationListQuery::default()
            },
        )?;
        assert_eq!(activity.items.len(), 2);
        assert!(activity
            .items
            .iter()
            .all(|n| n.category != NotificationCategory::Progress));

        // INV-NOTIF-01: 타인은 읽음 및 보관 처리를 할 수 없다.
        let first_id = inbox.items[0].id.clone();
        assert!(fx
            .svc
            .mark_my_notification_read(&fx.owner_id, &first_id)
            .is_err());
        assert!(fx
            .svc
            .archive_my_notification(&fx.owner_id, &first_id)
            .is_err());

        // BL-NOTIF-002: 읽음 처리는 목록 순서를 바꾸지 않는다.
        let order_before: Vec<String> = inbox.items.iter().map(|n| n.id.clone()).collect();
        let last_id = order_before[order_before.len() - 1].clone();
        let single = fx.svc.mark_my_notification_read(&fx.member_id, &last_id)?;
        assert_eq!(single.unread_count, 2);
        let after_single: Vec<String> = fx
            .member_inbox()?
            .items
            .iter()
            .map(|n| n.id.clone())
            .collect();
        assert_eq!(after_single, order_before);

        let all_read = fx
            .svc
            .mark_all_my_notifications_read(&fx.member_id, &NotificationReadAllInput::default())?;
        assert_eq!(all_read.updated_count, 2);
        assert_eq!(all_read.unread_count, 0);
        let after_all: Vec<String> = fx
            .member_inbox()?
            .items
            .iter()
            .map(|n| n.id.clone())
            .collect();
        assert_eq!(after_all, order_before);

        let archived = fx.svc.archive_my_notification(&fx.member_id, &first_id)?;
        assert_eq!(archived.unread_count, 0);
        assert_eq!(fx.member_inbox()?.items.len(), 2);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn same_key_event_restores_unread_but_not_archived() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Dedupe target", "a0")?;
        fx.assign_member(&task.id)?;
        fx.patch(&task.id, Some("done"), None)?;

        let inbox = fx.member_inbox()?;
        let status_id = inbox
            .items
            .iter()
            .find(|n| n.event_type == "task.status_changed")
            .map(|n| n.id.clone())
            .ok_or("status notification missing")?;

        // 읽은 뒤 같은 키 이벤트가 오면 미읽음으로 돌아온다.
        fx.svc
            .mark_my_notification_read(&fx.member_id, &status_id)?;
        let unread_before = fx.member_inbox()?.unread_count;
        fx.patch(&task.id, Some("inProgress"), None)?;
        assert_eq!(fx.member_inbox()?.unread_count, unread_before + 1);

        // 보관한 알림은 같은 키 이벤트가 와도 되살아나지 않는다 (BL-NOTIF-007).
        fx.svc.archive_my_notification(&fx.member_id, &status_id)?;
        let visible = fx.member_inbox()?.items.len();
        fx.patch(&task.id, Some("done"), None)?;
        let after = fx.member_inbox()?;
        assert_eq!(after.items.len(), visible);
        assert!(after.items.iter().all(|n| n.id != status_id));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn removed_member_no_longer_sees_old_notifications() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Secret plan task", "a0")?;
        fx.assign_member(&task.id)?;
        fx.patch(&task.id, Some("done"), None)?;
        assert_eq!(fx.member_inbox()?.unread_count, 2);

        fx.svc
            .delete_plan_member(&fx.owner_id, &fx.plan_id, &fx.member_id, None)?;

        let inbox = fx.member_inbox()?;
        assert!(inbox.items.is_empty());
        assert_eq!(inbox.unread_count, 0);
        let all = fx
            .svc
            .mark_all_my_notifications_read(&fx.member_id, &NotificationReadAllInput::default())?;
        assert_eq!(all.updated_count, 0);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn execution_task_due_date_delay_only_when_pushed_later() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Due date task", "a0")?;
        fx.assign_member(&task.id)?;

        fx.patch(&task.id, None, Some("2026-12-20"))?;
        let delay_only = |fx: &Fixture| {
            fx.svc.list_my_notifications(
                &fx.member_id,
                &NotificationListQuery {
                    categories: vec![NotificationCategory::Delay],
                    ..NotificationListQuery::default()
                },
            )
        };
        // 신규 지정은 지연이 아니다.
        assert!(delay_only(&fx)?.items.is_empty());
        // 앞당김도 지연이 아니다.
        fx.patch(&task.id, None, Some("2026-12-18"))?;
        assert!(delay_only(&fx)?.items.is_empty());
        // 늦추면 지연이다.
        fx.patch(&task.id, None, Some("2026-12-25"))?;
        let delayed = delay_only(&fx)?;
        assert_eq!(delayed.items.len(), 1);
        assert_eq!(delayed.items[0].event_type, "task.due_date_changed");
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn wbs_notifications_compare_previous_values() -> TestResult {
        use xplanner_domain::MutationBatch;
        let fx = setup()?;
        let core = fx.svc.get_plan_core(&fx.plan_id, &fx.owner_id)?;
        fx.svc.apply_plan_mutations(
            &fx.plan_id,
            &fx.owner_id,
            &MutationBatch {
                base_seq: core.plan.current_seq,
                client_op_id: Some("op-create".to_string()),
                tx_id: "tx-create".to_string(),
                commands: vec![DomainCommand::WbsTaskCreate {
                    task_id: "wbs-1".to_string(),
                    parent_id: None,
                    rank: "a0".to_string(),
                    name: "GAP 분석".to_string(),
                    duration: 3,
                    custom_code: None,
                }],
            },
        )?;

        let patch = |fields: Value, op: &str| -> Result<(), ServiceError> {
            let core = fx.svc.get_plan_core(&fx.plan_id, &fx.owner_id)?;
            let row_version = core
                .tasks
                .iter()
                .find(|t| t.id == "wbs-1")
                .map_or(1, |t| t.row_version);
            fx.svc.apply_plan_mutations(
                &fx.plan_id,
                &fx.owner_id,
                &MutationBatch {
                    base_seq: core.plan.current_seq,
                    client_op_id: Some(op.to_string()),
                    tx_id: format!("tx-{op}"),
                    commands: vec![DomainCommand::WbsTaskPatch {
                        task_id: "wbs-1".to_string(),
                        base_row_version: row_version,
                        fields,
                    }],
                },
            )?;
            Ok(())
        };

        // 진척률이 같으면(0 -> 0) 진척 알림이 없고, 기간이 늘면 지연 알림이다.
        patch(json!({"percentComplete": 0.0, "duration": 5}), "p1")?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.items.len(), 1);
        assert_eq!(inbox.items[0].category, NotificationCategory::Delay);
        assert_eq!(inbox.items[0].event_type, "wbs.schedule_delayed");
        assert_eq!(inbox.items[0].payload["title"], json!("GAP 분석"));

        // 같은 날 기간을 줄이면 같은 알림이 지연이 아닌 일정 변경으로 갱신된다.
        patch(json!({"duration": 2}), "p2")?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.items.len(), 1);
        assert_eq!(inbox.items[0].category, NotificationCategory::Progress);
        assert_eq!(inbox.items[0].event_type, "wbs.schedule_updated");

        // 진척과 일정이 함께 바뀌면 둘 다 알린다.
        patch(json!({"percentComplete": 40.0, "duration": 4}), "p3")?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.items.len(), 2);
        let progress = inbox
            .items
            .iter()
            .find(|n| n.event_type == "wbs.progress_updated")
            .ok_or("progress notification missing")?;
        assert_eq!(progress.payload["prevPct"], json!(0.0));
        assert_eq!(progress.payload["nextPct"], json!(40.0));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn preferences_mute_categories_and_validate_input() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Pref task", "a0")?;
        fx.assign_member(&task.id)?;

        let saved = fx.svc.put_my_notification_preferences(
            &fx.member_id,
            &PutNotificationPreferencesInput {
                items: vec![NotificationPreference {
                    workspace_id: "*".to_string(),
                    category: NotificationCategory::Progress,
                    in_app_enabled: false,
                }],
            },
        )?;
        assert_eq!(saved.items.len(), 1);
        assert!(!saved.items[0].in_app_enabled);

        fx.patch(&task.id, Some("done"), None)?;
        // 진척 알림은 음소거, 배정 알림만 남는다.
        assert_eq!(fx.member_inbox()?.items.len(), 1);

        // 워크스페이스 설정이 전역 설정보다 우선한다 (서비스 검증을 거치지 않고 저장소에 직접 기록).
        fx.svc.storage().put_notification_preferences(
            &fx.member_id,
            &[NotificationPreference {
                workspace_id: fx.ws_id.clone(),
                category: NotificationCategory::Progress,
                in_app_enabled: true,
            }],
            &Utc::now().to_rfc3339(),
        )?;
        fx.patch(&task.id, Some("inProgress"), None)?;
        assert_eq!(fx.member_inbox()?.items.len(), 2);

        // 검증: 빈 목록, 멤버가 아닌 워크스페이스는 거부한다.
        assert!(matches!(
            fx.svc.put_my_notification_preferences(
                &fx.member_id,
                &PutNotificationPreferencesInput { items: vec![] }
            ),
            Err(ServiceError::Validation(_))
        ));
        assert!(matches!(
            fx.svc.put_my_notification_preferences(
                &fx.member_id,
                &PutNotificationPreferencesInput {
                    items: vec![NotificationPreference {
                        workspace_id: "not-my-workspace".to_string(),
                        category: NotificationCategory::Delay,
                        in_app_enabled: false,
                    }],
                }
            ),
            Err(ServiceError::Forbidden(_))
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn cursor_pagination_pages_without_overlap() -> TestResult {
        let fx = setup()?;
        for (idx, rank) in ["a0", "a1", "a2"].iter().enumerate() {
            let task = fx.new_task(&format!("Task {idx}"), rank)?;
            fx.assign_member(&task.id)?;
        }
        let page1 = fx.svc.list_my_notifications(
            &fx.member_id,
            &NotificationListQuery {
                limit: 2,
                ..NotificationListQuery::default()
            },
        )?;
        assert_eq!(page1.items.len(), 2);
        let cursor = page1.next_cursor.clone().ok_or("cursor missing")?;

        let page2 = fx.svc.list_my_notifications(
            &fx.member_id,
            &NotificationListQuery {
                limit: 2,
                before: Some(cursor),
                ..NotificationListQuery::default()
            },
        )?;
        assert_eq!(page2.items.len(), 1);
        assert!(page2.next_cursor.is_none());
        assert!(page1
            .items
            .iter()
            .all(|a| page2.items.iter().all(|b| a.id != b.id)));

        let bad = fx.svc.list_my_notifications(
            &fx.member_id,
            &NotificationListQuery {
                before: Some("garbage".to_string()),
                ..NotificationListQuery::default()
            },
        );
        assert!(bad.is_err());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn purge_removes_only_expired_notifications() -> TestResult {
        let fx = setup()?;
        let task = fx.new_task("Purge task", "a0")?;
        fx.assign_member(&task.id)?;
        fx.patch(&task.id, Some("done"), None)?;
        let inbox = fx.member_inbox()?;
        assert_eq!(inbox.items.len(), 2);
        fx.svc
            .mark_my_notification_read(&fx.member_id, &inbox.items[0].id)?;

        // 아직 보존 기간 안이다.
        assert_eq!(fx.svc.purge_expired_notifications(Utc::now())?, 0);
        // 91일 뒤에는 읽은 알림 1건만 정리되고 미읽음은 남는다.
        let later = Utc::now() + Duration::days(91);
        assert_eq!(fx.svc.purge_expired_notifications(later)?, 1);
        assert_eq!(fx.member_inbox()?.items.len(), 1);
        Ok(())
    }
}
