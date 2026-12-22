//! 개인 알림 수신함 (`notifications`, `notification_preferences`) SQLite 저장소 구현 (`BL-NOTIF-001`~`010`).

use std::collections::HashMap;

use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use xplanner_domain::{
    DomainError, NotificationCategory, NotificationListQuery, NotificationListResponse,
    NotificationPreference, NotificationReadAllInput, NotificationReadAllResult,
    NotificationRecord, NotificationRetentionCutoffs, Sensitivity, UpsertNotificationInput,
    WbsTaskNotificationSnapshot,
};

use crate::sqlite::{map_sqlite_err, SqliteStorage};
use crate::StorageError;

fn parse_sensitivity(raw: &str) -> Sensitivity {
    match raw {
        "s4_financial" => Sensitivity::S4Financial,
        "private_doc" => Sensitivity::PrivateDoc,
        _ => Sensitivity::Normal,
    }
}

const fn sensitivity_as_str(sensitivity: Sensitivity) -> &'static str {
    match sensitivity {
        Sensitivity::Normal => "normal",
        Sensitivity::S4Financial => "s4_financial",
        Sensitivity::PrivateDoc => "private_doc",
    }
}

/// 수신자가 알림의 플랜에 "현재" 접근 가능한 행만 통과시키는 조건 (`BL-NOTIF-003`, 별칭 `n` 필요).
///
/// 플랜이 없는 시스템 알림은 항상 통과하고, 플랜 알림은 플랜이 휴지통이 아니며 수신자가
/// 플랜 멤버이거나 가시성 규칙을 만족하는 워크스페이스 활성 멤버일 때만 통과한다.
/// `list_plan_notification_recipients_inner`의 수신자 규칙과 동일해야 한다.
const ACCESS_FILTER: &str = "(n.plan_id IS NULL OR EXISTS (
    SELECT 1 FROM plans pl
    WHERE pl.id = n.plan_id AND pl.trashed_at IS NULL AND pl.lifecycle != 'trashed'
      AND (
        EXISTS (SELECT 1 FROM plan_members pm
                WHERE pm.plan_id = pl.id AND pm.user_id = n.recipient_user_id)
        OR EXISTS (SELECT 1 FROM workspace_members wm
                   WHERE wm.workspace_id = pl.workspace_id
                     AND wm.user_id = n.recipient_user_id
                     AND wm.status = 'active'
                     AND ((pl.visibility = 'private' AND wm.role IN ('owner', 'admin'))
                          OR (pl.visibility != 'private' AND wm.role != 'guest')))
      )
  ))";

fn count_unread_in_conn(
    conn: &rusqlite::Connection,
    recipient_user_id: &str,
) -> Result<u64, StorageError> {
    let sql = format!(
        "SELECT COUNT(*) FROM notifications n
         WHERE n.recipient_user_id = ?1 AND n.archived_at IS NULL AND n.read_at IS NULL
           AND {ACCESS_FILTER}"
    );
    let count: i64 = conn
        .query_row(&sql, params![recipient_user_id], |r| r.get(0))
        .map_err(map_sqlite_err)?;
    Ok(u64::try_from(count.max(0)).unwrap_or(0))
}

/// 불투명 커서(`{updated_at}|{id}`)를 분해한다.
fn parse_cursor(raw: &str) -> Result<(&str, &str), StorageError> {
    raw.split_once('|')
        .filter(|(at, id)| !at.is_empty() && !id.is_empty())
        .ok_or_else(|| {
            StorageError::Domain(DomainError::Validation(
                "유효하지 않은 알림 커서입니다".to_string(),
            ))
        })
}

/// 알림 1건 행에서 만든 커서 문자열.
fn cursor_of(record: &NotificationRecord) -> String {
    format!("{}|{}", record.updated_at, record.id)
}

/// 배치 내 음소거 판정 캐시 키 `(user_id, workspace_id, category)`.
type MuteKey = (String, Option<String>, NotificationCategory);

/// 전역 기본값(`workspace_id = '*'`) 음소거 여부.
fn is_globally_muted(
    conn: &rusqlite::Connection,
    user_id: &str,
    category: NotificationCategory,
) -> Result<bool, StorageError> {
    let global_pref: Option<i64> = conn
        .query_row(
            "SELECT in_app_enabled FROM notification_preferences
             WHERE user_id = ?1 AND workspace_id = '*' AND category = ?2",
            params![user_id, category.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    Ok(global_pref == Some(0))
}

fn is_category_muted_in_conn(
    conn: &rusqlite::Connection,
    cache: &mut HashMap<MuteKey, bool>,
    user_id: &str,
    workspace_id: Option<&str>,
    category: NotificationCategory,
) -> Result<bool, StorageError> {
    let key: MuteKey = (
        user_id.to_string(),
        workspace_id.map(str::to_string),
        category,
    );
    if let Some(hit) = cache.get(&key) {
        return Ok(*hit);
    }
    let mut muted = None;
    if let Some(ws_id) = workspace_id {
        let ws_pref: Option<i64> = conn
            .query_row(
                "SELECT in_app_enabled FROM notification_preferences
                 WHERE user_id = ?1 AND workspace_id = ?2 AND category = ?3",
                params![user_id, ws_id, category.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        muted = ws_pref.map(|enabled| enabled == 0);
    }
    let muted = match muted {
        Some(v) => v,
        None => is_globally_muted(conn, user_id, category)?,
    };
    cache.insert(key, muted);
    Ok(muted)
}

type NotificationRowTuple = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
);

fn row_to_notification_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationRowTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
    ))
}

fn tuple_to_notification(t: NotificationRowTuple) -> Result<NotificationRecord, StorageError> {
    let category = NotificationCategory::parse(&t.5)?;
    let payload: Value =
        serde_json::from_str(&t.11).unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    Ok(NotificationRecord {
        id: t.0,
        recipient_user_id: t.1,
        workspace_id: t.2,
        plan_id: t.3,
        plan_name: t.4,
        category,
        event_type: t.6,
        actor_user_id: t.7,
        actor_name: t.8,
        entity_type: t.9,
        entity_id: t.10,
        payload,
        sensitivity: parse_sensitivity(&t.12),
        read_at: t.13,
        archived_at: t.14,
        created_at: t.15,
        updated_at: t.16,
    })
}

impl SqliteStorage {
    /// 알림 다건을 단일 트랜잭션으로 멱등 UPSERT 한다 (`BL-NOTIF-006`, `BL-NOTIF-007`).
    ///
    /// - 음소거된 `(수신자, 워크스페이스, 카테고리)`는 건너뛴다.
    /// - `dedupe_key`가 같으면 `ON CONFLICT`로 내용을 갱신하고 읽음을 미읽음으로 되돌리되,
    ///   사용자가 보관한 알림(`archived_at`)은 되살리지 않는다.
    ///
    /// 반환값은 실제로 기록(신규 또는 갱신)된 행 수이다.
    pub(crate) fn upsert_notifications_batch_inner(
        &self,
        inputs: &[UpsertNotificationInput],
        now: &str,
    ) -> Result<u64, StorageError> {
        if inputs.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let mut written = 0_u64;
        {
            let mut cache: HashMap<MuteKey, bool> = HashMap::new();
            let mut insert_stmt = tx
                .prepare_cached(
                    "INSERT INTO notifications (
                        id, recipient_user_id, workspace_id, plan_id, category, event_type,
                        actor_user_id, entity_type, entity_id, dedupe_key, payload_json,
                        sensitivity, read_at, archived_at, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL, NULL, ?13, ?13)
                     ON CONFLICT(recipient_user_id, dedupe_key) WHERE dedupe_key IS NOT NULL
                     DO UPDATE SET
                        category = excluded.category,
                        event_type = excluded.event_type,
                        actor_user_id = excluded.actor_user_id,
                        entity_type = excluded.entity_type,
                        entity_id = excluded.entity_id,
                        payload_json = excluded.payload_json,
                        sensitivity = excluded.sensitivity,
                        read_at = NULL,
                        updated_at = excluded.updated_at",
                )
                .map_err(map_sqlite_err)?;
            for input in inputs {
                if is_category_muted_in_conn(
                    &tx,
                    &mut cache,
                    &input.recipient_user_id,
                    input.workspace_id.as_deref(),
                    input.category,
                )? {
                    continue;
                }
                let payload_json = serde_json::to_string(&input.payload).map_err(|err| {
                    StorageError::Database(format!("알림 payload 직렬화 실패: {err}"))
                })?;
                insert_stmt
                    .execute(params![
                        input.id,
                        input.recipient_user_id,
                        input.workspace_id,
                        input.plan_id,
                        input.category.as_str(),
                        input.event_type,
                        input.actor_user_id,
                        input.entity_type,
                        input.entity_id,
                        input.dedupe_key,
                        payload_json,
                        sensitivity_as_str(input.sensitivity),
                        now,
                    ])
                    .map_err(map_sqlite_err)?;
                written += 1;
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(written)
    }

    pub(crate) fn list_notifications_inner(
        &self,
        recipient_user_id: &str,
        query: &NotificationListQuery,
    ) -> Result<NotificationListResponse, StorageError> {
        let limit = i64::from(query.limit.clamp(1, 100));
        let categories_json = if query.categories.is_empty() {
            None
        } else {
            let names: Vec<&str> = query
                .categories
                .iter()
                .map(|c| NotificationCategory::as_str(*c))
                .collect();
            Some(serde_json::to_string(&names).map_err(|err| {
                StorageError::Database(format!("카테고리 필터 직렬화 실패: {err}"))
            })?)
        };
        let (cursor_at, cursor_id) = match query.before.as_deref() {
            Some(raw) => {
                let (at, id) = parse_cursor(raw)?;
                (Some(at), Some(id))
            }
            None => (None, None),
        };

        let conn = self.lock_conn();
        let unread_count = count_unread_in_conn(&conn, recipient_user_id)?;

        let sql = format!(
            "SELECT n.id, n.recipient_user_id, n.workspace_id, n.plan_id, p.name,
                    n.category, n.event_type, n.actor_user_id, u.display_name,
                    n.entity_type, n.entity_id, n.payload_json, n.sensitivity,
                    n.read_at, n.archived_at, n.created_at, n.updated_at
             FROM notifications n
             LEFT JOIN plans p ON p.id = n.plan_id
             LEFT JOIN users u ON u.id = n.actor_user_id
             WHERE n.recipient_user_id = ?1
               AND n.archived_at IS NULL
               AND (?2 IS NULL OR n.category IN (SELECT value FROM json_each(?2)))
               AND (?3 = 0 OR n.read_at IS NULL)
               AND (?4 IS NULL OR n.workspace_id = ?4)
               AND (?5 IS NULL OR n.updated_at < ?5 OR (n.updated_at = ?5 AND n.id < ?6))
               AND {ACCESS_FILTER}
             ORDER BY n.updated_at DESC, n.id DESC
             LIMIT ?7"
        );
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;

        let unread_flag: i64 = i64::from(query.unread_only);
        // 다음 페이지 존재 여부 판정을 위해 1건 더 조회한다.
        let rows = stmt
            .query_map(
                params![
                    recipient_user_id,
                    categories_json,
                    unread_flag,
                    query.workspace_id,
                    cursor_at,
                    cursor_id,
                    limit + 1
                ],
                row_to_notification_tuple,
            )
            .map_err(map_sqlite_err)?;

        let mut items = Vec::new();
        for row in rows {
            items.push(tuple_to_notification(row.map_err(map_sqlite_err)?)?);
        }
        let page_len = usize::try_from(limit).unwrap_or(usize::MAX);
        let next_cursor = if items.len() > page_len {
            items.truncate(page_len);
            items.last().map(cursor_of)
        } else {
            None
        };

        Ok(NotificationListResponse {
            unread_count,
            items,
            next_cursor,
        })
    }

    /// 읽음 처리. `updated_at`은 갱신하지 않아 목록 순서가 유지된다 (`BL-NOTIF-002`).
    pub(crate) fn mark_notification_read_inner(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError> {
        let conn = self.lock_conn();
        let updated = conn
            .execute(
                "UPDATE notifications
                 SET read_at = COALESCE(read_at, ?3)
                 WHERE id = ?1 AND recipient_user_id = ?2 AND archived_at IS NULL",
                params![notification_id, recipient_user_id, now],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Ok(None);
        }
        Ok(Some(count_unread_in_conn(&conn, recipient_user_id)?))
    }

    pub(crate) fn mark_all_notifications_read_inner(
        &self,
        recipient_user_id: &str,
        input: &NotificationReadAllInput,
        now: &str,
    ) -> Result<NotificationReadAllResult, StorageError> {
        let category_str = input.category.map(NotificationCategory::as_str);
        let conn = self.lock_conn();
        let sql = format!(
            "UPDATE notifications
             SET read_at = ?2
             WHERE id IN (
               SELECT n.id FROM notifications n
               WHERE n.recipient_user_id = ?1
                 AND n.archived_at IS NULL
                 AND n.read_at IS NULL
                 AND (?3 IS NULL OR n.category = ?3)
                 AND (?4 IS NULL OR n.workspace_id = ?4)
                 AND {ACCESS_FILTER}
             )"
        );
        let updated = conn
            .execute(
                &sql,
                params![recipient_user_id, now, category_str, input.workspace_id],
            )
            .map_err(map_sqlite_err)?;
        let unread_count = count_unread_in_conn(&conn, recipient_user_id)?;
        Ok(NotificationReadAllResult {
            updated_count: u64::try_from(updated).unwrap_or(0),
            unread_count,
        })
    }

    /// 보관 처리. 읽음도 함께 처리하며 `updated_at`은 유지한다 (`BL-NOTIF-002`).
    pub(crate) fn archive_notification_inner(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError> {
        let conn = self.lock_conn();
        let updated = conn
            .execute(
                "UPDATE notifications
                 SET archived_at = ?3, read_at = COALESCE(read_at, ?3)
                 WHERE id = ?1 AND recipient_user_id = ?2 AND archived_at IS NULL",
                params![notification_id, recipient_user_id, now],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Ok(None);
        }
        Ok(Some(count_unread_in_conn(&conn, recipient_user_id)?))
    }

    /// 보존 기간이 지난 알림을 최대 `batch_limit`건 삭제한다 (`BL-NOTIF-009`).
    pub(crate) fn purge_expired_notifications_inner(
        &self,
        cutoffs: &NotificationRetentionCutoffs,
    ) -> Result<u64, StorageError> {
        let conn = self.lock_conn();
        let deleted = conn
            .execute(
                "DELETE FROM notifications WHERE id IN (
                   SELECT id FROM notifications
                   WHERE (archived_at IS NOT NULL AND archived_at < ?2)
                      OR (archived_at IS NULL AND read_at IS NOT NULL AND read_at < ?1)
                      OR (read_at IS NULL AND updated_at < ?3)
                   LIMIT ?4
                 )",
                params![
                    cutoffs.read_before,
                    cutoffs.archived_before,
                    cutoffs.unread_before,
                    i64::from(cutoffs.batch_limit),
                ],
            )
            .map_err(map_sqlite_err)?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    /// 사용자의 알림 수신 설정 행을 모두 조회한다 (`BL-NOTIF-010`).
    pub(crate) fn list_notification_preferences_inner(
        &self,
        user_id: &str,
    ) -> Result<Vec<NotificationPreference>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT workspace_id, category, in_app_enabled
                 FROM notification_preferences
                 WHERE user_id = ?1
                 ORDER BY workspace_id ASC, category ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![user_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut items = Vec::new();
        for row in rows {
            let (workspace_id, category, enabled) = row.map_err(map_sqlite_err)?;
            items.push(NotificationPreference {
                workspace_id,
                category: NotificationCategory::parse(&category)?,
                in_app_enabled: enabled != 0,
            });
        }
        Ok(items)
    }

    /// 수신 설정을 단일 트랜잭션으로 UPSERT 한다 (`BL-NOTIF-010`).
    pub(crate) fn put_notification_preferences_inner(
        &self,
        user_id: &str,
        items: &[NotificationPreference],
        now: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO notification_preferences
                        (user_id, workspace_id, category, in_app_enabled, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(user_id, workspace_id, category)
                     DO UPDATE SET in_app_enabled = excluded.in_app_enabled,
                                   updated_at = excluded.updated_at",
                )
                .map_err(map_sqlite_err)?;
            for item in items {
                stmt.execute(params![
                    user_id,
                    item.workspace_id,
                    item.category.as_str(),
                    i64::from(item.in_app_enabled),
                    now,
                ])
                .map_err(map_sqlite_err)?;
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    /// 엔티티 참여자(담당자와 기존 댓글 작성자)의 사용자 ID를 조회한다 (`BL-NOTIF-005`).
    ///
    /// 담당자는 `users.id`이면 그대로, `resources.id`이면 연동 계정(`linked_user_id`)으로 변환한다.
    pub(crate) fn list_entity_participant_user_ids_inner(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        include_commenters: bool,
    ) -> Result<Vec<String>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT user_id FROM (
                    SELECT ea.assignee_ref AS user_id FROM entity_assignees ea
                    WHERE ea.plan_id = ?1 AND ea.entity_type = ?2 AND ea.entity_id = ?3
                      AND ea.deleted_seq IS NULL
                      AND EXISTS (SELECT 1 FROM users u WHERE u.id = ea.assignee_ref)
                    UNION
                    SELECT r.linked_user_id FROM entity_assignees ea
                    JOIN resources r ON r.id = ea.assignee_ref
                    WHERE ea.plan_id = ?1 AND ea.entity_type = ?2 AND ea.entity_id = ?3
                      AND ea.deleted_seq IS NULL AND r.linked_user_id IS NOT NULL
                    UNION
                    SELECT c.author_user_id FROM comments c
                    WHERE ?4 = 1 AND c.plan_id = ?1 AND c.entity_type = ?2 AND c.entity_id = ?3
                      AND c.deleted_seq IS NULL AND c.author_user_id IS NOT NULL
                 )
                 ORDER BY user_id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                params![
                    plan_id,
                    entity_type,
                    entity_id,
                    i64::from(include_commenters)
                ],
                |r| r.get::<_, String>(0),
            )
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    /// WBS 작업의 패치 전 값을 조회한다 (`BL-NOTIF-005`), 존재하지 않는 ID는 결과에서 빠진다.
    pub(crate) fn get_wbs_task_notification_snapshots_inner(
        &self,
        plan_id: &str,
        task_ids: &[String],
    ) -> Result<Vec<WbsTaskNotificationSnapshot>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare_cached(
                "SELECT id, name, percent_complete, duration, deadline, constraint_date
                 FROM wbs_tasks
                 WHERE plan_id = ?1 AND id = ?2 AND deleted_seq IS NULL",
            )
            .map_err(map_sqlite_err)?;
        let mut out = Vec::with_capacity(task_ids.len());
        for task_id in task_ids {
            let row = stmt
                .query_row(params![plan_id, task_id], |r| {
                    Ok(WbsTaskNotificationSnapshot {
                        task_id: r.get(0)?,
                        name: r.get(1)?,
                        percent_complete: r.get(2)?,
                        duration: r.get(3)?,
                        deadline: r.get(4)?,
                        constraint_date: r.get(5)?,
                    })
                })
                .optional()
                .map_err(map_sqlite_err)?;
            if let Some(snapshot) = row {
                out.push(snapshot);
            }
        }
        Ok(out)
    }

    /// 플랜 가시성(`workspace` vs `private`)을 준수하여 알림을 받을 수 있는 활성 수신자 ID 목록을 반환한다.
    pub(crate) fn list_plan_notification_recipients_inner(
        &self,
        plan_id: &str,
        exclude_user_id: Option<&str>,
    ) -> Result<Vec<String>, StorageError> {
        let conn = self.lock_conn();
        let plan_meta: Option<(String, String)> = conn
            .query_row(
                "SELECT workspace_id, visibility FROM plans
                 WHERE id = ?1 AND trashed_at IS NULL AND lifecycle != 'trashed'",
                params![plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((workspace_id, visibility)) = plan_meta else {
            return Ok(Vec::new());
        };

        let mut recipients = Vec::new();
        if visibility == "private" {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT user_id FROM (
                        SELECT user_id FROM plan_members WHERE plan_id = ?1
                        UNION
                        SELECT user_id FROM workspace_members
                        WHERE workspace_id = ?2 AND status = 'active' AND role IN ('owner', 'admin')
                     )
                     WHERE (?3 IS NULL OR user_id != ?3)
                     ORDER BY user_id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, workspace_id, exclude_user_id], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                recipients.push(row.map_err(map_sqlite_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT user_id FROM (
                        SELECT user_id FROM plan_members WHERE plan_id = ?1
                        UNION
                        SELECT user_id FROM workspace_members
                        WHERE workspace_id = ?2 AND status = 'active' AND role != 'guest'
                     )
                     WHERE (?3 IS NULL OR user_id != ?3)
                     ORDER BY user_id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, workspace_id, exclude_user_id], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                recipients.push(row.map_err(map_sqlite_err)?);
            }
        }

        Ok(recipients)
    }
}
