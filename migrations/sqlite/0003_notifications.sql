-- =============================================================================
-- XPlanFlow v2 마이그레이션 0003: 개인 알림 수신함(notifications) 및 수신 설정(notification_preferences)
-- 대상 엔진: SQLite 3.45+ / PostgreSQL 15+ 공용 이식 DDL
-- 선행 마이그레이션: 0001_init.sql, 0002_cli_client_type_and_keys.sql
-- =============================================================================

-- 1. 수신자별 개인 알림 수신함 (Fan-out on Write)
--    수신자별 읽음(read_at), 보관(archived_at), 멱등 중복 방지(dedupe_key), S4 민감도 격리를 보장한다.
CREATE TABLE notifications (
  id                TEXT    PRIMARY KEY,                           -- 알림 전역 고유 식별자(ULID) (예: '01JFA900NOTIF0000000000001')
  recipient_user_id TEXT    NOT NULL                               -- 알림 수신 사용자 ID -> users.id, 사용자 삭제 시 연쇄 삭제 (예: '01JFA100USER00000000000002')
                            REFERENCES users(id) ON DELETE CASCADE,
  workspace_id      TEXT    NULL                                   -- 소속 워크스페이스 ID -> workspaces.id, 전역 알림은 NULL (예: '01JFA110WS0000000000000001', NULL)
                            REFERENCES workspaces(id) ON DELETE CASCADE,
  plan_id           TEXT    NULL                                   -- 연결된 플랜 ID -> plans.id, 클릭 시 딥링크 이동 대상 (예: '01JFA120PLAN00000000000001', NULL)
                            REFERENCES plans(id) ON DELETE CASCADE,
  category          TEXT    NOT NULL                               -- 알림 대분류: delay | progress | mention | assignment | gate | invite | system (예: 'progress', 'delay')
                            CHECK (category IN ('delay','progress','mention','assignment','gate','invite','system')),
  event_type        TEXT    NOT NULL,                              -- 세부 이벤트 코드 (예: 'task.progress_updated', 'schedule.baseline_slipped', 'task.assigned', 'comment.created', 'invite.received')
  actor_user_id     TEXT    NULL                                   -- 이벤트를 발생시킨 사용자 ID -> users.id, 시스템 이벤트는 NULL (예: '01JFA100USER00000000000001', NULL)
                            REFERENCES users(id) ON DELETE SET NULL,
  entity_type       TEXT    NULL,                                  -- 딥링크 대상 엔티티 종류 (예: 'wbs_task', 'execution_task', 'qa_gate', 'record', 'document', 'invite', NULL)
  entity_id         TEXT    NULL,                                  -- 딥링크 대상 엔티티 ID (예: '01JFA130TASK00000000000001', NULL)
  dedupe_key        TEXT    NULL,                                  -- 중복 알림 폭탄 방지 멱등 UPSERT 키, NULL이면 매번 신규 행 생성 (예: 'progress:01PLAN:01TASK:2026-12-17', NULL)
  payload_json      TEXT    NOT NULL DEFAULT '{}'                  -- 다국어 렌더링용 구조화 메타데이터 JSON 객체 (예: '{"title":"GAP 분석","prevPct":20,"nextPct":40}')
                            CHECK (json_valid(payload_json)),
  sensitivity       TEXT    NOT NULL DEFAULT 'normal'              -- 데이터 민감도 등급: normal | s4_financial | private_doc (예: 'normal', 's4_financial')
                            CHECK (sensitivity IN ('normal','s4_financial','private_doc')),
  read_at           TEXT    NULL,                                  -- 읽음 처리 시각(UTC RFC3339), NULL이면 미읽음 상태 (예: NULL, '2026-12-17T09:15:00.000Z')
  archived_at       TEXT    NULL,                                  -- 보관/숨김 처리 시각(UTC RFC3339), NULL이면 활성 수신함 표시 (예: NULL, '2026-12-17T10:00:00.000Z')
  created_at        TEXT    NOT NULL,                              -- 최초 생성 시각, UTC RFC3339 문자열 (예: '2026-12-17T09:00:00.000Z')
  updated_at        TEXT    NOT NULL                               -- 마지막 갱신 또는 멱등 UPSERT 시각, UTC RFC3339 문자열 (예: '2026-12-17T09:10:00.000Z')
);

-- 수신자별 활성 수신함 목록 및 미읽음 배지 카운트 고속 조회 인덱스
CREATE INDEX idx_notifications_recipient_inbox
  ON notifications(recipient_user_id, archived_at, read_at, updated_at DESC);

-- 수신자별 멱등 UPSERT 고유 인덱스 (dedupe_key가 지정된 경우 당일 동일 사건을 1건으로 병합)
CREATE UNIQUE INDEX idx_notifications_recipient_dedupe
  ON notifications(recipient_user_id, dedupe_key)
  WHERE dedupe_key IS NOT NULL;

-- 2. 사용자별 알림 수신 설정
--    워크스페이스 단위 또는 전역('*') 단위로 카테고리별 인앱 알림 수신 여부를 제어한다.
CREATE TABLE notification_preferences (
  user_id           TEXT    NOT NULL                               -- 대상 사용자 ID -> users.id, 사용자 삭제 시 연쇄 삭제 (예: '01JFA100USER00000000000001')
                            REFERENCES users(id) ON DELETE CASCADE,
  workspace_id      TEXT    NOT NULL DEFAULT '*'                   -- 대상 워크스페이스 ID 또는 전역 기본값 '*' (예: '*', '01JFA110WS0000000000000001')
                            CHECK (length(workspace_id) > 0),
  category          TEXT    NOT NULL                               -- 설정 대상 알림 카테고리 (예: 'progress', 'delay', 'mention')
                            CHECK (category IN ('delay','progress','mention','assignment','gate','invite','system')),
  in_app_enabled    INTEGER NOT NULL DEFAULT 1                     -- 인앱 알림 수신 여부 불리언: 1=수신, 0=음소거 (예: 1, 0)
                            CHECK (in_app_enabled IN (0, 1)),
  updated_at        TEXT    NOT NULL,                              -- 마지막 설정 변경 시각, UTC RFC3339 문자열 (예: '2026-12-17T09:00:00.000Z')
  PRIMARY KEY (user_id, workspace_id, category)
);
