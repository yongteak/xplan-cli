-- =============================================================================
-- XPlanner v2 마이그레이션 0002: CLI 클라이언트 유형 분리(client_type) 및 Human Key 채번 확장
-- 대상 엔진: SQLite 3.45+ / PostgreSQL 15+ 공용 이식 DDL
-- 선행 마이그레이션: 0001_init.sql
-- =============================================================================

-- 1. 기기 연결 인증 세션(device_auths)에 클라이언트 유형 및 요청 권한 범위 컬럼 추가
--    CLI('cli')와 데스크톱 앱('desktop')의 승인 UI 문구, 감사 로그, 발급 토큰 권한 범위를 분리한다.
ALTER TABLE device_auths ADD COLUMN
  client_type           TEXT    NOT NULL DEFAULT 'desktop' -- 연결 요청 클라이언트 유형: cli(터미널 CLI) 또는 desktop(데스크톱 앱) (예: 'cli', 'desktop')
                        CHECK (client_type IN ('cli','desktop'));

ALTER TABLE device_auths ADD COLUMN
  requested_scopes_json TEXT    NOT NULL DEFAULT '["read","write"]' -- 기기 로그인 시 요청한 PAT 권한 범위 JSON 배열(승인 화면 경고 배지 기준) (예: '["read","write"]', '["read","write","admin"]')
                        CHECK (json_valid(requested_scopes_json));

-- 2. 개인 액세스 토큰(personal_access_tokens)에 클라이언트 유형 및 기기명 컬럼 추가
--    계정 설정에서 CLI 기기 토큰, 데스크톱 기기 토큰, 수동 발급 PAT를 분리 조회하고 개별 폐기한다.
ALTER TABLE personal_access_tokens ADD COLUMN
  client_type           TEXT    NOT NULL DEFAULT 'pat'     -- 토큰 발급 주체 분류: pat(수동 발급), cli(xplanner login), desktop(데스크톱 앱 로그인) (예: 'cli', 'desktop', 'pat')
                        CHECK (client_type IN ('pat','cli','desktop'));

ALTER TABLE personal_access_tokens ADD COLUMN
  device_name           TEXT    NULL;                      -- 기기 로그인으로 발급된 경우 표시 기기명, 수동 PAT는 NULL (예: 'MacBook Pro (darwin-arm64)', NULL)

CREATE INDEX idx_pat_user_client_type
  ON personal_access_tokens(user_id, client_type)
  WHERE revoked_at IS NULL;

-- 3. 실행 작업(execution_tasks) Human Key 채번 컬럼(seq) 추가 (TASK-12 -> 12)
--    기존 활성 행 호환을 위해 NULL 허용으로 추가하고, 마이그레이션 백필 및 신규 생성 시 execution_task_counters에서 원자 채번한다.
ALTER TABLE execution_tasks ADD COLUMN
  seq                   INTEGER NULL                       -- 플랜 내 실행 작업 일련번호(Human Key 'TASK-<seq>' 생성 기준, 1 이상의 양의 정수) (예: 1, 12, 45)
                        CHECK (seq IS NULL OR seq >= 1);

CREATE UNIQUE INDEX idx_execution_tasks_plan_seq
  ON execution_tasks(plan_id, seq)
  WHERE seq IS NOT NULL;

-- 4. 실행 작업 채번용 독립 카운터 테이블 (0001_init.sql의 plan_counters.scope CHECK 제약을 무중단 보존하기 위한 보조 테이블)
CREATE TABLE execution_task_counters (
  plan_id               TEXT    PRIMARY KEY                -- 소속 플랜 ID -> plans.id, 플랜 삭제 시 연쇄 삭제 (예: '01JFA120PLAN00000000000001')
                        REFERENCES plans(id) ON DELETE CASCADE,
  next_seq              INTEGER NOT NULL DEFAULT 1         -- 다음에 발급할 실행 작업 양의 정수 일련번호, 1 이상 (예: 1, 13)
                        CHECK (next_seq >= 1),
  updated_at            TEXT    NOT NULL                   -- 마지막 채번 시각, UTC RFC3339 문자열 (예: '2026-12-17T09:00:00.000Z')
);

-- 5. WBS 작업(wbs_tasks) 선택적 사용자 고정 코드(custom_code) 추가
--    기본 Human Key는 트리 순번 기반 'WBS-1.2'를 사용하며, 필요 시 플랜 내 고유한 외부 고정 코드 매핑을 지원한다.
ALTER TABLE wbs_tasks ADD COLUMN
  custom_code           TEXT    NULL;                      -- 플랜 내 선택적 고정 WBS 코드(미지정 시 계층 순번 WBS-1.2 자동 산출) (예: NULL, 'WBS-BE-01')

CREATE UNIQUE INDEX idx_wbs_tasks_plan_custom_code
  ON wbs_tasks(plan_id, custom_code)
  WHERE custom_code IS NOT NULL AND deleted_seq IS NULL;
