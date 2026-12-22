-- =============================================================================
-- XPlanner v2 순수(Greenfield) SQLite 초기 스키마 (0001_init.sql)
--
-- [설계 원칙]
-- 1. SQLite(WAL) 1차 구현 + 추후 PostgreSQL 전환 호환 공용 규약
--    - PK: 전역 유일 ULID/UUIDv7 문자열 (TEXT PRIMARY KEY)
--    - 시각: UTC RFC3339 문자열 (TEXT, 예: '2026-12-17T05:30:00.000Z')
--    - 불리언: INTEGER (0=false, 1=true) CHECK (... IN (0,1))
--    - 배열(TEXT[]) 금지 -> 정규화 조인 테이블 또는 CHECK(json_valid(...)) JSON 사용
-- 2. 동시성·히스토리·증분 동기화·머지 공통 메타 컬럼
--    - row_version: 행 단위 낙관적 버전 (1부터 단조 증가)
--    - updated_seq: 플랜 내 변경 총순서(plans.current_seq) 기준 마지막 수정 시퀀스
--    - deleted_seq: Soft Delete(Tombstone) 시점 시퀀스 (NULL이면 활성 행)
-- 3. 파일 업로드 정책: DB에 BLOB 바이트를 저장하지 않고 local/s3 스토리지 키와 메타만 기록
-- 4. S4 민감 재무 격리: finance_* 접두사 테이블로 물리 분리 (cost.view 권한 필수)
-- =============================================================================

PRAGMA foreign_keys = ON;

-- =============================================================================
-- 0. 스키마 마이그레이션 이력 관리
--    적용된 SQL 마이그레이션 버전을 추적하며 다운그레이드·중복 실행을 방지한다.
-- =============================================================================
CREATE TABLE IF NOT EXISTS schema_migrations (
  version       INTEGER PRIMARY KEY,                  -- 단조 증가 마이그레이션 버전 번호 (예: 1, 2, 3)
  name          TEXT    NOT NULL,                     -- 마이그레이션 식별 파일명 (예: '0001_init.sql')
  checksum      TEXT    NOT NULL,                     -- SQL 원문의 SHA-256 16진수 해시, 변조 감지용 (예: 'a3f5c9...9e01')
  applied_at    TEXT    NOT NULL                      -- 마이그레이션 적용 완료 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- =============================================================================
-- 1. 계정 · 인증 · 세션 · PAT (Personal Access Token) · 기기 인증
--    참고: 데스크탑 로컬 단일 `.db` 백업 시 비밀 토큰은 별도 OS 키체인에 격리한다(A8.1).
-- =============================================================================

-- 시스템 사용자 계정 마스터 테이블 (프로필·UI 설정·X17 탈퇴 유예 포함)
CREATE TABLE users (
  id                     TEXT    PRIMARY KEY,                -- 사용자 전역 고유 ULID (예: '01JFA100USER00000000000001')
  email                  TEXT    NOT NULL UNIQUE,            -- 로그인용 소문자 정규화 이메일 주소 (예: 'pm.kim@company.co.kr')
  password_hash          TEXT    NULL,                       -- Argon2id 비밀번호 해시, SSO 전용 계정은 NULL (예: '$argon2id$v=19$m=19456,t=2,p=1$...')
  recovery_key_hash      TEXT    NULL,                       -- 1줄 복구 키('XPL-XXXXX-...') 정규화 문자열의 Argon2id 해시, 평문 저장 금지 (예: '$argon2id$v=19$m=19456,t=2,p=1$...')
  recovery_rotated_at    TEXT    NULL,                       -- 복구 키 최초 발급 또는 재발급(회전) 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  display_name           TEXT    NOT NULL,                   -- 화면 표시 이름 (예: '김철수 PM')
  title                  TEXT    NULL,                       -- 직책/직함, 미입력 시 NULL (예: '수석 PM', 'Tech Lead')
  affiliation            TEXT    NULL,                       -- 소속 조직/부서/회사명, 미입력 시 NULL (예: '플랫폼개발본부')
  avatar_url             TEXT    NULL,                       -- 프로필 이미지 URL 또는 스토리지 경로, 미설정 시 NULL (예: 'https://cdn.corp.local/avatars/u01.png')
  theme                  TEXT    NOT NULL DEFAULT 'system'   -- UI 테마 설정: system(OS 추종) | light(밝음) | dark(어두움) (예: 'system')
                         CHECK (theme IN ('system','light','dark')),
  locale                 TEXT    NOT NULL DEFAULT 'ko'       -- 선호 표시 언어: ko(한국어) | en(영어) (예: 'ko')
                         CHECK (locale IN ('ko','en')),
  my_tasks_assignee      TEXT    NULL,                       -- '/tasks' 내 작업 화면의 기본 담당자 필터명, 미설정 시 NULL (예: '김철수 PM')
  status                 TEXT    NOT NULL DEFAULT 'active'   -- 계정 상태: active(활성) | disabled(비활성) | deleted(탈퇴) (예: 'active')
                         CHECK (status IN ('active','disabled','deleted')),
  deletion_requested_at  TEXT    NULL,                       -- X17 계정 삭제 요청 시각, 미요청 시 NULL, UTC RFC3339 (예: NULL, '2026-12-20T09:00:00.000Z')
  deletion_scheduled_for TEXT    NULL,                       -- X17 30일 유예 후 영구 삭제 예정 시각, 미요청 시 NULL, UTC RFC3339 (예: NULL, '2027-01-19T09:00:00.000Z')
  created_at             TEXT    NOT NULL,                   -- 계정 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at             TEXT    NOT NULL                    -- 마지막 프로필/상태 수정 시각, UTC RFC3339 (예: '2026-12-17T06:10:00.000Z')
);

-- 웹·데스크탑 클라이언트의 리프레시 토큰 기반 로그인 세션 테이블
CREATE TABLE auth_sessions (
  id              TEXT    PRIMARY KEY,                -- 세션 고유 ULID (예: '01JFA101SESS00000000000001')
  user_id         TEXT    NOT NULL                    -- 소유 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE CASCADE,
  refresh_hash    TEXT    NOT NULL UNIQUE,            -- 리프레시 토큰 원문의 SHA-256 해시, 평문 저장 금지 (예: '9f86d081884c7d659a2feaa0c55ad015...')
  device_label    TEXT    NULL,                       -- 로그인 기기/브라우저 식별 라벨 (예: 'MacBook Pro · Chrome 131')
  ip_address      TEXT    NULL,                       -- 최초 발급 클라이언트 IP 주소 (예: '10.20.30.45')
  expires_at      TEXT    NOT NULL,                   -- 세션 만료 시각, UTC RFC3339 (예: '2027-01-16T05:30:00.000Z')
  revoked_at      TEXT    NULL,                       -- 로그아웃·강제 만료 시각, 유효 세션은 NULL (예: NULL, '2026-12-20T09:00:00.000Z')
  created_at      TEXT    NOT NULL                    -- 세션 발급 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_auth_sessions_user ON auth_sessions(user_id);

-- CLI·데스크탑·MCP·CI 자동화용 개인 액세스 토큰(PAT, 'xp_pat_' 표준 접두사) 테이블
CREATE TABLE personal_access_tokens (
  id              TEXT    PRIMARY KEY,                -- PAT 고유 ULID (예: '01JFA103PAT000000000000001')
  user_id         TEXT    NOT NULL                    -- 발급 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE CASCADE,
  name            TEXT    NOT NULL,                   -- 사용자가 지정한 토큰 용도명 (예: '사내 CI 리포트 추출용')
  token_prefix    TEXT    NOT NULL                    -- UI 식별용 토큰 앞자리 접두사('xp_pat_' 필수 시작) (예: 'xp_pat_9a2f1c0')
                  CHECK (token_prefix LIKE 'xp_pat_%'),
  token_hash      TEXT    NOT NULL UNIQUE,            -- 전체 PAT 원문의 SHA-256 해시, 평문 저장 금지 (예: 'e3b0c44298fc1c149afbf4c8996fb924...')
  scopes_json     TEXT    NOT NULL DEFAULT '["read"]' -- 허용 권한 범위 JSON 배열 (예: '["plan:read","plan:write","mcp:read"]')
                  CHECK (json_valid(scopes_json)),
  last_used_at    TEXT    NULL,                       -- 마지막 API 호출 시각, 미사용 시 NULL, UTC RFC3339 (예: '2026-12-17T08:15:22.000Z')
  expires_at      TEXT    NULL,                       -- 만료 시각, 무기한 토큰은 NULL, UTC RFC3339 (예: '2027-06-17T00:00:00.000Z')
  revoked_at      TEXT    NULL,                       -- 폐기 시각, 활성 토큰은 NULL, UTC RFC3339 (예: NULL)
  created_at      TEXT    NOT NULL                    -- 토큰 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_personal_access_tokens_user ON personal_access_tokens(user_id);

-- CLI·데스크탑 6자리 숫자 코드 기기 연결 승인 세션 테이블 (원문 토큰·코드 미저장)
CREATE TABLE device_auths (
  id                 TEXT    PRIMARY KEY,                -- 디바이스 인증 요청 고유 ULID (예: '01JFA102DEV000000000000001')
  device_name        TEXT    NOT NULL DEFAULT 'XPlanner Desktop', -- 연결 요청 기기 표시 이름 (예: 'XPlanner (MacBook Pro)')
  connect_token_hash TEXT    NOT NULL UNIQUE,            -- 브라우저 연결 URL 토큰('/connect?t=...')의 SHA-256 해시 (예: '4b227777d4dd1fc61c6f884f48641d02...')
  numeric_code_hash  TEXT    NULL,                       -- 웹 승인 시 발급된 6자리 숫자 코드의 SHA-256 해시, 승인 전 NULL (예: NULL, '8d969eef6ecad3c29a3a629280e686cf...')
  failed_attempts    INTEGER NOT NULL DEFAULT 0          -- 6자리 코드 오입력 누적 횟수(5회 이상 시 잠금) (예: 0, 2)
                     CHECK (failed_attempts >= 0),
  status             TEXT    NOT NULL DEFAULT 'pending'  -- 승인 상태: pending | approved | consumed | denied | locked | expired (예: 'pending')
                     CHECK (status IN ('pending','approved','consumed','denied','locked','expired')),
  approved_user_id   TEXT    NULL                        -- 웹에서 기기 연결을 승인한 사용자 ID, 대기 중에는 NULL -> users.id (예: '01JFA100USER00000000000001')
                     REFERENCES users(id) ON DELETE CASCADE,
  issued_pat_id      TEXT    NULL                        -- 코드 교환 완료 시 발급된 PAT ID, 미완료 시 NULL -> personal_access_tokens.id (예: NULL, '01JFA103PAT000000000000001')
                     REFERENCES personal_access_tokens(id) ON DELETE SET NULL,
  expires_at         TEXT    NOT NULL,                   -- 기기 연결 세션 만료 시각(보통 발급 후 10분), UTC RFC3339 (예: '2026-12-17T05:40:00.000Z')
  created_at         TEXT    NOT NULL                    -- 요청 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_device_auths_user ON device_auths(approved_user_id);

-- =============================================================================
-- 2. 워크스페이스 · 조직 · 팀 · 리소스
-- =============================================================================

-- 최상위 조직/팀 작업 공간(테넌트 경계) 테이블
CREATE TABLE workspaces (
  id                 TEXT PRIMARY KEY,                -- 워크스페이스 고유 ULID (예: '01JFA110WS0000000000000001')
  name               TEXT NOT NULL,                   -- 워크스페이스 이름 (예: '플랫폼개발본부')
  description        TEXT NULL,                       -- 워크스페이스 설명, 선택 입력 (예: '2026~2027 핵심 플랫폼 프로젝트 통합 일정 관리')
  icon               TEXT NULL,                       -- UI 아이콘 키 또는 이모지 (예: 'layers')
  color              TEXT NULL,                       -- 대표 테마 HEX 색상 코드 (예: '#2563EB')
  image_url          TEXT NULL,                       -- 워크스페이스 커스텀 로고/배너 이미지 URL, 미설정 시 NULL (예: NULL, 'https://cdn.corp.local/ws/w01.png')
  template           TEXT NOT NULL DEFAULT 'empty'    -- 초기 생성 템플릿 종류: empty | erp | robot | marketing (예: 'empty')
                     CHECK (template IN ('empty','erp','robot','marketing')),
  owner_user_id      TEXT NULL                        -- 워크스페이스 대표 소유자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                     REFERENCES users(id) ON DELETE SET NULL,
  policy_json        TEXT NOT NULL DEFAULT '{}'       -- 보안/운영 정책 JSON 객체 (예: '{"selfRateVisible":true,"allowPublicShare":false}')
                     CHECK (json_valid(policy_json)),
  doc_templates_json TEXT NOT NULL DEFAULT '[]'       -- 워크스페이스 공용 문서 템플릿 JSON 배열 (예: '[{"id":"tpl_1","title":"주간 회의록","blocks":[]}]')
                     CHECK (json_valid(doc_templates_json)),
  archived_at        TEXT NULL,                       -- 아카이브 시각, 활성 워크스페이스는 NULL, UTC RFC3339 (예: NULL, '2027-01-01T00:00:00.000Z')
  trashed_at         TEXT NULL,                       -- 휴지통 이동 시각, 정상/아카이브 시 NULL, UTC RFC3339 (예: NULL, '2027-02-01T00:00:00.000Z')
  created_at         TEXT NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at         TEXT NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- 워크스페이스 멤버십 및 역할 격자(guest < viewer < editor < admin < owner) 테이블
CREATE TABLE workspace_members (
  id                 TEXT    PRIMARY KEY,                -- 멤버십 행 고유 ULID (예: '01JFA111WSM000000000000001')
  workspace_id       TEXT    NOT NULL                    -- 소속 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                     REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id            TEXT    NOT NULL                    -- 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                     REFERENCES users(id) ON DELETE CASCADE,
  role               TEXT    NOT NULL                    -- 워크스페이스 역할: guest | viewer | editor | admin | owner (예: 'owner')
                     CHECK (role IN ('guest','viewer','editor','admin','owner')),
  member_type        TEXT    NOT NULL DEFAULT 'member'   -- 소속 구분: member(내부 정회원) | guest(외부 협업 게스트) (예: 'member')
                     CHECK (member_type IN ('member','guest')),
  status             TEXT    NOT NULL DEFAULT 'active'   -- 멤버십 상태: active(활성) | suspended(중지) | left(자진탈퇴) | removed(관리자제거) (예: 'active')
                     CHECK (status IN ('active','suspended','left','removed')),
  open_plan_ids_json TEXT    NOT NULL DEFAULT '[]'       -- 사용자가 현재 탭에 열어 둔 플랜 ID 목록 JSON 배열 (예: '["01JFA120PLAN00000000000001"]')
                     CHECK (json_valid(open_plan_ids_json)),
  active_plan_id     TEXT    NULL,                       -- 사용자가 마지막으로 활성화한 플랜 ID, 미선택 시 NULL (예: '01JFA120PLAN00000000000001')
  joined_at          TEXT    NOT NULL,                   -- 합류 완료 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  UNIQUE (workspace_id, user_id)
);
CREATE INDEX idx_ws_members_user ON workspace_members(user_id);
CREATE INDEX idx_ws_members_ws_status ON workspace_members(workspace_id, status);

-- 워크스페이스 산하 부서·스쿼드 팀 테이블
CREATE TABLE teams (
  id                 TEXT PRIMARY KEY,                -- 팀 고유 ULID (예: '01JFA112TEAM00000000000001')
  workspace_id       TEXT NOT NULL                    -- 소속 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                     REFERENCES workspaces(id) ON DELETE CASCADE,
  name               TEXT NOT NULL,                   -- 팀명 (예: '백엔드 코어팀')
  description        TEXT NULL,                       -- 팀 업무 설명 (예: 'Rust API 서버 및 일정 엔진 담당')
  leader_resource_id TEXT NULL,                       -- 팀장 리소스 ID(논리 참조 -> resources.id, 삭제 시 서비스가 NULL 정리) (예: '01JFA113RES000000000000001')
  color              TEXT NULL,                       -- 팀 배지 HEX 색상 (예: '#0EA5E9')
  icon               TEXT NULL,                       -- 팀 아이콘 키 (예: 'cpu')
  deleted_at         TEXT NULL,                       -- Soft Delete 시각, 활성 팀은 NULL (예: NULL)
  created_at         TEXT NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at         TEXT NOT NULL                    -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_teams_ws ON teams(workspace_id) WHERE deleted_at IS NULL;

-- 프로젝트에 배정 가능한 인력 리소스 디렉터리 (S4 단가는 finance_resource_rates에 물리 분리)
CREATE TABLE resources (
  id              TEXT    PRIMARY KEY,                -- 리소스 고유 ULID (예: '01JFA113RES000000000000001')
  workspace_id    TEXT    NOT NULL                    -- 소속 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                  REFERENCES workspaces(id) ON DELETE CASCADE,
  team_id         TEXT    NULL                        -- 소속 팀 ID -> teams.id (예: '01JFA112TEAM00000000000001')
                  REFERENCES teams(id) ON DELETE SET NULL,
  linked_user_id  TEXT    NULL                        -- 연동된 시스템 계정 ID, 미가입 외부 인력은 NULL -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE SET NULL,
  display_name    TEXT    NOT NULL,                   -- 리소스 표시 이름 (예: '이영희 수석')
  email           TEXT    NULL,                       -- 연락용 이메일 (예: 'yh.lee@company.co.kr')
  role_title      TEXT    NULL,                       -- 직무/역할 타이틀 (예: 'Senior Backend Engineer')
  employment_type TEXT    NOT NULL DEFAULT 'permanent'-- 고용 형태: permanent(정규) | freelance(프리랜서) | contract(계약) | partner(협력사) (예: 'permanent')
                  CHECK (employment_type IN ('permanent','freelance','contract','partner')),
  grade           TEXT    NULL,                       -- 등급/직급 (예: '특급', 'Senior', 'L5')
  skills_json     TEXT    NOT NULL DEFAULT '[]'       -- 보유 기술 태그 JSON 문자열 배열 (예: '["Rust","SQLite","PostgreSQL"]')
                  CHECK (json_valid(skills_json)),
  notes           TEXT    NULL,                       -- 비고 메모 (예: '2026년 4분기 50% 가용')
  is_active       INTEGER NOT NULL DEFAULT 1          -- 활성 배정 가능 여부: 1(활성), 0(비활성/퇴사) (예: 1)
                  CHECK (is_active IN (0,1)),
  account_deleted INTEGER NOT NULL DEFAULT 0          -- 연결되었던 사용자 계정 탈퇴 여부(X17 이력 보존용): 1(탈퇴됨), 0(정상) (예: 0, 1)
                  CHECK (account_deleted IN (0,1)),
  deleted_at      TEXT    NULL,                       -- Soft Delete 시각, 활성 행은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL                    -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_resources_ws ON resources(workspace_id) WHERE deleted_at IS NULL;

-- =============================================================================
-- 3. 플랜 메타 · 권한 · 서버 채번 · 초대/접근요청 · 외부 공유 · 개인 Chrome
-- =============================================================================

-- 개별 프로젝트 일정 플랜(간트 차트 루트 Aggregate) 테이블
CREATE TABLE plans (
  id                          TEXT    PRIMARY KEY,    -- 플랜 고유 ULID (예: '01JFA120PLAN00000000000001')
  workspace_id                TEXT    NOT NULL        -- 소속 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                              REFERENCES workspaces(id) ON DELETE CASCADE,
  name                        TEXT    NOT NULL,       -- 플랜/프로젝트 이름 (예: '차세대 ERP 2단계 구축')
  lifecycle                   TEXT    NOT NULL DEFAULT 'active' -- 수명 상태: active(진행) | done(완료·편집가능) | archived(읽기전용 보관) | trashed(휴지통) (예: 'active')
                              CHECK (lifecycle IN ('active','done','archived','trashed')),
  status_override             TEXT    NULL,           -- 수동 프로젝트 상태 표시 오버라이드, 자동 계산 시 NULL (예: 'on_track', 'at_risk', 'delayed')
  visibility                  TEXT    NOT NULL DEFAULT 'workspace' -- 공개 범위: private(초대 멤버만 D4) | workspace(워크스페이스 정회원 열람) (예: 'workspace')
                              CHECK (visibility IN ('private','workspace')),
  viewer_can_comment          INTEGER NOT NULL DEFAULT 0 -- 플랜 전역 viewer 댓글 작성 허용 여부(PRD2 §6.2 각주 10): 1(허용), 0(차단) (예: 0, 1)
                              CHECK (viewer_can_comment IN (0,1)),
  start_date                  TEXT    NOT NULL,       -- 프로젝트 기준 시작일, ISO YYYY-MM-DD (A1.1) (예: '2026-01-05')
  status_date                 TEXT    NOT NULL,       -- 진척·EVM 평가 기준일, ISO YYYY-MM-DD (예: '2026-12-17')
  calendar_json               TEXT    NOT NULL DEFAULT '{"workingDays":[false,true,true,true,true,true,false],"holidays":[]}'
                                                      -- 주간 영업 요일(일~토 7원소, 최소 1개 true A1.3)·공휴일·예외 영업일 JSON (예: '{"workingDays":[false,true,true,true,true,true,false],"holidays":[{"start":"2026-01-01","end":"2026-01-01","name":"신정"}]}')
                              CHECK (json_valid(calendar_json)),
  settings_json               TEXT    NOT NULL DEFAULT '{}'
                                                      -- 일정 엔진·플래너 보드·주간보고·권한 옵션 통합 JSON (예: '{"criticalThreshold":0,"defaultDuration":3,"recordConfirmByEditor":false,"planner":{"buckets":[],"labels":[],"customFields":[]}}')
                              CHECK (json_valid(settings_json)),
  active_baseline_snapshot_id TEXT    NULL,           -- 현재 간트에 비교 표시 중인 기준선 스냅샷 ID -> plan_snapshots.id (예: '01JFA190SNAP00000000000001')
  current_seq                 INTEGER NOT NULL DEFAULT 0, -- 플랜 내 단조 증가 변경 총순서(동시성·증분 동기화·OpLog 기준) (예: 0, 142)
  parent_plan_id              TEXT    NULL            -- What-If 시나리오 브랜치 원본 플랜 ID(Phase 4 훅), 메인 플랜은 NULL (예: NULL)
                              REFERENCES plans(id) ON DELETE SET NULL,
  forked_at_seq               INTEGER NULL,           -- 브랜치 분기 시점의 원본 플랜 current_seq, 메인 플랜은 NULL (예: NULL, 120)
  archived_at                 TEXT    NULL,           -- 아카이브 전환 시각, 비보관 시 NULL, UTC RFC3339 (예: NULL, '2027-01-15T00:00:00.000Z')
  trashed_at                  TEXT    NULL,           -- 휴지통 이동 시각(30일 후 영구 삭제 기준), 정상 시 NULL, UTC RFC3339 (예: NULL, '2027-02-01T00:00:00.000Z')
  created_by                  TEXT    NULL            -- 최초 생성 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                              REFERENCES users(id) ON DELETE SET NULL,
  updated_by                  TEXT    NULL            -- 최종 수정 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                              REFERENCES users(id) ON DELETE SET NULL,
  created_at                  TEXT    NOT NULL,       -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at                  TEXT    NOT NULL        -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:12:44.000Z')
);
CREATE INDEX idx_plans_ws ON plans(workspace_id, lifecycle);

-- 플랜별 세부 권한(RBAC 역할 + 4대 능력 플래그 + 임시 Break-Glass 관리자 만료) 테이블
CREATE TABLE plan_members (
  id                   TEXT    PRIMARY KEY,           -- 플랜 멤버십 고유 ULID (예: '01JFA121PM0000000000000001')
  plan_id              TEXT    NOT NULL               -- 대상 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                       REFERENCES plans(id) ON DELETE CASCADE,
  user_id              TEXT    NOT NULL               -- 대상 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                       REFERENCES users(id) ON DELETE CASCADE,
  role                 TEXT    NOT NULL               -- 플랜 역할 격자: viewer < contributor < editor < admin < owner (예: 'editor')
                       CHECK (role IN ('viewer','contributor','editor','admin','owner')),
  cap_cost_view        INTEGER NOT NULL DEFAULT 0     -- S4 민감 재무(예산·원가·단가) 조회 권한: 1(허용), 0(차단) (예: 0, 1)
                       CHECK (cap_cost_view IN (0,1)),
  cap_baseline_approve INTEGER NOT NULL DEFAULT 0     -- 기준선(Baseline) 승인·교체·삭제 권한(editor+): 1(허용), 0(차단) (예: 0, 1)
                       CHECK (cap_baseline_approve IN (0,1)),
  cap_export           INTEGER NOT NULL DEFAULT 0     -- Excel/JSON/화면 저장 내보내기 권한: 1(허용), 0(차단) (예: 1)
                       CHECK (cap_export IN (0,1)),
  cap_share_create     INTEGER NOT NULL DEFAULT 0     -- 외부 읽기 공유 링크 생성 권한: 1(허용), 0(차단) (예: 0)
                       CHECK (cap_share_create IN (0,1)),
  admin_grant_until    TEXT    NULL,                  -- X19/D4 Break-Glass 임시 접근 만료 시각(만료 시 접근 회수), 상시 멤버는 NULL, UTC RFC3339 (예: NULL, '2026-12-31T14:59:59.000Z')
  created_at           TEXT    NOT NULL,              -- 권한 부여 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at           TEXT    NOT NULL,              -- 권한 변경 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  UNIQUE (plan_id, user_id)
);
CREATE INDEX idx_plan_members_user ON plan_members(user_id);

-- 플랜 내 도메인별 사람이 읽는 일련번호(ISS-n, INTAKE-n, DOC-n) 서버 원자 채번 테이블
CREATE TABLE plan_counters (
  plan_id         TEXT    NOT NULL                    -- 대상 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  scope           TEXT    NOT NULL                    -- 채번 대상 스코프 (예: 'issue', 'risk', 'decision', 'policy', 'change', 'assumption', 'intake', 'document')
                  CHECK (scope IN ('issue','risk','decision','policy','change','assumption','intake','document')),
  next_seq        INTEGER NOT NULL DEFAULT 1          -- 다음에 발급할 양의 정수 일련번호 (예: 1, 42)
                  CHECK (next_seq >= 1),
  PRIMARY KEY (plan_id, scope)
);

-- 워크스페이스/플랜 지정 초대 및 링크 초대(8-state 생명주기) 테이블
CREATE TABLE plan_invites (
  id                  TEXT    PRIMARY KEY,                -- 초대 고유 ULID (예: '01JFA122INV000000000000001')
  workspace_id        TEXT    NOT NULL                    -- 대상 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                      REFERENCES workspaces(id) ON DELETE CASCADE,
  plan_id             TEXT    NULL                        -- 특정 플랜 초대 시 플랜 ID, 워크스페이스 전체 초대는 NULL -> plans.id (예: '01JFA120PLAN00000000000001')
                      REFERENCES plans(id) ON DELETE CASCADE,
  channel             TEXT    NOT NULL DEFAULT 'direct'   -- 초대 유입 채널: direct(지정 이메일) | link(공용 링크) (예: 'direct')
                      CHECK (channel IN ('direct','link')),
  email               TEXT    NULL,                       -- 초대 대상자 소문자 이메일, 공용 링크 초대는 NULL 가능 (예: 'dev.park@company.co.kr')
  member_type         TEXT    NOT NULL DEFAULT 'member'   -- 수락 시 부여할 멤버 유형: member(정회원) | guest(외부 게스트) (예: 'member')
                      CHECK (member_type IN ('member','guest')),
  role                TEXT    NOT NULL,                   -- 수락 시 부여할 역할명 (예: 'editor', 'contributor', 'viewer')
  cap_cost_view       INTEGER NOT NULL DEFAULT 0          -- 수락 시 부여할 S4 재무 조회 능력 플래그: 1(허용), 0(차단) (예: 0, 1)
                      CHECK (cap_cost_view IN (0,1)),
  cap_share_create    INTEGER NOT NULL DEFAULT 0          -- 수락 시 부여할 공유 링크 생성 능력 플래그: 1(허용), 0(차단) (예: 0, 1)
                      CHECK (cap_share_create IN (0,1)),
  cap_export          INTEGER NOT NULL DEFAULT 0          -- 수락 시 부여할 내보내기 능력 플래그: 1(허용), 0(차단) (예: 0, 1)
                      CHECK (cap_export IN (0,1)),
  cap_baseline_manage INTEGER NOT NULL DEFAULT 0          -- 수락 시 부여할 기준선 승인·관리 능력 플래그: 1(허용), 0(차단) (예: 0, 1)
                      CHECK (cap_baseline_manage IN (0,1)),
  status              TEXT    NOT NULL DEFAULT 'pending'  -- 8-state 초대 상태: pending | accepted | declined | revoked | expired | requested | approved | rejected (예: 'pending')
                      CHECK (status IN ('pending','accepted','declined','revoked','expired','requested','approved','rejected')),
  token_hash          TEXT    NOT NULL UNIQUE,            -- 초대 링크 토큰의 SHA-256 해시, 평문 저장 금지 (예: '7c4a8d09ca3762af61e59520943dc264...')
  invited_by          TEXT    NULL                        -- 초대한 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                      REFERENCES users(id) ON DELETE SET NULL,
  accepted_by         TEXT    NULL                        -- 초대를 실제 수락한 사용자 ID, 미수락 시 NULL -> users.id (예: NULL, '01JFA100USER00000000000002')
                      REFERENCES users(id) ON DELETE SET NULL,
  accepted_at         TEXT    NULL,                       -- 초대 수락 완료 시각, 대기 중에는 NULL, UTC RFC3339 (예: NULL)
  expires_at          TEXT    NOT NULL,                   -- 초대 만료 시각, UTC RFC3339 (예: '2026-12-24T05:30:00.000Z')
  created_at          TEXT    NOT NULL,                   -- 초대 발송 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at          TEXT    NOT NULL                    -- 마지막 상태 변경 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_plan_invites_ws_status ON plan_invites(workspace_id, status);

-- 워크스페이스 공용 초대 링크('/invite/t/:token') 관리 테이블 (회전·철회·도메인 제한)
CREATE TABLE workspace_invite_links (
  id                   TEXT    PRIMARY KEY,                -- 공용 초대 링크 고유 ULID (예: '01JFA124WIL000000000000001')
  workspace_id         TEXT    NOT NULL                    -- 대상 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                       REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash           TEXT    NOT NULL UNIQUE,            -- 예측 불가 공용 링크 토큰의 SHA-256 해시 (예: 'b10a8db164e0754105b7a99be72e3fe5...')
  token_hint           TEXT    NOT NULL DEFAULT '',        -- UI 표시용 토큰 뒷자리/앞자리 힌트 (예: 't_9a8f')
  default_role         TEXT    NOT NULL DEFAULT 'viewer'   -- 승인 시 기본 부여 역할: viewer | editor (예: 'viewer')
                       CHECK (default_role IN ('viewer','editor')),
  require_approval     INTEGER NOT NULL DEFAULT 1          -- 관리자 승인 대기(접근 요청) 필수 여부: 1(승인필수), 0(즉시합류) (예: 1)
                       CHECK (require_approval IN (0,1)),
  allowed_domains_json TEXT    NOT NULL DEFAULT '[]'       -- 허용 이메일 도메인 목록 JSON 배열, 빈 배열이면 정책 기본값 따름 (예: '["company.co.kr"]')
                       CHECK (json_valid(allowed_domains_json)),
  max_uses             INTEGER NULL                        -- 최대 사용 횟수 제한, 무제한은 NULL (예: NULL, 50)
                       CHECK (max_uses IS NULL OR max_uses >= 1),
  use_count            INTEGER NOT NULL DEFAULT 0          -- 현재까지 링크를 통한 요청/가입 누적 횟수 (예: 0, 12)
                       CHECK (use_count >= 0),
  expires_at           TEXT    NULL,                       -- 링크 만료 시각, 무기한은 NULL, UTC RFC3339 (예: '2027-01-17T00:00:00.000Z')
  revoked_at           TEXT    NULL,                       -- 회전/철회 시각, 활성 링크는 NULL, UTC RFC3339 (예: NULL)
  created_by           TEXT    NULL                        -- 링크 생성/회전 수행자 ID -> users.id (예: '01JFA100USER00000000000001')
                       REFERENCES users(id) ON DELETE SET NULL,
  created_at           TEXT    NOT NULL,                   -- 링크 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at           TEXT    NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_ws_invite_links_ws ON workspace_invite_links(workspace_id) WHERE revoked_at IS NULL;

-- 워크스페이스 공용 링크 접근 요청 · 3일 거절 쿨다운 · 이메일/도메인 차단 목록 테이블
CREATE TABLE workspace_access_requests (
  id                TEXT    PRIMARY KEY,                -- 접근 요청 고유 ULID (예: '01JFA125WAR000000000000001')
  workspace_id      TEXT    NOT NULL                    -- 대상 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                    REFERENCES workspaces(id) ON DELETE CASCADE,
  invite_link_id    TEXT    NULL                        -- 경유한 공용 초대 링크 ID -> workspace_invite_links.id (예: '01JFA124WIL000000000000001')
                    REFERENCES workspace_invite_links(id) ON DELETE SET NULL,
  requester_user_id TEXT    NULL                        -- 요청자 시스템 계정 ID, 미가입자면 NULL -> users.id (예: '01JFA100USER00000000000005')
                    REFERENCES users(id) ON DELETE SET NULL,
  requester_email   TEXT    NOT NULL,                   -- 요청자 소문자 정규화 이메일 (예: 'partner.choi@vendor.co.kr')
  requester_domain  TEXT    NOT NULL,                   -- 요청자 이메일 도메인(도메인 단위 차단 검사 키) (예: 'vendor.co.kr')
  message           TEXT    NULL,                       -- 요청자가 남긴 가입 사유 메모 (예: 'ERP 2단계 외주 QA 담당자입니다.')
  status            TEXT    NOT NULL DEFAULT 'requested'-- 처리 상태: requested(대기) | approved(승인) | rejected(거절·쿨다운) | blocked(차단) (예: 'requested')
                    CHECK (status IN ('requested','approved','rejected','blocked')),
  assigned_role     TEXT    NULL                        -- 승인 시 부여한 워크스페이스 역할: guest | viewer | editor | admin (예: NULL, 'viewer')
                    CHECK (assigned_role IS NULL OR assigned_role IN ('guest','viewer','editor','admin')),
  cooldown_until    TEXT    NULL,                       -- 거절 시 재요청 금지 만료 시각(기본 3일 쿨다운), 미적용 시 NULL, UTC RFC3339 (예: NULL, '2026-12-20T05:30:00.000Z')
  is_blocked        INTEGER NOT NULL DEFAULT 0          -- 차단 목록 등재 여부: 1(영구 차단), 0(정상) (예: 0, 1)
                    CHECK (is_blocked IN (0,1)),
  block_scope       TEXT    NULL                        -- 차단 적용 범위: email(단일 주소) | domain(도메인 전체) | user(계정 ID), 미차단 시 NULL (예: NULL, 'email', 'domain')
                    CHECK (block_scope IS NULL OR block_scope IN ('email','domain','user')),
  reviewed_by       TEXT    NULL                        -- 승인/거절/차단 처리 관리자 ID -> users.id (예: '01JFA100USER00000000000001')
                    REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at       TEXT    NULL,                       -- 검토 완료 시각, 대기 중에는 NULL, UTC RFC3339 (예: NULL, '2026-12-17T06:00:00.000Z')
  review_note       TEXT    NULL,                       -- 관리자 거절/차단 내부 사유 메모 (예: '미계약 외부 업체 도메인')
  created_at        TEXT    NOT NULL,                   -- 요청 접수 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at        TEXT    NOT NULL                    -- 최종 갱신 시각, UTC RFC3339 (예: '2026-12-17T06:00:00.000Z')
);
CREATE INDEX idx_ws_access_req_email  ON workspace_access_requests(workspace_id, requester_email, status);
CREATE INDEX idx_ws_access_req_domain ON workspace_access_requests(workspace_id, requester_domain, is_blocked);

-- 외부 이해관계자 열람용 플랜 읽기 전용 공유 링크 테이블 (S4 재무·댓글·내부메모 차단)
CREATE TABLE plan_shares (
  id                  TEXT    PRIMARY KEY,                -- 공유 링크 고유 ULID (예: '01JFA123SHR000000000000001')
  workspace_id        TEXT    NOT NULL                    -- 소속 워크스페이스 ID(WS 관리자 전체 목록·철회용) -> workspaces.id (예: '01JFA110WS0000000000000001')
                      REFERENCES workspaces(id) ON DELETE CASCADE,
  plan_id             TEXT    NOT NULL                    -- 공유 대상 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                      REFERENCES plans(id) ON DELETE CASCADE,
  mode                TEXT    NOT NULL DEFAULT 'snapshot' -- 공유 방식: live(실시간 연동) | snapshot(생성 시점 고정 사본) (예: 'snapshot')
                      CHECK (mode IN ('live','snapshot')),
  access_mode         TEXT    NOT NULL DEFAULT 'link'     -- 접근 인증 방식: link(링크보유자) | password(비밀번호) | workspace(WS멤버) | email_code(이메일코드) (예: 'password')
                      CHECK (access_mode IN ('link','password','workspace','email_code')),
  token_hash          TEXT    NOT NULL UNIQUE,            -- 공유 URL 토큰('/s/:token')의 SHA-256 해시, 평문 저장 금지 (예: '5994471abb01112afcc18159f6cc74b4...')
  token_hint          TEXT    NOT NULL DEFAULT '',        -- UI 식별용 공유 토큰 마스킹 힌트 (예: 'sh_5994')
  password_hash       TEXT    NULL,                       -- access_mode='password'일 때 Argon2id 비밀번호 해시, 미사용 시 NULL (예: NULL, '$argon2id$v=19$...')
  label               TEXT    NOT NULL DEFAULT '',        -- 공유 목적 라벨 (예: '고객사 PM 주간 진행률 열람용')
  permissions_json    TEXT    NOT NULL DEFAULT '{}'       -- 허용 탭·담당자 표시·다운로드 등 공유 범위 설정 JSON (예: '{"tabs":["gantt","summary"],"includeAssignee":false,"includeDownload":false}')
                      CHECK (json_valid(permissions_json)),
  read_model_json     TEXT    NOT NULL DEFAULT '{}'       -- 마스킹 완료된 읽기 전용 공유 스냅샷/뷰 모델 JSON(S4 금액 키 금지) (예: '{"title":"차세대 ERP","tasks":[]}')
                      CHECK (json_valid(read_model_json)),
  include_ws_shortcut INTEGER NOT NULL DEFAULT 0          -- 공유 화면에 워크스페이스 이동 단축 버튼 표시 여부: 1(표시), 0(숨김) (예: 0)
                      CHECK (include_ws_shortcut IN (0,1)),
  max_views           INTEGER NULL                        -- 최대 열람 횟수 상한, 무제한은 NULL (예: NULL, 100)
                      CHECK (max_views IS NULL OR max_views >= 1),
  view_count          INTEGER NOT NULL DEFAULT 0          -- 6시간 중복 제거 적용 누적 고유 열람 수 (예: 0, 14)
                      CHECK (view_count >= 0),
  expires_at          TEXT    NULL,                       -- 링크 만료 시각, 무기한은 NULL, UTC RFC3339 (예: '2027-03-31T14:59:59.000Z')
  paused_at           TEXT    NULL,                       -- 일시 중지 시각(재개 시 NULL 복원), 활성 링크는 NULL, UTC RFC3339 (예: NULL)
  revoked_at          TEXT    NULL,                       -- 영구 회수 시각, 활성 링크는 NULL, UTC RFC3339 (예: NULL)
  created_by          TEXT    NULL                        -- 생성자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                      REFERENCES users(id) ON DELETE SET NULL,
  created_at          TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at          TEXT    NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_plan_shares_ws   ON plan_shares(workspace_id, created_at DESC);
CREATE INDEX idx_plan_shares_plan ON plan_shares(plan_id, created_at DESC);

-- 외부 공유 링크 열람 이력 및 6시간 중복 조회수 제거(Dedup) 추적 테이블
CREATE TABLE share_access_logs (
  id              TEXT    PRIMARY KEY,                -- 열람 로그 고유 ULID (예: '01JFA126SAL000000000000001')
  share_id        TEXT    NOT NULL                    -- 대상 공유 링크 ID -> plan_shares.id (예: '01JFA123SHR000000000000001')
                  REFERENCES plan_shares(id) ON DELETE CASCADE,
  session_key     TEXT    NOT NULL,                   -- 방문자 익명 세션/지문 해시(6시간 내 동일 키 재방문 조회수 미가산 기준) (예: 'sess_7f9a2b4c...')
  viewer_user_id  TEXT    NULL                        -- 로그인된 열람자 ID, 비로그인 방문자는 NULL -> users.id (예: NULL, '01JFA100USER00000000000002')
                  REFERENCES users(id) ON DELETE SET NULL,
  outcome         TEXT    NOT NULL DEFAULT 'ok'       -- 열람 결과: ok(정상) | password_required(비번요구) | bad_password(비번오류) | unavailable(만료·중지·초과) (예: 'ok')
                  CHECK (outcome IN ('ok','password_required','bad_password','unavailable')),
  counted_as_view INTEGER NOT NULL DEFAULT 1          -- 6시간 중복 제거 후 view_count 가산 여부: 1(신규조회 가산), 0(6h 중복 미가산) (예: 1, 0)
                  CHECK (counted_as_view IN (0,1)),
  ip_address      TEXT    NULL,                       -- 방문 클라이언트 IP 주소 (예: '203.0.113.10')
  accessed_at     TEXT    NOT NULL                    -- 열람 시도 시각, UTC RFC3339 (예: '2026-12-17T10:00:00.000Z')
);
CREATE INDEX idx_share_access_logs_dedup ON share_access_logs(share_id, session_key, accessed_at DESC);

-- 사용자 개인별 플랜 화면 상태(접힘/탭/줌) 테이블 — 타인 편집 및 current_seq와 완전 격리
CREATE TABLE plan_user_chrome (
  plan_id         TEXT    NOT NULL                    -- 대상 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  user_id         TEXT    NOT NULL                    -- 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE CASCADE,
  collapsed_json  TEXT    NOT NULL DEFAULT '[]'       -- 접어둔 WBS 요약 작업 ID 목록 JSON 배열 (예: '["01JFA130WBS000000000000001"]')
                  CHECK (json_valid(collapsed_json)),
  last_tab        TEXT    NULL,                       -- 마지막으로 열었던 화면 탭 키 (예: 'gantt', 'board', 'records', 'docs')
  ui_json         TEXT    NOT NULL DEFAULT '{}'       -- 간트 줌 레벨·컬럼 폭·표시 토글 등 개인 UI 옵션 JSON (예: '{"zoom":"week","showCriticalPath":true,"splitRatio":0.42}')
                  CHECK (json_valid(ui_json)),
  updated_at      TEXT    NOT NULL,                   -- 마지막 개인 화면 상태 저장 시각, UTC RFC3339 (예: '2026-12-17T09:00:00.000Z')
  PRIMARY KEY (plan_id, user_id)
);

-- =============================================================================
-- 4. WBS 일정 코어 (Fractional Indexing + 행 단위 패치 + Tombstone)
--    주의: CPM 파생 계산값(ES, EF, LS, LF, TF, FF, critical)은 저장하지 않고
--          입력값만 동기화해 양측에서 결정적으로 재계산한다(A2.4).
-- =============================================================================

-- WBS 트리 작업 행 테이블 (실제원가 S4는 finance_task_costs에 물리 분리)
CREATE TABLE wbs_tasks (
  id                   TEXT    PRIMARY KEY,           -- WBS 작업 고유 ULID (예: '01JFA130WBS000000000000001')
  plan_id              TEXT    NOT NULL               -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                       REFERENCES plans(id) ON DELETE CASCADE,
  parent_id            TEXT    NULL                   -- 상위 요약 작업 ID, 최상위 루트 작업은 NULL -> wbs_tasks.id (예: NULL, '01JFA130WBS000000000000001')
                       REFERENCES wbs_tasks(id) ON DELETE SET NULL,
  rank                 TEXT    NOT NULL,              -- 동일 parent_id 내 형제 정렬 키, Fractional Indexing (예: 'a0', 'a0V', 'a1')
  name                 TEXT    NOT NULL,              -- 작업명 (예: '백엔드 SQLite v2 스키마 구축')
  duration             INTEGER NOT NULL DEFAULT 1     -- 리프 작업 소요 영업일 수(0=마일스톤, 음수 불가 A2.4) (예: 0, 3, 10)
                       CHECK (duration >= 0),
  constraint_type      TEXT    NULL                   -- 일정 제약 유형: NULL(ASAP) | SNET(이후 시작) | MSO(지정일 시작) (예: NULL, 'SNET', 'MSO')
                       CHECK (constraint_type IS NULL OR constraint_type IN ('SNET','MSO')),
  constraint_date      TEXT    NULL,                  -- 제약 기준일, ISO YYYY-MM-DD (예: '2026-02-02')
  constraint_auto      INTEGER NULL                   -- 드래그/삽입 시 엔진이 자동 부여한 제약 여부: 1(자동), 0(수동), NULL (예: 0, 1)
                       CHECK (constraint_auto IS NULL OR constraint_auto IN (0,1)),
  deadline             TEXT    NULL,                  -- 목표 마감일(여유시간 경고 기준), ISO YYYY-MM-DD (예: '2026-03-15')
  percent_complete     REAL    NOT NULL DEFAULT 0     -- 작업 진척률(0.0 ~ 100.0) (예: 0, 45.5, 100)
                       CHECK (percent_complete >= 0 AND percent_complete <= 100),
  progress_method      TEXT    NOT NULL DEFAULT 'percent' -- 진척률 산정 방식: percent | 0/100 | 50/50 | milestone (예: 'percent')
                       CHECK (progress_method IN ('percent','0/100','50/50','milestone')),
  weight               REAL    NULL,                  -- 요약 작업 가중 진척 집계용 사용자 가중치, 기본 자동 계산 시 NULL (예: NULL, 2.5)
  assigned_resource_id TEXT    NULL                   -- 담당 리소스 ID -> resources.id (예: '01JFA113RES000000000000001')
                       REFERENCES resources(id) ON DELETE SET NULL,
  assignee_label       TEXT    NULL,                  -- 미등록 외부 담당자 자유 표기명, 리소스 연결 시 NULL (예: '외주 QA 파트너')
  planned_mm           REAL    NULL,                  -- 계획 투입 공수(Man-Month) (예: 0.5, 1.25)
  deliverable          TEXT    NULL,                  -- 산출물 명칭 (예: 'v2 ERD 및 마이그레이션 스크립트')
  acceptance           TEXT    NULL,                  -- 완료 수락 기준 요약 (예: 'cargo test 및 공리계 전수 검증 통과')
  note                 TEXT    NULL,                  -- 작업 메모/비고 (예: 'PostgreSQL 전환 대비 배열 타입 금지')
  external_ref         TEXT    NULL,                  -- 외부 이슈트래커 키 또는 URL (예: 'JIRA-1042')
  row_version          INTEGER NOT NULL DEFAULT 1,    -- 행 단위 낙관적 버전, 수정 시 +1 (예: 1, 7)
  updated_seq          INTEGER NOT NULL DEFAULT 0,    -- 마지막 수정 시점의 plans.current_seq (예: 142)
  deleted_seq          INTEGER NULL,                  -- Soft Delete(Tombstone) 시점의 시퀀스, 활성 행은 NULL (예: NULL, 180)
  created_at           TEXT    NOT NULL,              -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at           TEXT    NOT NULL               -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T08:40:00.000Z')
);
CREATE INDEX idx_wbs_tasks_tree ON wbs_tasks(plan_id, parent_id, rank) WHERE deleted_seq IS NULL;
CREATE INDEX idx_wbs_tasks_sync ON wbs_tasks(plan_id, updated_seq);

-- WBS 작업 간 선행-후행 의존성 DAG 간선 테이블 (비자기루프·비조상자손·비순환 A2.2~A2.3)
CREATE TABLE wbs_dependencies (
  id              TEXT    PRIMARY KEY,                -- 의존성 간선 고유 ULID (예: '01JFA131DEP000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  predecessor_id  TEXT    NOT NULL                    -- 선행 작업 ID -> wbs_tasks.id (예: '01JFA130WBS000000000000001')
                  REFERENCES wbs_tasks(id) ON DELETE CASCADE,
  successor_id    TEXT    NOT NULL                    -- 후행 작업 ID -> wbs_tasks.id (예: '01JFA130WBS000000000000002')
                  REFERENCES wbs_tasks(id) ON DELETE CASCADE,
  dep_type        TEXT    NOT NULL DEFAULT 'FS'       -- 의존 유형: FS(완료후시작) | SS(시작후시작) | FF(완료후완료) | SF(시작후완료) (예: 'FS')
                  CHECK (dep_type IN ('FS','SS','FF','SF')),
  lag             INTEGER NOT NULL DEFAULT 0,         -- 영업일 기준 지연(+양수) 또는 선행(-음수 Lead) 일수 (예: 0, 2, -1)
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1, 3)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 145)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 간선은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL,                   -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  CHECK (predecessor_id <> successor_id)              -- A2.2 자기 루프 원천 차단
);
CREATE UNIQUE INDEX uq_wbs_dep_pair ON wbs_dependencies(plan_id, predecessor_id, successor_id) WHERE deleted_seq IS NULL;
CREATE INDEX idx_wbs_dep_sync ON wbs_dependencies(plan_id, updated_seq);

-- =============================================================================
-- 5. 실행 작업 · QA Gate · 통합 체크리스트 · RAID · Intake · 문서
--    기존 JSONB 중첩 배열(comments, activity, checklist, gate_tags)을 완전 분리한다.
-- =============================================================================

-- 칸반/플래너식 실행 작업 카드 테이블
CREATE TABLE execution_tasks (
  id                     TEXT    PRIMARY KEY,         -- 실행 작업 고유 ULID (예: '01JFA140EXE000000000000001')
  plan_id                TEXT    NOT NULL             -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                         REFERENCES plans(id) ON DELETE CASCADE,
  title                  TEXT    NOT NULL,            -- 카드 제목 (예: '파일 업로드 S3 프리사인드 다운로드 검증')
  status                 TEXT    NOT NULL DEFAULT 'notStarted' -- 진행 상태: notStarted | inProgress | blocked | done (Gate 미통과 시 done 차단 A3.1) (예: 'inProgress')
                         CHECK (status IN ('notStarted','inProgress','blocked','done')),
  priority               TEXT    NULL                 -- 우선순위: urgent | important | medium | low, 미지정 시 NULL (예: 'important')
                         CHECK (priority IS NULL OR priority IN ('urgent','important','medium','low')),
  bucket_id              TEXT    NULL,                -- 칸반 버킷 ID(plans.settings_json 내 버킷 참조) (예: 'bkt_sprint_12')
  rank                   TEXT    NOT NULL,            -- 동일 버킷 내 카드 정렬 키, Fractional Indexing (예: 'a0', 'a0M')
  start_date             TEXT    NULL,                -- 시작 예정일, ISO YYYY-MM-DD (예: '2026-12-18')
  due_date               TEXT    NULL,                -- 마감 기한일, ISO YYYY-MM-DD (예: '2026-12-24')
  completed_at           TEXT    NULL,                -- 완료 처리 시각, 미완료 시 NULL, UTC RFC3339 (예: NULL)
  notes                  TEXT    NULL,                -- 작업 상세 설명 본문(마크다운/텍스트) (예: 'MinIO 로컬 컨테이너로 통합 테스트 수행')
  show_checklist_on_card INTEGER NOT NULL DEFAULT 0   -- 칸반 카드 표면에 체크리스트 미리보기 표시 여부: 1(표시), 0(숨김) (예: 1)
                         CHECK (show_checklist_on_card IN (0,1)),
  cover_attachment_id    TEXT    NULL,                -- 카드 커버 이미지 첨부 ID -> attachments.id (예: NULL, '01JFA160ATT000000000000001')
  recurrence_json        TEXT    NULL                 -- 반복 생성 규칙 JSON, 단발성 작업은 NULL (예: '{"freq":"weekly","interval":1}')
                         CHECK (recurrence_json IS NULL OR json_valid(recurrence_json)),
  recurrence_of_id       TEXT    NULL                 -- 반복 생성 원본 작업 ID -> execution_tasks.id (예: NULL)
                         REFERENCES execution_tasks(id) ON DELETE SET NULL,
  custom_fields_json     TEXT    NOT NULL DEFAULT '{}' -- 사용자 정의 필드 값 맵 JSON (예: '{"env":"staging","storyPoints":5}')
                         CHECK (json_valid(custom_fields_json)),
  created_by             TEXT    NULL                 -- 생성자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                         REFERENCES users(id) ON DELETE SET NULL,
  row_version            INTEGER NOT NULL DEFAULT 1,  -- 행 단위 낙관적 버전 (예: 1, 4)
  updated_seq            INTEGER NOT NULL DEFAULT 0,  -- 마지막 수정 시점의 plans.current_seq (예: 150)
  deleted_seq            INTEGER NULL,                -- Soft Delete 시점의 시퀀스, 활성 카드는 NULL (예: NULL)
  created_at             TEXT    NOT NULL,            -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at             TEXT    NOT NULL             -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:10:00.000Z')
);
CREATE INDEX idx_exec_tasks_board ON execution_tasks(plan_id, bucket_id, rank) WHERE deleted_seq IS NULL;
CREATE INDEX idx_exec_tasks_sync  ON execution_tasks(plan_id, updated_seq);

-- 실행 작업의 QA/UAT/Spec/Security 검수 게이트 테이블 (공리 A3.1 Hard Lock 핵심 테이블)
CREATE TABLE gate_tags (
  id                TEXT    PRIMARY KEY,              -- 게이트 태그 고유 ULID (예: '01JFA141GATE00000000000001')
  plan_id           TEXT    NOT NULL                  -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                    REFERENCES plans(id) ON DELETE CASCADE,
  execution_task_id TEXT    NOT NULL                  -- 부착 대상 실행 작업 ID -> execution_tasks.id (예: '01JFA140EXE000000000000001')
                    REFERENCES execution_tasks(id) ON DELETE CASCADE,
  gate_type         TEXT    NOT NULL DEFAULT 'qa'     -- 검수 유형: qa | spec | uat | security | custom (예: 'qa')
                    CHECK (gate_type IN ('qa','spec','uat','security','custom')),
  required_role     TEXT    NULL,                     -- 판정 수행에 요구되는 담당 역할 라벨, 제한 없음은 NULL (예: NULL, 'qa', 'security')
  title             TEXT    NOT NULL,                 -- 게이트 명칭 (예: '보안 취약점 및 경로 순회 검증')
  status            TEXT    NOT NULL DEFAULT 'unverified' -- FSM 상태: unverified | ready | passed | failed (예: 'ready')
                    CHECK (status IN ('unverified','ready','passed','failed')),
  fail_reason       TEXT    NULL,                     -- 반려 사유, status='failed'일 때만 비어 있지 않은 값 허용(A3.1 무결함 사유 법칙) (예: NULL, 'UUID 키 검증 누락')
  verified_by       TEXT    NULL                      -- 최종 판정자 사용자 ID -> users.id (예: '01JFA100USER00000000000002')
                    REFERENCES users(id) ON DELETE SET NULL,
  verified_at       TEXT    NULL,                     -- 최종 판정 시각, UTC RFC3339 (예: NULL, '2026-12-19T04:00:00.000Z')
  rank              TEXT    NOT NULL,                 -- 동일 작업 내 게이트 정렬 키, Fractional Indexing (예: 'a0', 'a1')
  row_version       INTEGER NOT NULL DEFAULT 1,       -- 행 단위 낙관적 버전 (예: 1, 2)
  updated_seq       INTEGER NOT NULL DEFAULT 0,       -- 마지막 수정 시점의 plans.current_seq (예: 152)
  deleted_seq       INTEGER NULL,                     -- Soft Delete 시점의 시퀀스, 활성 게이트는 NULL (예: NULL)
  created_at        TEXT    NOT NULL,                 -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at        TEXT    NOT NULL,                 -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:15:00.000Z')
  CHECK (status = 'failed' OR fail_reason IS NULL)    -- A3.1: failed 이외 상태에 과거 fail_reason 잔존 금지
);
CREATE INDEX idx_gate_tags_task ON gate_tags(execution_task_id, rank) WHERE deleted_seq IS NULL;
CREATE INDEX idx_gate_tags_sync ON gate_tags(plan_id, updated_seq);

-- 실행 작업 및 QA Gate의 개별 체크리스트 항목 통합 테이블 (행 단위 동시 체크 지원)
CREATE TABLE checklist_items (
  id              TEXT    PRIMARY KEY,                -- 체크 항목 고유 ULID (예: '01JFA142CHK000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  owner_type      TEXT    NOT NULL                    -- 부모 유형: execution_task(일반 체크) | gate_tag(검수 기준 항목) (예: 'gate_tag')
                  CHECK (owner_type IN ('execution_task','gate_tag')),
  owner_id        TEXT    NOT NULL,                   -- 부모 엔티티 ULID (예: '01JFA141GATE00000000000001')
  label           TEXT    NOT NULL,                   -- 체크리스트 항목 내용 (예: '허용되지 않은 확장자(.exe) 업로드 400 차단 확인')
  state           TEXT    NOT NULL DEFAULT 'pending'  -- 항목 상태: pending | done(일반) | pass | fail | block(게이트 QA 판정) (예: 'pass')
                  CHECK (state IN ('pending','done','pass','fail','block')),
  dev_checked     INTEGER NOT NULL DEFAULT 0          -- 게이트 체크리스트의 개발자 사전 확인 완료 여부: 1(확인완료), 0(미확인) (예: 0, 1)
                  CHECK (dev_checked IN (0,1)),
  fail_reason     TEXT    NULL,                       -- 게이트 항목 fail/block 시 결함 사유, 그 외 상태는 NULL (예: NULL, '400 대신 500 반환')
  assignee        TEXT    NULL,                       -- 일반 실행 작업 체크 항목 담당자 표시명/식별자, 미지정 시 NULL (예: NULL, '이영희 수석')
  due_date        TEXT    NULL,                       -- 일반 실행 작업 체크 항목 마감일, ISO YYYY-MM-DD, 미지정 시 NULL (예: NULL, '2026-12-22')
  rank            TEXT    NOT NULL,                   -- 동일 부모 내 항목 정렬 키, Fractional Indexing (예: 'a0', 'a1')
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 153)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 항목은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:16:00.000Z')
);
CREATE INDEX idx_checklist_owner ON checklist_items(owner_type, owner_id, rank) WHERE deleted_seq IS NULL;
CREATE INDEX idx_checklist_sync  ON checklist_items(plan_id, updated_seq);

-- RAID 기록(이슈·리스크·결정·정책·변경요청·가정) 테이블 (A3.3 곱집합 제약 DB+Rust 이중 강제)
CREATE TABLE records (
  id              TEXT    PRIMARY KEY,                -- 기록 고유 ULID (예: '01JFA143REC000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  kind            TEXT    NOT NULL                    -- 기록 종류: issue | risk | decision | policy | change | assumption (예: 'decision')
                  CHECK (kind IN ('issue','risk','decision','policy','change','assumption')),
  seq             INTEGER NOT NULL,                   -- 종류별 플랜 내 일련번호(plan_counters 서버 채번, 예: DEC-12 -> 12) (예: 12)
  title           TEXT    NOT NULL,                   -- 기록 제목 (예: '간트 코어 동시성 모델로 Server-Authoritative OpLog 채택')
  author_user_id  TEXT    NULL                        -- 작성자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE SET NULL,
  status          TEXT    NOT NULL,                   -- kind별 허용 상태값(src/store/record-ops.ts RECORD_STATUSES 정합) (예: 'open', 'identified', 'accepted', 'applied')
  severity        TEXT    NULL                        -- 심각도 등급: high | medium | low, 미지정 시 NULL (예: 'high')
                  CHECK (severity IS NULL OR severity IN ('high','medium','low')),
  probability     INTEGER NULL                        -- 리스크 발생 확률(1~5), 비리스크는 NULL (예: NULL, 3)
                  CHECK (probability IS NULL OR (probability >= 1 AND probability <= 5)),
  impact_score    INTEGER NULL                        -- 리스크 영향 점수(1~5), 비리스크는 NULL (예: NULL, 4)
                  CHECK (impact_score IS NULL OR (impact_score >= 1 AND impact_score <= 5)),
  source          TEXT    NULL,                       -- 출처/발의 채널: client | internal | regulation | vendor (예: 'internal')
  due_date        TEXT    NULL,                       -- 조치 목표일/시행일, ISO YYYY-MM-DD (예: '2026-12-30')
  impacts_json    TEXT    NOT NULL DEFAULT '[]'       -- 영향 영역 태그 JSON 배열 (예: '["schedule","scope","cost","quality"]')
                  CHECK (json_valid(impacts_json)),
  sections_json   TEXT    NOT NULL DEFAULT '{}'       -- 종류별 본문 섹션(배경·대안·결론·대응계획 등) JSON 객체 (예: '{"context":"...","decision":"..."}')
                  CHECK (json_valid(sections_json)),
  supersedes_id   TEXT    NULL                        -- 이 결정/정책이 대체하는 과거 기록 ID -> records.id (예: NULL)
                  REFERENCES records(id) ON DELETE SET NULL,
  closed_at       TEXT    NULL,                       -- 종결 시각(종결 단계 상태 전이 시 설정, 재오픈/유효 시 NULL A3.3), UTC RFC3339 (예: NULL)
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 160)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 기록은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL,                   -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:20:00.000Z')
  UNIQUE (plan_id, kind, seq),
  CHECK (
    (kind = 'issue'      AND status IN ('open','inProgress','resolved','closed')) OR
    (kind = 'risk'       AND status IN ('identified','mitigating','occurred','closed')) OR
    (kind = 'decision'   AND status IN ('proposed','accepted','rejected','superseded')) OR
    (kind = 'policy'     AND status IN ('proposed','accepted','superseded','deprecated')) OR
    (kind = 'change'     AND status IN ('requested','reviewing','approved','rejected','applied')) OR
    (kind = 'assumption' AND status IN ('proposed','accepted','rejected','closed'))
  )
);
CREATE INDEX idx_records_list ON records(plan_id, kind, seq) WHERE deleted_seq IS NULL;
CREATE INDEX idx_records_sync ON records(plan_id, updated_seq);

-- 요구사항 접수 에어락(Intake) 테이블 (A3.2 실행 작업 전환 원자성 연동)
CREATE TABLE intakes (
  id                       TEXT    PRIMARY KEY,       -- 요구사항 고유 ULID (예: '01JFA144INT000000000000001')
  plan_id                  TEXT    NOT NULL           -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                           REFERENCES plans(id) ON DELETE CASCADE,
  seq                      INTEGER NOT NULL,          -- 플랜 내 접수 번호(plan_counters 서버 채번, INTAKE-7 -> 7) (예: 7)
  title                    TEXT    NOT NULL,          -- 요구사항 제목 (예: 'S3 호환 MinIO 첨부 스토리지 지원')
  description              TEXT    NOT NULL DEFAULT '', -- 요구사항 상세 배경 및 내용 (예: '사내 폐쇄망 MinIO 버킷 연동 필요')
  source                   TEXT    NOT NULL DEFAULT 'internal' -- 유입 출처: internal | client | voc | bug | regulation (예: 'client')
                           CHECK (source IN ('internal','client','voc','bug','regulation')),
  intake_type              TEXT    NOT NULL DEFAULT 'newScope' -- 요구사항 유형: bug | specChange | newScope | techDebt (예: 'newScope')
                           CHECK (intake_type IN ('bug','specChange','newScope','techDebt')),
  status                   TEXT    NOT NULL DEFAULT 'pending'  -- 에어락 상태: pending | reviewing | accepted | rejected | deferred (예: 'accepted')
                           CHECK (status IN ('pending','reviewing','accepted','rejected','deferred')),
  priority                 TEXT    NOT NULL DEFAULT 'medium'   -- 우선순위: urgent | high | medium | low (예: 'high')
                           CHECK (priority IN ('urgent','high','medium','low')),
  author_user_id           TEXT    NULL               -- 등록자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                           REFERENCES users(id) ON DELETE SET NULL,
  requester                TEXT    NULL,              -- 요청자 성명 (예: '박민수 팀장')
  organization             TEXT    NULL,              -- 요청 부서/고객사명 (예: '인프라운영팀')
  stakeholder_id           TEXT    NULL,              -- 연관 이해관계자 ID -> stakeholders.id (예: NULL)
  estimated_effort_mm      REAL    NULL,              -- 사전 추정 공수(Man-Month) (예: 0.25)
  schedule_impact_days     INTEGER NULL,              -- 일정 영향 추정 영업일 수 (예: 5)
  target_wbs_task_id       TEXT    NULL               -- 반영 대상 WBS 작업 ID -> wbs_tasks.id (예: '01JFA130WBS000000000000001')
                           REFERENCES wbs_tasks(id) ON DELETE SET NULL,
  gate_tag_type            TEXT    NULL               -- 작업 전환 시 자동 부착할 검수 게이트 유형: qa | spec | uat | security | custom (예: 'uat')
                           CHECK (gate_tag_type IS NULL OR gate_tag_type IN ('qa','spec','uat','security','custom')),
  acceptance_criteria_json TEXT    NOT NULL DEFAULT '[]' -- 수락 기준 문자열 JSON 배열(전환 시 Gate 체크리스트로 복사 A3.2) (예: '["로컬/S3 프로토콜 전환 동작","UUID 키 저장 확인"]')
                           CHECK (json_valid(acceptance_criteria_json)),
  review_note              TEXT    NULL,              -- 검토 의견 메모 (예: 'Phase 1 기본 스펙으로 채택')
  reviewed_by              TEXT    NULL               -- 검토자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                           REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at              TEXT    NULL,              -- 검토 완료 시각, UTC RFC3339 (예: '2026-12-17T06:00:00.000Z')
  row_version              INTEGER NOT NULL DEFAULT 1,-- 행 단위 낙관적 버전 (예: 2)
  updated_seq              INTEGER NOT NULL DEFAULT 0,-- 마지막 수정 시점의 plans.current_seq (예: 162)
  deleted_seq              INTEGER NULL,              -- Soft Delete 시점의 시퀀스, 활성 항목은 NULL (예: NULL)
  created_at               TEXT    NOT NULL,          -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at               TEXT    NOT NULL,          -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T06:00:00.000Z')
  UNIQUE (plan_id, seq)
);
CREATE INDEX idx_intakes_sync ON intakes(plan_id, updated_seq);

-- 플랜 내 문서(BlockNote 기반 회의록·메모·자료) 테이블
CREATE TABLE documents (
  id              TEXT    PRIMARY KEY,                -- 문서 고유 ULID (예: '01JFA145DOC000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  seq             INTEGER NOT NULL,                   -- 플랜 내 문서 번호(plan_counters 서버 채번, DOC-3 -> 3) (예: 3)
  title           TEXT    NOT NULL,                   -- 문서 제목 (예: '2026-12-17 아키텍처 설계 회의록')
  kind            TEXT    NOT NULL DEFAULT 'memo'     -- 문서 분류: meeting(회의록) | memo(메모) | material(참고자료) (예: 'meeting')
                  CHECK (kind IN ('meeting','memo','material')),
  visibility      TEXT    NOT NULL DEFAULT 'private'  -- 공개 범위: private(작성자 본인만 열람) | plan(플랜 멤버 열람) (예: 'plan')
                  CHECK (visibility IN ('private','plan')),
  author_user_id  TEXT    NULL                        -- 작성자 사용자 ID(private 문서 접근 제어 및 canMakePrivate 기준) -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE SET NULL,
  blocks_json     TEXT    NOT NULL DEFAULT '[]'       -- BlockNote 블록 트리 JSON(목록 API에서 제외, 상세 열람 시만 로드) (예: '[{"id":"b1","type":"paragraph","content":"..."}]')
                  CHECK (json_valid(blocks_json)),
  plain_text      TEXT    NOT NULL DEFAULT '',        -- 전문 검색 및 미리보기용 평문 추출 텍스트 (예: '오늘 회의에서는 SQLite 추상화를 확정했다...')
  held_at         TEXT    NULL,                       -- 회의록 개최일, ISO YYYY-MM-DD, 비회의록은 NULL (예: '2026-12-17')
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 5)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 165)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 문서는 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL,                   -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T09:30:00.000Z')
  UNIQUE (plan_id, seq)
);
CREATE INDEX idx_documents_list ON documents(plan_id, visibility, seq) WHERE deleted_seq IS NULL;
CREATE INDEX idx_documents_sync ON documents(plan_id, updated_seq);

-- =============================================================================
-- 6. 공용 하위 컬렉션 · 관계 그래프 · 파일 첨부 메타(DB BLOB 저장 금지)
-- =============================================================================

-- 전 도메인 공용 스레드 댓글 테이블 (plans.viewer_can_comment 권한 및 동시 쓰기 격리)
CREATE TABLE comments (
  id                TEXT    PRIMARY KEY,              -- 댓글 고유 ULID (예: '01JFA150CMT000000000000001')
  plan_id           TEXT    NOT NULL                  -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                    REFERENCES plans(id) ON DELETE CASCADE,
  entity_type       TEXT    NOT NULL                  -- 댓글 대상 유형: wbs_task | execution_task | record | intake | document (예: 'execution_task')
                    CHECK (entity_type IN ('wbs_task','execution_task','record','intake','document')),
  entity_id         TEXT    NOT NULL,                 -- 대상 엔티티 ULID (예: '01JFA140EXE000000000000001')
  parent_comment_id TEXT    NULL                      -- 대댓글 시 부모 댓글 ID, 최상위 댓글은 NULL -> comments.id (예: NULL)
                    REFERENCES comments(id) ON DELETE SET NULL,
  author_user_id    TEXT    NULL                      -- 작성자 사용자 ID -> users.id (예: '01JFA100USER00000000000002')
                    REFERENCES users(id) ON DELETE SET NULL,
  body              TEXT    NOT NULL,                 -- 댓글 본문 텍스트 (예: 'MinIO force_path_style 옵션 테스트 완료했습니다.')
  row_version       INTEGER NOT NULL DEFAULT 1,       -- 행 단위 낙관적 버전 (예: 1)
  updated_seq       INTEGER NOT NULL DEFAULT 0,       -- 마지막 수정 시점의 plans.current_seq (예: 168)
  deleted_seq       INTEGER NULL,                     -- Soft Delete 시점의 시퀀스, 활성 댓글은 NULL (예: NULL)
  created_at        TEXT    NOT NULL,                 -- 작성 시각, UTC RFC3339 (예: '2026-12-17T09:35:00.000Z')
  updated_at        TEXT    NOT NULL                  -- 수정 시각, UTC RFC3339 (예: '2026-12-17T09:35:00.000Z')
);
CREATE INDEX idx_comments_entity ON comments(entity_type, entity_id, created_at) WHERE deleted_seq IS NULL;
CREATE INDEX idx_comments_sync   ON comments(plan_id, updated_seq);

-- 플랜 내 엔티티 간 다대다 관계 통합 그래프 (기존 text[] 배열 참조 전면 대체, A3.4)
CREATE TABLE entity_links (
  id              TEXT    PRIMARY KEY,                -- 연결 간선 고유 ULID (예: '01JFA151LNK000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  source_type     TEXT    NOT NULL                    -- 출발 엔티티 유형: execution_task | record | document | intake (예: 'document')
                  CHECK (source_type IN ('execution_task','record','document','intake')),
  source_id       TEXT    NOT NULL,                   -- 출발 엔티티 ULID (예: '01JFA145DOC000000000000001')
  target_type     TEXT    NOT NULL                    -- 도착 엔티티 유형: wbs_task | execution_task | record | intake (예: 'wbs_task')
                  CHECK (target_type IN ('wbs_task','execution_task','record','intake')),
  target_id       TEXT    NOT NULL,                   -- 도착 엔티티 ULID (예: '01JFA130WBS000000000000001')
  relation_type   TEXT    NOT NULL,                   -- 관계 의미: schedule_link | intake_source | doc_mention | related (예: 'doc_mention')
  meta_json       TEXT    NOT NULL DEFAULT '{}'       -- 문서 block_id, 링크 출처(origins), 대상 스냅샷 등 부가 정보 JSON (예: '{"blockId":"b1","origins":["inline"]}')
                  CHECK (json_valid(meta_json)),
  missing_at      TEXT    NULL,                       -- 도착 대상이 삭제된 시각(문서 깨진 링크 표시용 Tombstone), 정상이면 NULL (예: NULL)
  created_by      TEXT    NULL                        -- 연결 생성 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE SET NULL,
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 169)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 연결은 NULL (예: NULL)
  created_at      TEXT    NOT NULL                    -- 연결 생성 시각, UTC RFC3339 (예: '2026-12-17T09:36:00.000Z')
);
CREATE INDEX idx_links_source ON entity_links(plan_id, source_type, source_id) WHERE deleted_seq IS NULL;
CREATE INDEX idx_links_target ON entity_links(plan_id, target_type, target_id) WHERE deleted_seq IS NULL;
CREATE INDEX idx_links_sync   ON entity_links(plan_id, updated_seq);

-- 실행 작업 및 RAID 기록의 다중 담당자 조인 테이블 (내 작업 /tasks 전역 조회용)
CREATE TABLE entity_assignees (
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  entity_type     TEXT    NOT NULL                    -- 대상 엔티티 유형: execution_task | record (예: 'execution_task')
                  CHECK (entity_type IN ('execution_task','record')),
  entity_id       TEXT    NOT NULL,                   -- 대상 엔티티 ULID (예: '01JFA140EXE000000000000001')
  assignee_ref    TEXT    NOT NULL,                   -- 담당자 식별자(users.id 또는 resources.id) (예: '01JFA100USER00000000000001')
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 변경 시점의 plans.current_seq (예: 170)
  deleted_seq     INTEGER NULL,                       -- 배정 해제 시점의 시퀀스, 활성 배정은 NULL (예: NULL)
  PRIMARY KEY (entity_type, entity_id, assignee_ref)
);
CREATE INDEX idx_assignees_ref  ON entity_assignees(assignee_ref, plan_id) WHERE deleted_seq IS NULL;
CREATE INDEX idx_assignees_sync ON entity_assignees(plan_id, updated_seq);

-- 실행 작업 및 RAID 기록의 다중 라벨 조인 테이블
CREATE TABLE entity_labels (
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  entity_type     TEXT    NOT NULL                    -- 대상 엔티티 유형: execution_task | record (예: 'execution_task')
                  CHECK (entity_type IN ('execution_task','record')),
  entity_id       TEXT    NOT NULL,                   -- 대상 엔티티 ULID (예: '01JFA140EXE000000000000001')
  label_id        TEXT    NOT NULL,                   -- 라벨 식별자(plans.settings_json 내 라벨 ID) (예: 'lbl_backend')
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 변경 시점의 plans.current_seq (예: 170)
  deleted_seq     INTEGER NULL,                       -- 라벨 해제 시점의 시퀀스, 활성 라벨은 NULL (예: NULL)
  PRIMARY KEY (entity_type, entity_id, label_id)
);

-- 파일 업로드 메타데이터 테이블 (실제 파일은 xplanner.toml 설정의 local 또는 s3에 UUID 키로 저장)
CREATE TABLE attachments (
  id               TEXT    PRIMARY KEY,               -- 첨부파일 고유 UUIDv7 (실제 저장 파일명과 일치) (예: '019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d')
  plan_id          TEXT    NOT NULL                   -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                   REFERENCES plans(id) ON DELETE CASCADE,
  entity_type      TEXT    NOT NULL                   -- 첨부 대상 유형: execution_task | gate_tag | record | intake | document | comment | plan (예: 'gate_tag', 'document')
                   CHECK (entity_type IN ('execution_task','gate_tag','record','intake','document','comment','plan')),
  entity_id        TEXT    NOT NULL,                  -- 첨부 대상 엔티티 ULID (예: '01JFA145DOC000000000000001')
  storage_provider TEXT    NOT NULL                   -- 저장 스토리지 프로토콜: local(로컬 파일시스템) | s3(S3/MinIO/R2) (예: 'local', 's3')
                   CHECK (storage_provider IN ('local','s3')),
  storage_bucket   TEXT    NULL,                      -- S3 버킷명, local 프로토콜일 때는 NULL (예: NULL, 'xplanner-uploads')
  storage_key      TEXT    NOT NULL UNIQUE,           -- 스토리지 내부 상대 경로/오브젝트 키, 원본명 미포함 UUID 형태 (예: '01JFA120PLAN00000000000001/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d')
  original_name    TEXT    NOT NULL,                  -- 사용자가 업로드한 원본 파일명, 다운로드 헤더 표시용 (예: '아키텍처_최종안_v2.pdf')
  mime_type        TEXT    NOT NULL,                  -- 감지/검증된 MIME 타입 (예: 'application/pdf', 'image/png')
  byte_size        INTEGER NOT NULL                   -- 파일 크기, 바이트 단위 (예: 1048576)
                   CHECK (byte_size >= 0),
  sha256           TEXT    NOT NULL,                  -- 파일 무결성 검증용 SHA-256 16진수 해시 (예: '2cf24dba5fb0a30e26e83b2ac5b9e29e...')
  uploaded_by      TEXT    NULL                       -- 업로드 수행 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                   REFERENCES users(id) ON DELETE SET NULL,
  updated_seq      INTEGER NOT NULL DEFAULT 0,        -- 마지막 변경 시점의 plans.current_seq (예: 171)
  deleted_seq      INTEGER NULL,                      -- Soft Delete 시점의 시퀀스, 활성 첨부는 NULL (예: NULL)
  purged_at        TEXT    NULL,                      -- gc-blobs가 실제 local/s3 파일 물리 삭제를 완료한 시각, 미삭제 시 NULL (예: NULL)
  created_at       TEXT    NOT NULL                   -- 업로드 완료 시각, UTC RFC3339 (예: '2026-12-17T09:40:00.000Z')
);
CREATE INDEX idx_attachments_entity ON attachments(entity_type, entity_id) WHERE deleted_seq IS NULL;
CREATE INDEX idx_attachments_gc     ON attachments(deleted_seq, purged_at) WHERE deleted_seq IS NOT NULL AND purged_at IS NULL;

-- =============================================================================
-- 7. 거버넌스 & S4 민감 재무 (`finance_*` 물리 분리 — cost.view 권한 필수)
-- =============================================================================

-- 플랜 이해관계자 등록부 테이블
CREATE TABLE stakeholders (
  id              TEXT    PRIMARY KEY,                -- 이해관계자 고유 ULID (예: '01JFA170STK000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  name            TEXT    NOT NULL,                   -- 이해관계자 성명 (예: '최본부장')
  org             TEXT    NOT NULL DEFAULT '',        -- 소속 조직/회사명 (예: '전략기획실')
  role            TEXT    NOT NULL DEFAULT '',        -- 프로젝트 내 직책/역할 (예: '스폰서')
  interest        TEXT    NOT NULL DEFAULT 'medium'   -- 관심도: low | medium | high (예: 'high')
                  CHECK (interest IN ('low','medium','high')),
  influence       TEXT    NOT NULL DEFAULT 'medium'   -- 영향력: low | medium | high (예: 'high')
                  CHECK (influence IN ('low','medium','high')),
  email           TEXT    NULL,                       -- 연락처 이메일 (예: 'choi.vp@company.co.kr')
  memo            TEXT    NULL,                       -- 커뮤니케이션 참고 메모 (예: '격주 금요일 요약 보고 선호')
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 175)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 행은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL                    -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- WBS 작업별 이해관계자 RACI 책임 매트릭스 테이블
CREATE TABLE raci_entries (
  id              TEXT    PRIMARY KEY,                -- RACI 항목 고유 ULID (예: '01JFA171RACI00000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  stakeholder_id  TEXT    NOT NULL                    -- 이해관계자 ID -> stakeholders.id (예: '01JFA170STK000000000000001')
                  REFERENCES stakeholders(id) ON DELETE CASCADE,
  wbs_task_id     TEXT    NOT NULL                    -- 대상 WBS 작업 ID -> wbs_tasks.id (예: '01JFA130WBS000000000000001')
                  REFERENCES wbs_tasks(id) ON DELETE CASCADE,
  letter          TEXT    NOT NULL                    -- RACI 역할 기호: R(실행) | A(승인) | C(협의) | I(공유) (예: 'A')
                  CHECK (letter IN ('R','A','C','I')),
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 176)
  deleted_seq     INTEGER NULL                        -- Soft Delete 시점의 시퀀스, 활성 행은 NULL (예: NULL)
);
CREATE UNIQUE INDEX uq_raci_pair ON raci_entries(plan_id, stakeholder_id, wbs_task_id) WHERE deleted_seq IS NULL;

-- 플랜별 인력 배정 및 M/M 투입 계획 테이블 (단가 오버라이드는 finance_assignment_rates에 분리)
CREATE TABLE resource_assignments (
  id                     TEXT    PRIMARY KEY,         -- 인력 배정 고유 ULID (예: '01JFA172ASG000000000000001')
  plan_id                TEXT    NOT NULL             -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                         REFERENCES plans(id) ON DELETE CASCADE,
  resource_id            TEXT    NOT NULL             -- 배정 리소스 ID -> resources.id (예: '01JFA113RES000000000000001')
                         REFERENCES resources(id) ON DELETE CASCADE,
  project_role           TEXT    NOT NULL DEFAULT '', -- 프로젝트 내 수행 역할 (예: 'Tech Lead')
  access_role            TEXT    NOT NULL DEFAULT 'member', -- 프로젝트 참여 수준 구분 (예: 'lead', 'member')
  start_date             TEXT    NOT NULL,            -- 투입 시작일, ISO YYYY-MM-DD (예: '2026-01-05')
  end_date               TEXT    NOT NULL,            -- 투입 종료일, ISO YYYY-MM-DD (예: '2026-06-30')
  allocation_ratio       REAL    NOT NULL DEFAULT 1.0,-- 투입률(0.0 ~ 1.0, 예: 0.5 = 50% 투입) (예: 1.0, 0.5)
  planned_mm             REAL    NOT NULL DEFAULT 0.0,-- 계획 총 공수(Man-Month) (예: 3.0)
  monthly_overrides_json TEXT    NULL                 -- 월별 투입 M/M 수동 조정 맵 JSON (예: '{"2026-01":0.5,"2026-02":1.0}')
                         CHECK (monthly_overrides_json IS NULL OR json_valid(monthly_overrides_json)),
  row_version            INTEGER NOT NULL DEFAULT 1,  -- 행 단위 낙관적 버전 (예: 1)
  updated_seq            INTEGER NOT NULL DEFAULT 0,  -- 마지막 수정 시점의 plans.current_seq (예: 177)
  deleted_seq            INTEGER NULL,                -- Soft Delete 시점의 시퀀스, 활성 배정은 NULL (예: NULL)
  created_at             TEXT    NOT NULL,            -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at             TEXT    NOT NULL             -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);
CREATE INDEX idx_res_asg_resource ON resource_assignments(resource_id) WHERE deleted_seq IS NULL;

-- [S4 민감] 워크스페이스 리소스 기준 단가 테이블
CREATE TABLE finance_resource_rates (
  resource_id          TEXT    PRIMARY KEY            -- 대상 리소스 ID -> resources.id (예: '01JFA113RES000000000000001')
                       REFERENCES resources(id) ON DELETE CASCADE,
  workspace_id         TEXT    NOT NULL               -- 소속 워크스페이스 ID -> workspaces.id (예: '01JFA110WS0000000000000001')
                       REFERENCES workspaces(id) ON DELETE CASCADE,
  default_monthly_rate INTEGER NULL,                  -- 월 단가, 최소 통화 단위 정수(KRW=원) (예: 12000000)
  default_daily_rate   INTEGER NULL,                  -- 일 단가, 최소 통화 단위 정수(KRW=원) (예: 600000)
  currency             TEXT    NOT NULL DEFAULT 'KRW',-- ISO 4217 통화 코드 (예: 'KRW', 'USD')
  updated_at           TEXT    NOT NULL               -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- [S4 민감] 플랜 총예산 및 목표 원가 테이블
CREATE TABLE finance_budgets (
  plan_id              TEXT    PRIMARY KEY            -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                       REFERENCES plans(id) ON DELETE CASCADE,
  total_budget         INTEGER NOT NULL DEFAULT 0,    -- 총 승인 예산, 정수 통화 단위 (예: 500000000)
  target_labor_cost    INTEGER NOT NULL DEFAULT 0,    -- 목표 인건비 예산 (예: 350000000)
  target_solution_cost INTEGER NOT NULL DEFAULT 0,    -- 목표 솔루션·인프라 예산 (예: 80000000)
  target_expense_cost  INTEGER NOT NULL DEFAULT 0,    -- 목표 일반 경비 예산 (예: 40000000)
  contingency_cost     INTEGER NOT NULL DEFAULT 0,    -- 예비비(리스크 버퍼) 예산 (예: 30000000)
  currency             TEXT    NOT NULL DEFAULT 'KRW',-- ISO 4217 통화 코드 (예: 'KRW', 'USD')
  cost_options_json    TEXT    NOT NULL DEFAULT '{}'  -- 원가 산정 방식·간접비율 등 옵션 JSON (예: '{"workingDaysPerMonth":20,"overheadRate":0.15}')
                       CHECK (json_valid(cost_options_json)),
  row_version          INTEGER NOT NULL DEFAULT 1,    -- 행 단위 낙관적 버전 (예: 1)
  updated_seq          INTEGER NOT NULL DEFAULT 0,    -- 마지막 수정 시점의 plans.current_seq (예: 180)
  updated_at           TEXT    NOT NULL               -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- [S4 민감] 기간별 실제 집행 원가(AC) 내역 테이블
CREATE TABLE finance_cost_actuals (
  id              TEXT    PRIMARY KEY,                -- 실집행 원가 항목 ULID (예: '01JFA180CST000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  wbs_task_id     TEXT    NULL                        -- 연관 WBS 작업 ID, 플랜 공통 비용은 NULL -> wbs_tasks.id (예: '01JFA130WBS000000000000001')
                  REFERENCES wbs_tasks(id) ON DELETE SET NULL,
  period_start    TEXT    NOT NULL,                   -- 집행 귀속 시작일, ISO YYYY-MM-DD (예: '2026-11-01')
  period_end      TEXT    NOT NULL,                   -- 집행 귀속 종료일, ISO YYYY-MM-DD (예: '2026-11-30')
  amount          INTEGER NOT NULL DEFAULT 0,         -- 실제 집행 금액, 정수 통화 단위 (예: 24500000)
  note            TEXT    NULL,                       -- 적요/증빙 메모 (예: '11월 외주 개발 용역 정산')
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 181)
  deleted_seq     INTEGER NULL,                       -- Soft Delete 시점의 시퀀스, 활성 행은 NULL (예: NULL)
  created_at      TEXT    NOT NULL,                   -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at      TEXT    NOT NULL                    -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- [S4 민감] WBS 작업 단위 직접 투입 실제 원가 테이블
CREATE TABLE finance_task_costs (
  wbs_task_id     TEXT    PRIMARY KEY                 -- 대상 WBS 작업 ID -> wbs_tasks.id (예: '01JFA130WBS000000000000001')
                  REFERENCES wbs_tasks(id) ON DELETE CASCADE,
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  actual_cost     INTEGER NOT NULL DEFAULT 0,         -- 작업별 누적 실투입 원가, 정수 통화 단위 (예: 8500000)
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 182)
  updated_at      TEXT    NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- [S4 민감] 솔루션·클라우드·라이선스 도입 비용 테이블
CREATE TABLE finance_solutions (
  id                   TEXT    PRIMARY KEY,           -- 솔루션 비용 항목 ULID (예: '01JFA181SOL000000000000001')
  plan_id              TEXT    NOT NULL               -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                       REFERENCES plans(id) ON DELETE CASCADE,
  name                 TEXT    NOT NULL,              -- 솔루션/서비스 명칭 (예: 'AWS S3 및 백업 스토리지')
  category             TEXT    NOT NULL DEFAULT 'software', -- 비용 분류: software | cloud | hardware | license (예: 'cloud')
  vendor               TEXT    NOT NULL DEFAULT '',   -- 공급사/벤더명 (예: 'Amazon Web Services')
  billing_cycle        TEXT    NOT NULL DEFAULT 'monthly', -- 과금 주기: one_time | monthly | yearly (예: 'monthly')
  unit_cost            INTEGER NOT NULL DEFAULT 0,    -- 단가, 정수 통화 단위 (예: 500000)
  quantity             REAL    NOT NULL DEFAULT 1,    -- 수량 또는 개월 수 (예: 12)
  total_cost           INTEGER NOT NULL DEFAULT 0,    -- 총액(unit_cost * quantity 또는 확정 계약액) (예: 6000000)
  start_date           TEXT    NULL,                  -- 사용 시작일, ISO YYYY-MM-DD (예: '2026-01-01')
  end_date             TEXT    NULL,                  -- 사용 종료일, ISO YYYY-MM-DD (예: '2026-12-31')
  assigned_resource_id TEXT    NULL                   -- 관리 담당 리소스 ID -> resources.id (예: '01JFA113RES000000000000001')
                       REFERENCES resources(id) ON DELETE SET NULL,
  status               TEXT    NOT NULL DEFAULT 'planned', -- 집행 상태: planned | approved | contracted | paid (예: 'contracted')
  notes                TEXT    NULL,                  -- 계약 비고 (예: '연간 약정 15% 할인 적용')
  row_version          INTEGER NOT NULL DEFAULT 1,    -- 행 단위 낙관적 버전 (예: 1)
  updated_seq          INTEGER NOT NULL DEFAULT 0,    -- 마지막 수정 시점의 plans.current_seq (예: 183)
  deleted_seq          INTEGER NULL,                  -- Soft Delete 시점의 시퀀스, 활성 행은 NULL (예: NULL)
  created_at           TEXT    NOT NULL,              -- 생성 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
  updated_at           TEXT    NOT NULL               -- 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- [S4 민감] 플랜 인력 배정별 개별 단가 오버라이드 테이블
CREATE TABLE finance_assignment_rates (
  assignment_id   TEXT    PRIMARY KEY                 -- 대상 인력 배정 ID -> resource_assignments.id (예: '01JFA172ASG000000000000001')
                  REFERENCES resource_assignments(id) ON DELETE CASCADE,
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  monthly_rate    INTEGER NULL,                       -- 프로젝트 전용 월 원가 단가 오버라이드 (예: 13500000)
  daily_rate      INTEGER NULL,                       -- 프로젝트 전용 일 원가 단가 오버라이드 (예: 675000)
  billing_rate    INTEGER NULL,                       -- 대외 청구 단가(매출 산정용), 미사용 시 NULL (예: 18000000)
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 1)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 184)
  updated_at      TEXT    NOT NULL                    -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T05:30:00.000Z')
);

-- =============================================================================
-- 8. 통합 연산 로그 · 통합 스냅샷 · 주간 초안 · 불변 감사 로그 · 로컬 오프라인 Outbox
-- =============================================================================

-- 플랜 내 모든 상태 변경의 단일 진실 원천(히스토리 · 증분 Pull · Selective Undo · 3-Way 머지)
CREATE TABLE plan_op_logs (
  plan_id        TEXT    NOT NULL                     -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                 REFERENCES plans(id) ON DELETE CASCADE,
  seq            INTEGER NOT NULL,                    -- 플랜 내 단조 증가 총순서(1, 2, 3...) (예: 142)
  tx_id          TEXT    NOT NULL,                    -- 원자적 커맨드 배치/Undo 그룹 ULID (예: '01JFA190TX0000000000000001')
  client_op_id   TEXT    NULL,                        -- 클라이언트 멱등성 재시도 방지 키, 서버 생성 연산은 NULL (예: 'cli_op_01JFA190...')
  actor_user_id  TEXT    NULL                         -- 변경 수행 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                 REFERENCES users(id) ON DELETE SET NULL,
  op_type        TEXT    NOT NULL,                    -- 정규화 도메인 커맨드명 (예: 'wbs.task.update', 'wbs.indent', 'gate.pass', 'comment.add')
  entity_type    TEXT    NOT NULL,                    -- 변경 대상 테이블/엔티티명 (예: 'wbs_task', 'wbs_dependency', 'gate_tag', 'comment')
  entity_id      TEXT    NOT NULL,                    -- 변경 대상 엔티티 ULID (예: '01JFA130WBS000000000000001')
  changed_fields TEXT    NOT NULL DEFAULT '[]'        -- 변경된 필드명 JSON 배열, 필드 충돌 판정용 (예: '["name","duration"]')
                 CHECK (json_valid(changed_fields)),
  before_json    TEXT    NULL                         -- 변경 직전 필드 값 JSON(Selective Undo·Diff용), 신규 생성 시 NULL (예: '{"duration":3}')
                 CHECK (before_json IS NULL OR json_valid(before_json)),
  after_json     TEXT    NULL                         -- 변경 적용 후 필드 값 JSON, 삭제 시 Tombstone 정보 (예: '{"duration":5}')
                 CHECK (after_json IS NULL OR json_valid(after_json)),
  sensitivity    TEXT    NOT NULL DEFAULT 'normal'    -- 노출 보안 등급: normal | s4_financial(cost.view 전용) | private_doc(작성자 전용) (예: 'normal')
                 CHECK (sensitivity IN ('normal','s4_financial','private_doc')),
  created_at     TEXT    NOT NULL,                    -- 트랜잭션 커밋 시각, UTC RFC3339 (예: '2026-12-17T09:42:00.000Z')
  PRIMARY KEY (plan_id, seq)
);
CREATE INDEX idx_op_logs_tx     ON plan_op_logs(plan_id, tx_id);
CREATE INDEX idx_op_logs_entity ON plan_op_logs(plan_id, entity_type, entity_id, seq);
CREATE UNIQUE INDEX uq_op_logs_idemp ON plan_op_logs(plan_id, client_op_id) WHERE client_op_id IS NOT NULL;

-- 기준선 · 체크포인트 · 마감 주간보고 · 자동 컴팩션 통합 불변 스냅샷 테이블
CREATE TABLE plan_snapshots (
  id              TEXT    PRIMARY KEY,                -- 스냅샷 고유 ULID (예: '01JFA191SNAP00000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  kind            TEXT    NOT NULL                    -- 스냅샷 용도: baseline | checkpoint | weekly_closed | report_period | auto_compaction (예: 'baseline')
                  CHECK (kind IN ('baseline','checkpoint','weekly_closed','report_period','auto_compaction')),
  at_seq          INTEGER NOT NULL,                   -- 스냅샷 촬영 시점의 plans.current_seq (예: 200)
  name            TEXT    NOT NULL DEFAULT '',        -- 사용자 표시 명칭 (예: '1차 고객 승인 기준선 (v1.0)')
  period_key      TEXT    NULL,                       -- 주간보고/정기리포트 기간 키, 해당 없으면 NULL (예: '2026-W51', '2026-12-17')
  version         INTEGER NOT NULL DEFAULT 1,         -- 동일 period_key 내 발행 회차 버전 (예: 1, 2)
  note            TEXT    NULL,                       -- 스냅샷 메모/승인 사유 (예: '착수 보고회 최종 합의안')
  payload_json    TEXT    NOT NULL                    -- 불변 시점 데이터 JSON(비S4 권한 조회 시 서비스 계층에서 재무 키 제거) (예: '{"projectFinish":"2026-06-30","tasks":{}}')
                  CHECK (json_valid(payload_json)),
  created_by      TEXT    NULL                        -- 생성자 사용자 ID -> users.id (예: '01JFA100USER00000000000001')
                  REFERENCES users(id) ON DELETE SET NULL,
  created_at      TEXT    NOT NULL                    -- 스냅샷 확정 시각, UTC RFC3339 (예: '2026-12-17T10:00:00.000Z')
);
CREATE INDEX idx_snapshots_plan_kind ON plan_snapshots(plan_id, kind, at_seq DESC);

-- 마감 전 작성 중인 주간보고 가변 초안 테이블 (마감 확정 시 plan_snapshots에 불변 저장)
CREATE TABLE weekly_drafts (
  id              TEXT    PRIMARY KEY,                -- 주간보고 초안 고유 ULID (예: '01JFA192WD0000000000000001')
  plan_id         TEXT    NOT NULL                    -- 소속 플랜 ID -> plans.id (예: '01JFA120PLAN00000000000001')
                  REFERENCES plans(id) ON DELETE CASCADE,
  status_date     TEXT    NOT NULL,                   -- 보고 기준일, ISO YYYY-MM-DD (예: '2026-12-18')
  payload_json    TEXT    NOT NULL                    -- 작성 중인 주간보고 섹션별 초안 JSON (예: '{"summary":"정상 진행","highlights":[]}')
                  CHECK (json_valid(payload_json)),
  row_version     INTEGER NOT NULL DEFAULT 1,         -- 행 단위 낙관적 버전 (예: 3)
  updated_seq     INTEGER NOT NULL DEFAULT 0,         -- 마지막 수정 시점의 plans.current_seq (예: 190)
  updated_at      TEXT    NOT NULL,                   -- 최종 수정 시각, UTC RFC3339 (예: '2026-12-17T10:10:00.000Z')
  UNIQUE (plan_id, status_date)
);

-- 보안·권한·공유·재무·라이프사이클 불변 감사 로그 테이블 (공리 A6.3 Append-Only)
CREATE TABLE audit_logs (
  id              TEXT    PRIMARY KEY,                -- 감사 이벤트 고유 ULID (예: '01JFA193AUD000000000000001')
  workspace_id    TEXT    NULL,                       -- 연관 워크스페이스 ID, 시스템 이벤트는 NULL (예: '01JFA110WS0000000000000001')
  plan_id         TEXT    NULL,                       -- 연관 플랜 ID, 워크스페이스 이벤트는 NULL (예: '01JFA120PLAN00000000000001')
  actor_user_id   TEXT    NULL,                       -- 행위자 사용자 ID, 익명/시스템 작업은 NULL (예: '01JFA100USER00000000000001')
  action          TEXT    NOT NULL,                   -- 감사 액션 코드 (예: 'plan.member.role_changed', 'baseline.approved', 'finance.updated')
  detail_json     TEXT    NOT NULL DEFAULT '{}'       -- 행위 상세 컨텍스트 JSON(민감 비밀번호·토큰 원문 금지) (예: '{"targetUserId":"...","from":"viewer","to":"editor"}')
                  CHECK (json_valid(detail_json)),
  ip_address      TEXT    NULL,                       -- 요청 발신 클라이언트 IP 주소 (예: '10.20.30.45')
  created_at      TEXT    NOT NULL                    -- 감사 기록 생성 시각, UTC RFC3339 (예: '2026-12-17T10:15:00.000Z')
);
CREATE INDEX idx_audit_logs_ws   ON audit_logs(workspace_id, created_at DESC);
CREATE INDEX idx_audit_logs_plan ON audit_logs(plan_id, created_at DESC);

-- A6.3 감사 로그 수정 원천 차단 트리거
CREATE TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

-- A6.3 감사 로그 삭제 원천 차단 트리거
CREATE TRIGGER trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
  SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

-- 로컬 데스크탑/오프라인 클라이언트 전용 미동기화 커맨드 아웃박스(서버 모드에서는 미사용)
CREATE TABLE local_outbox_ops (
  id              TEXT    PRIMARY KEY,                -- 로컬 아웃박스 항목 고유 ULID (예: '01JFA194OUT000000000000001')
  plan_id         TEXT    NOT NULL,                   -- 대상 플랜 ID (예: '01JFA120PLAN00000000000001')
  base_seq        INTEGER NOT NULL,                   -- 오프라인 편집 시점의 마지막 서버 동기화 시퀀스 (예: 142)
  tx_id           TEXT    NOT NULL,                   -- 로컬 트랜잭션 묶음 ULID (예: '01JFA190TX0000000000000002')
  commands_json   TEXT    NOT NULL                    -- 서버로 전송할 MutationBatch 커맨드 JSON 배열 (예: '[{"op":"wbs.task.update","taskId":"..."}]')
                  CHECK (json_valid(commands_json)),
  status          TEXT    NOT NULL DEFAULT 'pending'  -- 동기화 상태: pending(대기) | synced(완료) | conflict(머지필요) (예: 'pending')
                  CHECK (status IN ('pending','synced','conflict')),
  conflict_json   TEXT    NULL                        -- 충돌 발생 시 서버가 반환한 충돌 상세 JSON, 정상 시 NULL (예: NULL)
                  CHECK (conflict_json IS NULL OR json_valid(conflict_json)),
  created_at      TEXT    NOT NULL                    -- 로컬 오프라인 커밋 시각, UTC RFC3339 (예: '2026-12-17T10:20:00.000Z')
);
CREATE INDEX idx_local_outbox_plan ON local_outbox_ops(plan_id, status, created_at);
