-- =============================================================================
-- XPlanFlow v2 마이그레이션 0004: 플랜 범위 조회 및 FK 연쇄용 누락 인덱스 보강
-- 대상 엔진: SQLite 3.45+ / PostgreSQL 15+ 공용 이식 DDL
-- 선행 마이그레이션: 0001_init.sql, 0002_cli_client_type_and_keys.sql, 0003_notifications.sql
--
-- 아래 테이블은 저장소가 `WHERE plan_id = ?` 로 목록을 읽고, plans 삭제 시 ON DELETE CASCADE
-- 대상이 되지만 plan_id로 시작하는 인덱스가 없어 매 조회마다 전체 스캔이 일어났다.
-- 테이블/컬럼 정의는 바꾸지 않으며 재실행해도 안전하도록 IF NOT EXISTS를 쓴다.
-- =============================================================================

-- 첨부파일 메타데이터의 플랜별 목록(전역 파일 뷰) 및 플랜 삭제 연쇄 (예: plan_id = '01JFA120PLAN00000000000001')
CREATE INDEX IF NOT EXISTS idx_attachments_plan ON attachments(plan_id);

-- 이해관계자 등록부의 플랜별 목록 및 배치 동기화 soft-delete 대상 탐색
CREATE INDEX IF NOT EXISTS idx_stakeholders_plan ON stakeholders(plan_id);

-- 인력 배정의 플랜별 목록 (기존 idx_res_asg_resource는 resource_id 선두라 플랜 조회에 쓰이지 않음)
CREATE INDEX IF NOT EXISTS idx_res_asg_plan ON resource_assignments(plan_id);

-- S4 실집행 원가 항목의 플랜별 목록
CREATE INDEX IF NOT EXISTS idx_fin_cost_actuals_plan ON finance_cost_actuals(plan_id);

-- S4 솔루션 비용 항목의 플랜별 목록
CREATE INDEX IF NOT EXISTS idx_fin_solutions_plan ON finance_solutions(plan_id);

-- S4 작업별 실투입 원가의 플랜별 목록 (PK는 wbs_task_id 단독)
CREATE INDEX IF NOT EXISTS idx_fin_task_costs_plan ON finance_task_costs(plan_id);

-- S4 배정별 단가 오버라이드의 플랜별 목록 (PK는 assignment_id 단독)
CREATE INDEX IF NOT EXISTS idx_fin_asg_rates_plan ON finance_assignment_rates(plan_id);

-- 엔티티 라벨의 플랜별 목록 (PK는 entity_type, entity_id, label_id 순이라 plan_id 조회에 쓰이지 않음)
CREATE INDEX IF NOT EXISTS idx_entity_labels_plan ON entity_labels(plan_id);

-- 요구사항의 반영 대상 WBS 작업 역참조 및 wbs_tasks 삭제 시 ON DELETE SET NULL 처리
-- (예: target_wbs_task_id = '01JFA130WBS00000000000001', 미지정 행은 인덱스에서 제외)
CREATE INDEX IF NOT EXISTS idx_intakes_target_wbs
  ON intakes(target_wbs_task_id)
  WHERE target_wbs_task_id IS NOT NULL;

-- 작업별 RACI 조회(Single-A 검사 포함). uq_raci_pair는 stakeholder_id가 가운데 있어 이 조건을 좁히지 못함
CREATE INDEX IF NOT EXISTS idx_raci_plan_task ON raci_entries(plan_id, wbs_task_id);
