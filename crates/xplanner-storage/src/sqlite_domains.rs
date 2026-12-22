use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use xplanner_domain::invariants::{
    is_record_closed_status, settle_task_status_by_gates, validate_execution_task_priority,
    validate_execution_task_status, validate_gate_hard_lock, validate_gate_transition,
    validate_gate_type, validate_intake_priority, validate_intake_source, validate_intake_type,
    validate_record_kind_status,
};
use xplanner_domain::{
    format_document_key, format_execution_task_key, format_intake_key, format_record_key,
    CommentRecord, CreateCommentInput, CreateDocumentInput, CreateExecutionTaskInput,
    CreateGateTagInput, CreateIntakeInput, CreateRecordInput, CreateSnapshotInput, DocumentDetail,
    DocumentSummary, DomainError, ExecutionTaskRecord, FinanceBudgetRecord,
    FinanceCostActualRecord, FinanceSolutionRecord, FinanceTaskCostRecord, GateTagRecord,
    IntakeItem, PatchDocumentInput, PatchExecutionTaskInput, PatchGateTagInput, PatchRecordInput,
    PlanFinancialsResponse, PlanSnapshotRecord, RecordItem, UpsertFinanceBudgetInput,
};

use crate::sqlite::{allocate_execution_task_seq, map_sqlite_err, SqliteStorage};
use crate::sqlite_sync::{bump_plan_seq, insert_op_log};
use crate::StorageError;

/// `plan_counters`에서 플랜·스코프별 일련번호(`ISS-n`, `INTAKE-n`, `DOC-n`)를 원자적으로 발급한다.
fn allocate_plan_counter(tx: &Connection, plan_id: &str, scope: &str) -> Result<i64, StorageError> {
    let seq: i64 = tx
        .query_row(
            "INSERT INTO plan_counters (plan_id, scope, next_seq) VALUES (?1, ?2, 2)
             ON CONFLICT (plan_id, scope) DO UPDATE SET next_seq = next_seq + 1
             RETURNING next_seq - 1",
            params![plan_id, scope],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(seq)
}

/// A3.1 Hard Lock 정산: 게이트 변경에 따라 부모 실행 작업의 `status`와 `completed_at`을 원자적으로 갱신한다.
#[expect(
    clippy::too_many_arguments,
    reason = "single transaction helper updating execution_tasks and plan_op_logs"
)]
fn settle_execution_task_status(
    tx: &Connection,
    plan_id: &str,
    execution_task_id: &str,
    prev_status: &str,
    next_status: &str,
    triggered_by_gate_id: &str,
    actor_user_id: &str,
    tx_id: &str,
    now: &str,
) -> Result<(), StorageError> {
    let settle_seq = bump_plan_seq(tx, plan_id, actor_user_id, now)?;
    if next_status == "done" {
        tx.execute(
            "UPDATE execution_tasks
             SET status = 'done', completed_at = COALESCE(completed_at, ?4),
                 row_version = row_version + 1, updated_seq = ?3, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![execution_task_id, plan_id, settle_seq, now],
        )
        .map_err(map_sqlite_err)?;
    } else {
        tx.execute(
            "UPDATE execution_tasks
             SET status = ?3, completed_at = NULL,
                 row_version = row_version + 1, updated_seq = ?4, updated_at = ?5
             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![execution_task_id, plan_id, next_status, settle_seq, now],
        )
        .map_err(map_sqlite_err)?;
    }
    let settle_before = json!({ "status": prev_status }).to_string();
    let settle_after =
        json!({ "status": next_status, "triggeredByGateId": triggered_by_gate_id }).to_string();
    insert_op_log(
        tx,
        plan_id,
        settle_seq,
        tx_id,
        None,
        actor_user_id,
        "execution_task.gate_settle",
        "execution_task",
        execution_task_id,
        &["status", "completedAt"],
        Some(&settle_before),
        Some(&settle_after),
        "normal",
        now,
    )
}

impl SqliteStorage {
    pub(crate) fn list_execution_tasks_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<ExecutionTaskRecord>, StorageError> {
        let conn = self.lock_conn();
        let gates_by_task = load_gates_by_plan(&conn, plan_id)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, seq, title, status, priority, bucket_id, rank,
                        start_date, due_date, completed_at, notes,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM execution_tasks
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY COALESCE(bucket_id, ''), rank ASC, id ASC",
            )
            .map_err(map_sqlite_err)?;

        let rows = stmt
            .query_map(params![plan_id], |r| {
                let id: String = r.get(0)?;
                let seq: Option<i64> = r.get(2)?;
                Ok(ExecutionTaskRecord {
                    gates: gates_by_task.get(&id).cloned().unwrap_or_default(),
                    id,
                    plan_id: r.get(1)?,
                    seq,
                    human_key: seq.map(format_execution_task_key),
                    title: r.get(3)?,
                    status: r.get(4)?,
                    priority: r.get(5)?,
                    bucket_id: r.get(6)?,
                    rank: r.get(7)?,
                    start_date: r.get(8)?,
                    due_date: r.get(9)?,
                    completed_at: r.get(10)?,
                    notes: r.get(11)?,
                    row_version: r.get(12)?,
                    updated_seq: r.get(13)?,
                    deleted_seq: r.get(14)?,
                    created_at: r.get(15)?,
                    updated_at: r.get(16)?,
                })
            })
            .map_err(map_sqlite_err)?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub(crate) fn create_execution_task_inner(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError> {
        let status = input.status.as_deref().unwrap_or("notStarted");
        validate_execution_task_status(status)?;
        if let Some(ref priority) = input.priority {
            validate_execution_task_priority(priority)?;
        }
        let completed_at = if status == "done" { Some(now) } else { None };

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO execution_tasks (
                id, plan_id, seq, title, status, priority, bucket_id, rank,
                start_date, due_date, completed_at, notes, created_by,
                row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, NULL, ?15, ?15)",
            params![
                task_id,
                plan_id,
                task_seq,
                input.title,
                status,
                input.priority,
                input.bucket_id,
                input.rank,
                input.start_date,
                input.due_date,
                completed_at,
                input.notes,
                actor_user_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after = json!({ "seq": task_seq, "title": input.title, "status": status }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "execution_task.create",
            "execution_task",
            task_id,
            &["title", "status"],
            None,
            Some(&after),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(ExecutionTaskRecord {
            id: task_id.to_string(),
            plan_id: plan_id.to_string(),
            seq: Some(task_seq),
            human_key: Some(format_execution_task_key(task_seq)),
            title: input.title.clone(),
            status: status.to_string(),
            priority: input.priority.clone(),
            bucket_id: input.bucket_id.clone(),
            rank: input.rank.clone(),
            start_date: input.start_date.clone(),
            due_date: input.due_date.clone(),
            completed_at: completed_at.map(ToString::to_string),
            notes: input.notes.clone(),
            gates: Vec::new(),
            row_version: 1,
            updated_seq: seq,
            deleted_seq: None,
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn patch_execution_task_inner(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = load_single_execution_task(&tx, plan_id, task_id)?
            .ok_or_else(|| StorageError::NotFound(format!("execution_task={task_id}")))?;

        let next_status = input.status.as_deref().unwrap_or(&existing.status);
        validate_execution_task_status(next_status)?;
        // A3.1 QA Gate Hard Lock 검증
        let gate_statuses: Vec<&str> = existing.gates.iter().map(|g| g.status.as_str()).collect();
        validate_gate_hard_lock(next_status, &gate_statuses)?;

        let next_title = input.title.as_deref().unwrap_or(&existing.title);
        let next_priority = input.priority.as_ref().or(existing.priority.as_ref());
        if let Some(p) = next_priority {
            validate_execution_task_priority(p)?;
        }
        let next_bucket = input.bucket_id.as_ref().or(existing.bucket_id.as_ref());
        let next_rank = input.rank.as_deref().unwrap_or(&existing.rank);
        let next_due = input.due_date.as_ref().or(existing.due_date.as_ref());
        let next_notes = input.notes.as_ref().or(existing.notes.as_ref());
        let next_completed = if next_status == "done" {
            existing.completed_at.as_deref().or(Some(now))
        } else {
            None
        };

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE execution_tasks
             SET title = ?3, status = ?4, priority = ?5, bucket_id = ?6, rank = ?7,
                 due_date = ?8, notes = ?9, completed_at = ?10,
                 row_version = row_version + 1, updated_seq = ?11, updated_at = ?12
             WHERE id = ?1 AND plan_id = ?2",
            params![
                task_id,
                plan_id,
                next_title,
                next_status,
                next_priority,
                next_bucket,
                next_rank,
                next_due,
                next_notes,
                next_completed,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let before = json!({ "title": existing.title, "status": existing.status }).to_string();
        let after = json!({ "title": next_title, "status": next_status }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "execution_task.update",
            "execution_task",
            task_id,
            &["title", "status"],
            Some(&before),
            Some(&after),
            "normal",
            now,
        )?;

        let updated = load_single_execution_task(&tx, plan_id, task_id)?
            .ok_or_else(|| StorageError::NotFound(format!("execution_task={task_id}")))?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(updated)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for gate creation"
    )]
    pub(crate) fn create_gate_tag_inner(
        &self,
        plan_id: &str,
        execution_task_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError> {
        let gate_type = input.gate_type.as_deref().unwrap_or("qa");
        validate_gate_type(gate_type)?;

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let task_status: Option<String> = tx
            .query_row(
                "SELECT status FROM execution_tasks WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![execution_task_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(curr_status) = task_status else {
            return Err(StorageError::NotFound(format!(
                "execution_task={execution_task_id}"
            )));
        };

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "INSERT INTO gate_tags (
                id, plan_id, execution_task_id, gate_type, required_role, title, status, fail_reason,
                verified_by, verified_at, rank, row_version, updated_seq, deleted_seq,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'unverified', NULL, NULL, NULL, ?7, 1, ?8, NULL, ?9, ?9)",
            params![
                gate_id,
                plan_id,
                execution_task_id,
                gate_type,
                input.required_role,
                input.title,
                input.rank,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after = json!({ "title": input.title, "status": "unverified", "gateType": gate_type })
            .to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "gate.create",
            "gate_tag",
            gate_id,
            &["title", "status", "gateType"],
            None,
            Some(&after),
            "normal",
            now,
        )?;

        // A3.1 Hard Lock (settleTaskByGates): 이미 done인 작업에 미통과 게이트가 추가되면 inProgress로 복귀
        if curr_status == "done" {
            settle_execution_task_status(
                &tx,
                plan_id,
                execution_task_id,
                &curr_status,
                "inProgress",
                gate_id,
                actor_user_id,
                tx_id,
                now,
            )?;
        }

        tx.commit().map_err(map_sqlite_err)?;

        Ok(GateTagRecord {
            id: gate_id.to_string(),
            plan_id: plan_id.to_string(),
            execution_task_id: execution_task_id.to_string(),
            gate_type: gate_type.to_string(),
            required_role: input.required_role.clone(),
            title: input.title.clone(),
            status: "unverified".to_string(),
            fail_reason: None,
            verified_by: None,
            verified_at: None,
            rank: input.rank.clone(),
            row_version: 1,
            updated_seq: seq,
            deleted_seq: None,
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validates FSM transition, updates gate, and atomically settles parent execution_task"
    )]
    pub(crate) fn patch_gate_tag_inner(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, plan_id, execution_task_id, gate_type, required_role, title, status,
                        fail_reason, verified_by, verified_at, rank, row_version, updated_seq,
                        deleted_seq, created_at, updated_at
                 FROM gate_tags
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![gate_id, plan_id],
                row_to_gate,
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or_else(|| StorageError::NotFound(format!("gate_tag={gate_id}")))?;

        // A3.1: 유효 FSM 전이 + failed 시 비어 있지 않은 fail_reason 필수 + non-failed 시 fail_reason 제거
        let fail_reason = validate_gate_transition(
            &existing.status,
            &input.status,
            input.fail_reason.as_deref(),
        )?;

        let verified_by = if matches!(input.status.as_str(), "passed" | "failed") {
            Some(actor_user_id)
        } else {
            None
        };
        let verified_at = verified_by.map(|_| now);

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE gate_tags
             SET status = ?3, fail_reason = ?4, verified_by = ?5, verified_at = ?6,
                 row_version = row_version + 1, updated_seq = ?7, updated_at = ?8
             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![
                gate_id,
                plan_id,
                input.status,
                fail_reason,
                verified_by,
                verified_at,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let before =
            json!({ "status": existing.status, "failReason": existing.fail_reason }).to_string();
        let after = json!({ "status": input.status, "failReason": fail_reason }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "gate.update",
            "gate_tag",
            gate_id,
            &["status", "failReason"],
            Some(&before),
            Some(&after),
            "normal",
            now,
        )?;

        // A3.1 Hard Lock (src/store/gate-ops.ts settleTaskByGates):
        // - 모든 게이트가 passed면 부모 execution_task를 done으로 자동 확정
        // - done 작업의 게이트가 failed/ready/unverified로 열리면 inProgress로 자동 복귀
        let parent_task_status: Option<String> = tx
            .query_row(
                "SELECT status FROM execution_tasks
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![existing.execution_task_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        if let Some(curr_task_status) = parent_task_status {
            let all_statuses: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT status FROM gate_tags
                         WHERE plan_id = ?1 AND execution_task_id = ?2 AND deleted_seq IS NULL",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![plan_id, existing.execution_task_id], |r| r.get(0))
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(map_sqlite_err)?
            };
            let status_refs: Vec<&str> = all_statuses.iter().map(String::as_str).collect();
            if let Some(settled_status) =
                settle_task_status_by_gates(&curr_task_status, &status_refs)
            {
                settle_execution_task_status(
                    &tx,
                    plan_id,
                    &existing.execution_task_id,
                    &curr_task_status,
                    settled_status,
                    gate_id,
                    actor_user_id,
                    tx_id,
                    now,
                )?;
            }
        }

        let gate = tx
            .query_row(
                "SELECT id, plan_id, execution_task_id, gate_type, required_role, title, status,
                        fail_reason, verified_by, verified_at, rank, row_version, updated_seq,
                        deleted_seq, created_at, updated_at
                 FROM gate_tags WHERE id = ?1",
                params![gate_id],
                row_to_gate,
            )
            .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(gate)
    }

    pub(crate) fn list_records_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<RecordItem>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                        probability, impact_score, due_date, sections_json, closed_at,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM records
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY kind ASC, seq ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_record)
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub(crate) fn create_record_inner(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError> {
        validate_record_kind_status(&input.kind, &input.status)?;
        let closed_at = if is_record_closed_status(&input.status) {
            Some(now)
        } else {
            None
        };
        let sections = input.sections.clone().unwrap_or_else(|| json!({}));
        let sections_str = sections.to_string();

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let item_seq = allocate_plan_counter(&tx, plan_id, &input.kind)?;
        let plan_seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO records (
                id, plan_id, kind, seq, title, author_user_id, status, severity,
                probability, impact_score, due_date, sections_json, closed_at,
                row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, NULL, ?15, ?15)",
            params![
                record_id,
                plan_id,
                input.kind,
                item_seq,
                input.title,
                actor_user_id,
                input.status,
                input.severity,
                input.probability,
                input.impact_score,
                input.due_date,
                sections_str,
                closed_at,
                plan_seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after =
            json!({ "kind": input.kind, "seq": item_seq, "title": input.title, "status": input.status })
                .to_string();
        insert_op_log(
            &tx,
            plan_id,
            plan_seq,
            tx_id,
            None,
            actor_user_id,
            "record.create",
            "record",
            record_id,
            &["kind", "seq", "title", "status"],
            None,
            Some(&after),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(RecordItem {
            id: record_id.to_string(),
            plan_id: plan_id.to_string(),
            human_key: Some(format_record_key(&input.kind, item_seq)),
            kind: input.kind.clone(),
            seq: item_seq,
            title: input.title.clone(),
            author_user_id: Some(actor_user_id.to_string()),
            status: input.status.clone(),
            severity: input.severity.clone(),
            probability: input.probability,
            impact_score: input.impact_score,
            due_date: input.due_date.clone(),
            sections,
            closed_at: closed_at.map(ToString::to_string),
            row_version: 1,
            updated_seq: plan_seq,
            deleted_seq: None,
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn patch_record_inner(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                        probability, impact_score, due_date, sections_json, closed_at,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM records WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![record_id, plan_id],
                row_to_record,
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or_else(|| StorageError::NotFound(format!("record={record_id}")))?;

        let next_status = input.status.as_deref().unwrap_or(&existing.status);
        validate_record_kind_status(&existing.kind, next_status)?;

        let next_title = input.title.as_deref().unwrap_or(&existing.title);
        let next_severity = input.severity.as_ref().or(existing.severity.as_ref());
        let next_sections = input.sections.as_ref().unwrap_or(&existing.sections);
        // A3.3 종결 타임스탬프 일관성: 비종결 상태(예: occurred, accepted)로 전이 시 과거 closed_at 제거
        let is_closed = is_record_closed_status(next_status);
        let next_closed_at = if is_closed {
            existing.closed_at.as_deref().or(Some(now))
        } else {
            None
        };

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE records
             SET title = ?3, status = ?4, severity = ?5, sections_json = ?6, closed_at = ?7,
                 row_version = row_version + 1, updated_seq = ?8, updated_at = ?9
             WHERE id = ?1 AND plan_id = ?2",
            params![
                record_id,
                plan_id,
                next_title,
                next_status,
                next_severity,
                next_sections.to_string(),
                next_closed_at,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after = json!({ "title": next_title, "status": next_status }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "record.update",
            "record",
            record_id,
            &["title", "status"],
            None,
            Some(&after),
            "normal",
            now,
        )?;

        let updated = tx
            .query_row(
                "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                        probability, impact_score, due_date, sections_json, closed_at,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM records WHERE id = ?1",
                params![record_id],
                row_to_record,
            )
            .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(updated)
    }

    pub(crate) fn list_intakes_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<IntakeItem>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, seq, title, description, source, intake_type, status, priority,
                        requester, target_wbs_task_id, gate_tag_type, acceptance_criteria_json,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM intakes
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY seq ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], |r| {
                let criteria_raw: String = r.get(12)?;
                let seq: i64 = r.get(2)?;
                Ok(IntakeItem {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    seq,
                    human_key: Some(format_intake_key(seq)),
                    title: r.get(3)?,
                    description: r.get(4)?,
                    source: r.get(5)?,
                    intake_type: r.get(6)?,
                    status: r.get(7)?,
                    priority: r.get(8)?,
                    requester: r.get(9)?,
                    target_wbs_task_id: r.get(10)?,
                    gate_tag_type: r.get(11)?,
                    acceptance_criteria: serde_json::from_str(&criteria_raw).unwrap_or_default(),
                    row_version: r.get(13)?,
                    updated_seq: r.get(14)?,
                    deleted_seq: r.get(15)?,
                    created_at: r.get(16)?,
                    updated_at: r.get(17)?,
                })
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub(crate) fn create_intake_inner(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateIntakeInput,
        now: &str,
    ) -> Result<IntakeItem, StorageError> {
        let description = input.description.clone().unwrap_or_default();
        let source = input.source.as_deref().unwrap_or("internal");
        let intake_type = input.intake_type.as_deref().unwrap_or("newScope");
        let priority = input.priority.as_deref().unwrap_or("medium");
        validate_intake_source(source)?;
        validate_intake_type(intake_type)?;
        validate_intake_priority(priority)?;
        if let Some(ref gt) = input.gate_tag_type {
            validate_gate_type(gt)?;
        }
        let criteria = input.acceptance_criteria.clone().unwrap_or_default();
        let criteria_json =
            serde_json::to_string(&criteria).map_err(|e| StorageError::Database(e.to_string()))?;

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let item_seq = allocate_plan_counter(&tx, plan_id, "intake")?;
        let plan_seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO intakes (
                id, plan_id, seq, title, description, source, intake_type, status, priority,
                author_user_id, requester, target_wbs_task_id, gate_tag_type,
                acceptance_criteria_json, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9, ?10, ?11, ?12, ?13, 1, ?14, NULL, ?15, ?15)",
            params![
                intake_id,
                plan_id,
                item_seq,
                input.title,
                description,
                source,
                intake_type,
                priority,
                actor_user_id,
                input.requester,
                input.target_wbs_task_id,
                input.gate_tag_type,
                criteria_json,
                plan_seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after = json!({ "seq": item_seq, "title": input.title }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            plan_seq,
            tx_id,
            None,
            actor_user_id,
            "intake.create",
            "intake",
            intake_id,
            &["seq", "title"],
            None,
            Some(&after),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(IntakeItem {
            id: intake_id.to_string(),
            plan_id: plan_id.to_string(),
            seq: item_seq,
            human_key: Some(format_intake_key(item_seq)),
            title: input.title.clone(),
            description,
            source: source.to_string(),
            intake_type: intake_type.to_string(),
            status: "pending".to_string(),
            priority: priority.to_string(),
            requester: input.requester.clone(),
            target_wbs_task_id: input.target_wbs_task_id.clone(),
            gate_tag_type: input.gate_tag_type.clone(),
            acceptance_criteria: criteria,
            row_version: 1,
            updated_seq: plan_seq,
            deleted_seq: None,
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn list_documents_inner(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<DocumentSummary>, StorageError> {
        let conn = self.lock_conn();
        // 목록 조회에서는 무거운 blocks_json을 제외하고, 타인의 private 문서는 서버에서 완전 은닉한다.
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, seq, title, kind, visibility, author_user_id,
                        held_at, row_version, updated_seq, created_at, updated_at
                 FROM documents
                 WHERE plan_id = ?1
                   AND deleted_seq IS NULL
                   AND (visibility = 'plan' OR author_user_id = ?2)
                 ORDER BY seq ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id, viewer_user_id], row_to_doc_summary)
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    pub(crate) fn get_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        viewer_user_id: &str,
    ) -> Result<Option<DocumentDetail>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, plan_id, seq, title, kind, visibility, author_user_id,
                    held_at, row_version, updated_seq, created_at, updated_at,
                    blocks_json, plain_text
             FROM documents
             WHERE id = ?1 AND plan_id = ?2
               AND deleted_seq IS NULL
               AND (visibility = 'plan' OR author_user_id = ?3)",
            params![doc_id, plan_id, viewer_user_id],
            |r| {
                let summary = row_to_doc_summary(r)?;
                let blocks_raw: String = r.get(12)?;
                let plain_text: String = r.get(13)?;
                Ok(DocumentDetail {
                    summary,
                    blocks: serde_json::from_str(&blocks_raw).unwrap_or_else(|_| json!([])),
                    plain_text,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn create_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError> {
        let kind = input.kind.as_deref().unwrap_or("memo");
        if !matches!(kind, "meeting" | "memo" | "material") {
            return Err(StorageError::Domain(DomainError::Validation(format!(
                "허용되지 않는 문서 분류입니다: {kind}"
            ))));
        }
        let visibility = input.visibility.as_deref().unwrap_or("private");
        if !matches!(visibility, "private" | "plan") {
            return Err(StorageError::Domain(DomainError::Validation(format!(
                "허용되지 않는 문서 공개 범위입니다: {visibility}"
            ))));
        }
        let blocks = input.blocks.clone().unwrap_or_else(|| json!([]));
        let plain_text = input.plain_text.clone().unwrap_or_default();

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let doc_seq = allocate_plan_counter(&tx, plan_id, "document")?;
        let plan_seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO documents (
                id, plan_id, seq, title, kind, visibility, author_user_id,
                blocks_json, plain_text, held_at, row_version, updated_seq, deleted_seq,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, NULL, ?12, ?12)",
            params![
                doc_id,
                plan_id,
                doc_seq,
                input.title,
                kind,
                visibility,
                actor_user_id,
                blocks.to_string(),
                plain_text,
                input.held_at,
                plan_seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let sensitivity = if visibility == "private" {
            "private_doc"
        } else {
            "normal"
        };
        let after =
            json!({ "seq": doc_seq, "title": input.title, "visibility": visibility }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            plan_seq,
            tx_id,
            None,
            actor_user_id,
            "document.create",
            "document",
            doc_id,
            &["seq", "title", "visibility"],
            None,
            Some(&after),
            sensitivity,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(DocumentDetail {
            summary: DocumentSummary {
                id: doc_id.to_string(),
                plan_id: plan_id.to_string(),
                seq: doc_seq,
                human_key: Some(format_document_key(doc_seq)),
                title: input.title.clone(),
                kind: kind.to_string(),
                visibility: visibility.to_string(),
                author_user_id: Some(actor_user_id.to_string()),
                held_at: input.held_at.clone(),
                row_version: 1,
                updated_seq: plan_seq,
                created_at: now.to_string(),
                updated_at: now.to_string(),
            },
            blocks,
            plain_text,
        })
    }

    pub(crate) fn patch_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing: Option<(DocumentSummary, String, String)> = tx
            .query_row(
                "SELECT id, plan_id, seq, title, kind, visibility, author_user_id,
                        held_at, row_version, updated_seq, created_at, updated_at,
                        blocks_json, plain_text
                 FROM documents
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![doc_id, plan_id],
                |r| Ok((row_to_doc_summary(r)?, r.get(12)?, r.get(13)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((summary, blocks_raw, plain_raw)) = existing else {
            return Err(StorageError::NotFound(format!("document={doc_id}")));
        };

        // 타인의 private 문서는 수정 불가
        if summary.visibility == "private"
            && summary.author_user_id.as_deref() != Some(actor_user_id)
        {
            return Err(StorageError::NotFound(format!("document={doc_id}")));
        }

        let next_title = input.title.as_deref().unwrap_or(&summary.title);
        let next_vis = input.visibility.as_deref().unwrap_or(&summary.visibility);
        if !matches!(next_vis, "private" | "plan") {
            return Err(StorageError::Domain(DomainError::Validation(format!(
                "허용되지 않는 문서 공개 범위입니다: {next_vis}"
            ))));
        }
        // Bug 3 (doc-visibility.ts canMakePrivate):
        // 비작성자는 타인이 작성한 'plan' 공개 문서를 'private'으로 전환(탈취)할 수 없다.
        if next_vis == "private"
            && summary.visibility != "private"
            && summary.author_user_id.as_deref() != Some(actor_user_id)
        {
            return Err(StorageError::Domain(DomainError::Forbidden(
                "타인이 작성한 공개 문서를 비공개(private)로 전환할 수 없습니다".to_string(),
            )));
        }
        let next_blocks = input
            .blocks
            .clone()
            .unwrap_or_else(|| serde_json::from_str(&blocks_raw).unwrap_or_else(|_| json!([])));
        let next_plain = input.plain_text.as_deref().unwrap_or(&plain_raw);

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE documents
             SET title = ?3, visibility = ?4, blocks_json = ?5, plain_text = ?6,
                 row_version = row_version + 1, updated_seq = ?7, updated_at = ?8
             WHERE id = ?1 AND plan_id = ?2",
            params![
                doc_id,
                plan_id,
                next_title,
                next_vis,
                next_blocks.to_string(),
                next_plain,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let sensitivity = if next_vis == "private" || summary.visibility == "private" {
            "private_doc"
        } else {
            "normal"
        };
        let after = json!({ "title": next_title, "visibility": next_vis }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "document.update",
            "document",
            doc_id,
            &["title", "visibility", "blocks"],
            None,
            Some(&after),
            sensitivity,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(DocumentDetail {
            summary: DocumentSummary {
                title: next_title.to_string(),
                visibility: next_vis.to_string(),
                row_version: summary.row_version + 1,
                updated_seq: seq,
                updated_at: now.to_string(),
                ..summary
            },
            blocks: next_blocks,
            plain_text: next_plain.to_string(),
        })
    }

    pub(crate) fn list_comments_inner(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<CommentRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, entity_type, entity_id, parent_comment_id, author_user_id,
                        body, row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM comments
                 WHERE plan_id = ?1 AND entity_type = ?2 AND entity_id = ?3 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id, entity_type, entity_id], |r| {
                Ok(CommentRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    entity_type: r.get(2)?,
                    entity_id: r.get(3)?,
                    parent_comment_id: r.get(4)?,
                    author_user_id: r.get(5)?,
                    body: r.get(6)?,
                    row_version: r.get(7)?,
                    updated_seq: r.get(8)?,
                    deleted_seq: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for comment creation"
    )]
    pub(crate) fn create_comment_inner(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        comment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateCommentInput,
        now: &str,
    ) -> Result<CommentRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO comments (
                id, plan_id, entity_type, entity_id, parent_comment_id, author_user_id,
                body, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, NULL, ?9, ?9)",
            params![
                comment_id,
                plan_id,
                entity_type,
                entity_id,
                input.parent_comment_id,
                actor_user_id,
                input.body,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let after = json!({ "entityType": entity_type, "entityId": entity_id }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "comment.add",
            "comment",
            comment_id,
            &["body"],
            None,
            Some(&after),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(CommentRecord {
            id: comment_id.to_string(),
            plan_id: plan_id.to_string(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            parent_comment_id: input.parent_comment_id.clone(),
            author_user_id: Some(actor_user_id.to_string()),
            body: input.body.clone(),
            row_version: 1,
            updated_seq: seq,
            deleted_seq: None,
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "queries all 4 S4 financial tables in one response"
    )]
    pub(crate) fn get_plan_financials_inner(
        &self,
        plan_id: &str,
    ) -> Result<PlanFinancialsResponse, StorageError> {
        let conn = self.lock_conn();

        let budget = conn
            .query_row(
                "SELECT plan_id, total_budget, target_labor_cost, target_solution_cost,
                        target_expense_cost, contingency_cost, currency, cost_options_json,
                        row_version, updated_seq, updated_at
                 FROM finance_budgets WHERE plan_id = ?1",
                params![plan_id],
                |r| {
                    let opts_raw: String = r.get(7)?;
                    Ok(FinanceBudgetRecord {
                        plan_id: r.get(0)?,
                        total_budget: r.get(1)?,
                        target_labor_cost: r.get(2)?,
                        target_solution_cost: r.get(3)?,
                        target_expense_cost: r.get(4)?,
                        contingency_cost: r.get(5)?,
                        currency: r.get(6)?,
                        cost_options: serde_json::from_str(&opts_raw).unwrap_or_else(|_| json!({})),
                        row_version: r.get(8)?,
                        updated_seq: r.get(9)?,
                        updated_at: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let mut stmt_ca = conn
            .prepare(
                "SELECT id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                        row_version, updated_seq, created_at, updated_at
                 FROM finance_cost_actuals
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY period_start ASC",
            )
            .map_err(map_sqlite_err)?;
        let cost_actuals = stmt_ca
            .query_map(params![plan_id], |r| {
                Ok(FinanceCostActualRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    wbs_task_id: r.get(2)?,
                    period_start: r.get(3)?,
                    period_end: r.get(4)?,
                    amount: r.get(5)?,
                    note: r.get(6)?,
                    row_version: r.get(7)?,
                    updated_seq: r.get(8)?,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;

        let mut stmt_tc = conn
            .prepare(
                "SELECT wbs_task_id, plan_id, actual_cost, row_version, updated_seq, updated_at
                 FROM finance_task_costs WHERE plan_id = ?1",
            )
            .map_err(map_sqlite_err)?;
        let task_costs = stmt_tc
            .query_map(params![plan_id], |r| {
                Ok(FinanceTaskCostRecord {
                    wbs_task_id: r.get(0)?,
                    plan_id: r.get(1)?,
                    actual_cost: r.get(2)?,
                    row_version: r.get(3)?,
                    updated_seq: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;

        let mut stmt_sol = conn
            .prepare(
                "SELECT id, plan_id, name, category, vendor, billing_cycle, unit_cost,
                        quantity, total_cost, status, row_version, updated_seq
                 FROM finance_solutions
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let solutions = stmt_sol
            .query_map(params![plan_id], |r| {
                Ok(FinanceSolutionRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    name: r.get(2)?,
                    category: r.get(3)?,
                    vendor: r.get(4)?,
                    billing_cycle: r.get(5)?,
                    unit_cost: r.get(6)?,
                    quantity: r.get(7)?,
                    total_cost: r.get(8)?,
                    status: r.get(9)?,
                    row_version: r.get(10)?,
                    updated_seq: r.get(11)?,
                })
            })
            .map_err(map_sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;

        Ok(PlanFinancialsResponse {
            plan_id: plan_id.to_string(),
            budget,
            cost_actuals,
            task_costs,
            solutions,
        })
    }

    pub(crate) fn upsert_finance_budget_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertFinanceBudgetInput,
        now: &str,
    ) -> Result<FinanceBudgetRecord, StorageError> {
        let currency = input.currency.as_deref().unwrap_or("KRW");
        let cost_options = input.cost_options.clone().unwrap_or_else(|| json!({}));

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO finance_budgets (
                plan_id, total_budget, target_labor_cost, target_solution_cost,
                target_expense_cost, contingency_cost, currency, cost_options_json,
                row_version, updated_seq, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10)
             ON CONFLICT (plan_id) DO UPDATE SET
                total_budget = excluded.total_budget,
                target_labor_cost = excluded.target_labor_cost,
                target_solution_cost = excluded.target_solution_cost,
                target_expense_cost = excluded.target_expense_cost,
                contingency_cost = excluded.contingency_cost,
                currency = excluded.currency,
                cost_options_json = excluded.cost_options_json,
                row_version = finance_budgets.row_version + 1,
                updated_seq = excluded.updated_seq,
                updated_at = excluded.updated_at",
            params![
                plan_id,
                input.total_budget,
                input.target_labor_cost,
                input.target_solution_cost,
                input.target_expense_cost,
                input.contingency_cost,
                currency,
                cost_options.to_string(),
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let row_version: i64 = tx
            .query_row(
                "SELECT row_version FROM finance_budgets WHERE plan_id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        // S4 민감 로그로 마킹 -> cost.view 없는 사용자의 changes/history에서 자동 은닉
        let after = json!({ "totalBudget": input.total_budget, "currency": currency }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.budget.upsert",
            "finance_budget",
            plan_id,
            &["totalBudget", "currency"],
            None,
            Some(&after),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(FinanceBudgetRecord {
            plan_id: plan_id.to_string(),
            total_budget: input.total_budget,
            target_labor_cost: input.target_labor_cost,
            target_solution_cost: input.target_solution_cost,
            target_expense_cost: input.target_expense_cost,
            contingency_cost: input.contingency_cost,
            currency: currency.to_string(),
            cost_options,
            row_version,
            updated_seq: seq,
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn list_plan_snapshots_inner(
        &self,
        plan_id: &str,
        kind: Option<&str>,
    ) -> Result<Vec<PlanSnapshotRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut out = Vec::new();
        if let Some(k) = kind {
            let mut stmt = conn
                .prepare(
                    "SELECT id, plan_id, kind, at_seq, name, period_key, version, note,
                            payload_json, created_by, created_at
                     FROM plan_snapshots
                     WHERE plan_id = ?1 AND kind = ?2
                     ORDER BY at_seq DESC, created_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, k], row_to_snapshot)
                .map_err(map_sqlite_err)?;
            for item in rows {
                out.push(item.map_err(map_sqlite_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, plan_id, kind, at_seq, name, period_key, version, note,
                            payload_json, created_by, created_at
                     FROM plan_snapshots
                     WHERE plan_id = ?1
                     ORDER BY at_seq DESC, created_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id], row_to_snapshot)
                .map_err(map_sqlite_err)?;
            for item in rows {
                out.push(item.map_err(map_sqlite_err)?);
            }
        }
        Ok(out)
    }

    pub(crate) fn create_plan_snapshot_inner(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        input: &CreateSnapshotInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let at_seq: i64 = tx
            .query_row(
                "SELECT current_seq FROM plans WHERE id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO plan_snapshots (
                id, plan_id, kind, at_seq, name, period_key, version, note,
                payload_json, created_by, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10)",
            params![
                snapshot_id,
                plan_id,
                input.kind,
                at_seq,
                input.name,
                input.period_key,
                input.note,
                input.payload.to_string(),
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        if input.kind == "baseline" {
            let current_settings_raw: String = tx
                .query_row(
                    "SELECT settings_json FROM plans WHERE id = ?1",
                    params![plan_id],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            let mut settings_val: serde_json::Value =
                serde_json::from_str(&current_settings_raw).unwrap_or_else(|_| json!({}));
            if let Some(obj) = settings_val.as_object_mut() {
                obj.insert(
                    "activeBaselineId".to_string(),
                    serde_json::Value::String(snapshot_id.to_string()),
                );
            }
            tx.execute(
                "UPDATE plans
                 SET active_baseline_snapshot_id = ?2, settings_json = ?3,
                     updated_by = ?4, updated_at = ?5
                 WHERE id = ?1",
                params![
                    plan_id,
                    snapshot_id,
                    settings_val.to_string(),
                    actor_user_id,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;

        Ok(PlanSnapshotRecord {
            id: snapshot_id.to_string(),
            plan_id: plan_id.to_string(),
            kind: input.kind.clone(),
            at_seq,
            name: input.name.clone(),
            period_key: input.period_key.clone(),
            version: 1,
            note: input.note.clone(),
            payload: input.payload.clone(),
            created_by: Some(actor_user_id.to_string()),
            created_at: now.to_string(),
        })
    }

    pub(crate) fn is_execution_task_owned_or_assigned_inner(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<Option<bool>, StorageError> {
        let conn = self.lock_conn();
        let created_by: Option<Option<String>> = conn
            .query_row(
                "SELECT created_by FROM execution_tasks
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![task_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(creator) = created_by else {
            return Ok(None);
        };
        if creator.as_deref() == Some(user_id) {
            return Ok(Some(true));
        }
        let assigned: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entity_assignees ea
                 WHERE ea.plan_id = ?1
                   AND ea.entity_type = 'execution_task'
                   AND ea.entity_id = ?2
                   AND ea.deleted_seq IS NULL
                   AND (
                     ea.assignee_ref = ?3
                     OR ea.assignee_ref IN (
                       SELECT r.id FROM resources r
                       WHERE r.workspace_id = (SELECT p.workspace_id FROM plans p WHERE p.id = ?1)
                         AND r.linked_user_id = ?3
                         AND r.deleted_at IS NULL
                     )
                   )",
                params![plan_id, task_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Ok(Some(assigned > 0))
    }

    pub(crate) fn get_gate_parent_execution_task_id_inner(
        &self,
        plan_id: &str,
        gate_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT execution_task_id FROM gate_tags
             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![gate_id, plan_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn get_record_meta_inner(
        &self,
        plan_id: &str,
        record_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT kind, status, author_user_id FROM records
             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![record_id, plan_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn get_document_edit_info_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, Option<String>, bool)>, StorageError> {
        let conn = self.lock_conn();
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT visibility, author_user_id FROM documents
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![doc_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((visibility, author_user_id)) = row else {
            return Ok(None);
        };
        let linked_own: i64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM entity_links el
                 JOIN execution_tasks et
                   ON et.id = el.target_id
                  AND et.plan_id = el.plan_id
                  AND et.deleted_seq IS NULL
                 WHERE el.plan_id = ?1
                   AND el.source_type = 'document'
                   AND el.source_id = ?2
                   AND el.target_type = 'execution_task'
                   AND el.deleted_seq IS NULL
                   AND (
                     et.created_by = ?3
                     OR EXISTS (
                       SELECT 1 FROM entity_assignees ea
                       WHERE ea.plan_id = el.plan_id
                         AND ea.entity_type = 'execution_task'
                         AND ea.entity_id = et.id
                         AND ea.deleted_seq IS NULL
                         AND (
                           ea.assignee_ref = ?3
                           OR ea.assignee_ref IN (
                             SELECT r.id FROM resources r
                             WHERE r.workspace_id = (SELECT p.workspace_id FROM plans p WHERE p.id = ?1)
                               AND r.linked_user_id = ?3
                               AND r.deleted_at IS NULL
                           )
                         )
                     )
                   )",
                params![plan_id, doc_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Ok(Some((visibility, author_user_id, linked_own > 0)))
    }
}

fn load_gates_by_plan(
    conn: &Connection,
    plan_id: &str,
) -> Result<HashMap<String, Vec<GateTagRecord>>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, plan_id, execution_task_id, gate_type, required_role, title, status,
                    fail_reason, verified_by, verified_at, rank, row_version, updated_seq,
                    deleted_seq, created_at, updated_at
             FROM gate_tags
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY rank ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![plan_id], row_to_gate)
        .map_err(map_sqlite_err)?;
    let mut map: HashMap<String, Vec<GateTagRecord>> = HashMap::new();
    for item in rows {
        let gate = item.map_err(map_sqlite_err)?;
        map.entry(gate.execution_task_id.clone())
            .or_default()
            .push(gate);
    }
    Ok(map)
}

fn load_single_execution_task(
    conn: &Connection,
    plan_id: &str,
    task_id: &str,
) -> Result<Option<ExecutionTaskRecord>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, plan_id, execution_task_id, gate_type, required_role, title, status,
                    fail_reason, verified_by, verified_at, rank, row_version, updated_seq,
                    deleted_seq, created_at, updated_at
             FROM gate_tags
             WHERE plan_id = ?1 AND execution_task_id = ?2 AND deleted_seq IS NULL
             ORDER BY rank ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let gates = stmt
        .query_map(params![plan_id, task_id], row_to_gate)
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    conn.query_row(
        "SELECT id, plan_id, seq, title, status, priority, bucket_id, rank,
                start_date, due_date, completed_at, notes,
                row_version, updated_seq, deleted_seq, created_at, updated_at
         FROM execution_tasks
         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
        params![task_id, plan_id],
        |r| {
            let seq: Option<i64> = r.get(2)?;
            Ok(ExecutionTaskRecord {
                id: r.get(0)?,
                plan_id: r.get(1)?,
                seq,
                human_key: seq.map(format_execution_task_key),
                title: r.get(3)?,
                status: r.get(4)?,
                priority: r.get(5)?,
                bucket_id: r.get(6)?,
                rank: r.get(7)?,
                start_date: r.get(8)?,
                due_date: r.get(9)?,
                completed_at: r.get(10)?,
                notes: r.get(11)?,
                gates: gates.clone(),
                row_version: r.get(12)?,
                updated_seq: r.get(13)?,
                deleted_seq: r.get(14)?,
                created_at: r.get(15)?,
                updated_at: r.get(16)?,
            })
        },
    )
    .optional()
    .map_err(map_sqlite_err)
}

fn row_to_gate(r: &rusqlite::Row<'_>) -> rusqlite::Result<GateTagRecord> {
    Ok(GateTagRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        execution_task_id: r.get(2)?,
        gate_type: r.get(3)?,
        required_role: r.get(4)?,
        title: r.get(5)?,
        status: r.get(6)?,
        fail_reason: r.get(7)?,
        verified_by: r.get(8)?,
        verified_at: r.get(9)?,
        rank: r.get(10)?,
        row_version: r.get(11)?,
        updated_seq: r.get(12)?,
        deleted_seq: r.get(13)?,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    })
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecordItem> {
    let sections_raw: String = r.get(11)?;
    let kind: String = r.get(2)?;
    let seq: i64 = r.get(3)?;
    Ok(RecordItem {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        human_key: Some(format_record_key(&kind, seq)),
        kind,
        seq,
        title: r.get(4)?,
        author_user_id: r.get(5)?,
        status: r.get(6)?,
        severity: r.get(7)?,
        probability: r.get(8)?,
        impact_score: r.get(9)?,
        due_date: r.get(10)?,
        sections: serde_json::from_str(&sections_raw).unwrap_or_else(|_| json!({})),
        closed_at: r.get(12)?,
        row_version: r.get(13)?,
        updated_seq: r.get(14)?,
        deleted_seq: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

fn row_to_doc_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<DocumentSummary> {
    let seq: i64 = r.get(2)?;
    Ok(DocumentSummary {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        seq,
        human_key: Some(format_document_key(seq)),
        title: r.get(3)?,
        kind: r.get(4)?,
        visibility: r.get(5)?,
        author_user_id: r.get(6)?,
        held_at: r.get(7)?,
        row_version: r.get(8)?,
        updated_seq: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn row_to_snapshot(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlanSnapshotRecord> {
    let payload_raw: String = r.get(8)?;
    Ok(PlanSnapshotRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        kind: r.get(2)?,
        at_seq: r.get(3)?,
        name: r.get(4)?,
        period_key: r.get(5)?,
        version: r.get(6)?,
        note: r.get(7)?,
        payload: serde_json::from_str(&payload_raw).unwrap_or_else(|_| json!({})),
        created_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}
