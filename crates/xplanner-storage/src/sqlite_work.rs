//! Wave 2 Group 04 SQLite 저장소 구현:
//! 도메인 DELETE/복원/영구삭제 · 체크리스트/작업전환 · 반복작업 · 링크/담당자/라벨 ·
//! A3.2 Intake->Task · A3.3 RAID 워크플로우 · 문서->작업 · 이해관계자/RACI(Single-A)/인력배정 ·
//! S4 재무 4테이블 · 주간보고 초안/마감 · 히스토리 & 선택적 Undo.

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use uuid::Uuid;
use xplanner_domain::{
    format_execution_task_key, format_intake_key, format_record_key, AcceptIntakeToTaskResult,
    ChecklistItemRecord, CloseWeeklyInput, CommentRecord, CreateChecklistItemInput,
    CreateCostActualInput, CreateEntityLinkInput, CreateResourceAssignmentInput,
    CreateSolutionInput, CreateStakeholderInput, CreateTaskFromRecordInput,
    CreateWorkFromDocumentInput, DomainError, EntityAssigneeRecord, EntityLabelRecord,
    EntityLinkRecord, ExecutionTaskRecord, FinanceAssignmentRateRecord, FinanceCostActualRecord,
    FinanceSolutionRecord, FinanceTaskCostRecord, GateTagRecord, IntakeItem, OpLogEntry,
    PatchChecklistItemInput, PatchCostActualInput, PatchIntakeInput, PatchResourceAssignmentInput,
    PatchSolutionInput, PatchStakeholderInput, PlanHistoryQuery, PlanHistoryResponse,
    PlanSnapshotRecord, PutAssignmentRatesInput, PutEntityAssigneesInput, PutEntityLabelsInput,
    PutRaciBatchInput, PutTaskCostsInput, PutWeeklyDraftInput, RaciEntryRecord, RaiseIssueInput,
    RecordItem, ResourceAssignmentRecord, Sensitivity, StakeholderRecord, SupersedeRecordInput,
    UndoPlanResult, UpsertAssignmentRateInput, UpsertTaskCostInput, WeeklyDraftRecord,
};

use crate::sqlite::{allocate_execution_task_seq, map_sqlite_err, SqliteStorage};
use crate::sqlite_sync::{bump_plan_seq, insert_op_log};
use crate::StorageError;

/// 클라이언트가 보낸 id가 다른 플랜의 행과 충돌하면 `DO UPDATE ... WHERE plan_id` 가드에 막혀
/// 변경 행 수가 0이 된다. 이를 조용히 성공으로 넘기지 않고 충돌로 돌려준다.
fn ensure_upsert_in_plan(changed: usize, entity: &str, id: &str) -> Result<(), StorageError> {
    if changed == 0 {
        return Err(StorageError::Conflict(format!(
            "{entity} {id}는 다른 플랜에 속해 있어 갱신할 수 없습니다"
        )));
    }
    Ok(())
}

/// 재무 행이 참조하는 작업/배정이 같은 플랜 소속인지 확인한다.
/// `table`은 호출부의 정적 문자열만 받는다.
fn ensure_row_in_plan(
    tx: &rusqlite::Transaction<'_>,
    table: &'static str,
    id: &str,
    plan_id: &str,
) -> Result<(), StorageError> {
    let found: Option<i64> = tx
        .query_row(
            &format!("SELECT 1 FROM {table} WHERE id = ?1 AND plan_id = ?2"),
            params![id, plan_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    if found.is_none() {
        return Err(StorageError::NotFound(format!("{table} {id}")));
    }
    Ok(())
}

fn allocate_counter(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    scope: &str,
) -> Result<i64, StorageError> {
    let existing: Option<i64> = tx
        .query_row(
            "SELECT next_seq FROM plan_counters WHERE plan_id = ?1 AND scope = ?2",
            params![plan_id, scope],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    if let Some(seq) = existing {
        tx.execute(
            "UPDATE plan_counters SET next_seq = ?3 WHERE plan_id = ?1 AND scope = ?2",
            params![plan_id, scope, seq + 1],
        )
        .map_err(map_sqlite_err)?;
        Ok(seq)
    } else {
        tx.execute(
            "INSERT INTO plan_counters (plan_id, scope, next_seq) VALUES (?1, ?2, 2)",
            params![plan_id, scope],
        )
        .map_err(map_sqlite_err)?;
        Ok(1)
    }
}

fn row_to_checklist(r: &rusqlite::Row<'_>) -> rusqlite::Result<ChecklistItemRecord> {
    let state: String = r.get(5)?;
    let done = matches!(state.as_str(), "done" | "pass");
    Ok(ChecklistItemRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        owner_type: r.get(2)?,
        owner_id: r.get(3)?,
        label: r.get(4)?,
        state,
        done,
        dev_checked: r.get::<_, i64>(6)? != 0,
        fail_reason: r.get(7)?,
        assignee: r.get(8)?,
        due_date: r.get(9)?,
        rank: r.get(10)?,
        row_version: r.get(11)?,
        updated_seq: r.get(12)?,
        deleted_seq: r.get(13)?,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    })
}

fn row_to_entity_link(r: &rusqlite::Row<'_>) -> rusqlite::Result<EntityLinkRecord> {
    let meta_raw: String = r.get(7)?;
    Ok(EntityLinkRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        source_type: r.get(2)?,
        source_id: r.get(3)?,
        target_type: r.get(4)?,
        target_id: r.get(5)?,
        relation_type: r.get(6)?,
        meta: serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({})),
        missing_at: r.get(8)?,
        created_by: r.get(9)?,
        updated_seq: r.get(10)?,
        deleted_seq: r.get(11)?,
        created_at: r.get(12)?,
    })
}

fn row_to_stakeholder(r: &rusqlite::Row<'_>) -> rusqlite::Result<StakeholderRecord> {
    Ok(StakeholderRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        name: r.get(2)?,
        org: r.get(3)?,
        role: r.get(4)?,
        interest: r.get(5)?,
        influence: r.get(6)?,
        email: r.get(7)?,
        memo: r.get(8)?,
        row_version: r.get(9)?,
        updated_seq: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

fn row_to_assignment(r: &rusqlite::Row<'_>) -> rusqlite::Result<ResourceAssignmentRecord> {
    let monthly_raw: Option<String> = r.get(9)?;
    Ok(ResourceAssignmentRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        resource_id: r.get(2)?,
        project_role: r.get(3)?,
        access_role: r.get(4)?,
        start_date: r.get(5)?,
        end_date: r.get(6)?,
        allocation_ratio: r.get(7)?,
        planned_mm: r.get(8)?,
        monthly_overrides: monthly_raw.and_then(|s| serde_json::from_str(&s).ok()),
        row_version: r.get(10)?,
        updated_seq: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

fn row_to_cost_actual(r: &rusqlite::Row<'_>) -> rusqlite::Result<FinanceCostActualRecord> {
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
}

fn row_to_solution(r: &rusqlite::Row<'_>) -> rusqlite::Result<FinanceSolutionRecord> {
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
}

fn load_exec_task_with_gates(
    conn: &Connection,
    plan_id: &str,
    task_id: &str,
) -> Result<Option<ExecutionTaskRecord>, StorageError> {
    let mut rec = conn
        .query_row(
            "SELECT id, plan_id, seq, title, status, priority, bucket_id, rank,
                    start_date, due_date, completed_at, notes,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM execution_tasks WHERE id = ?1 AND plan_id = ?2",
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
                    gates: Vec::new(),
                    row_version: r.get(12)?,
                    updated_seq: r.get(13)?,
                    deleted_seq: r.get(14)?,
                    created_at: r.get(15)?,
                    updated_at: r.get(16)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)?;
    if let Some(ref mut task) = rec {
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, execution_task_id, gate_type, required_role, title, status,
                        fail_reason, verified_by, verified_at, rank,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM gate_tags
                 WHERE execution_task_id = ?1 AND deleted_seq IS NULL
                 ORDER BY rank ASC, id ASC",
            )
            .map_err(map_sqlite_err)?;
        task.gates = stmt
            .query_map(params![task_id], |r| {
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
            })
            .map_err(map_sqlite_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;
    }
    Ok(rec)
}

impl SqliteStorage {
    // =========================================================================
    // Domain DELETEs, Restore/Purge, Patch Intake & Patch Comment
    // =========================================================================

    pub(crate) fn get_comment_author_inner(
        &self,
        plan_id: &str,
        comment_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT author_user_id FROM comments
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![comment_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        Ok(row.flatten())
    }

    pub(crate) fn get_intake_author_inner(
        &self,
        plan_id: &str,
        intake_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT author_user_id FROM intakes
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![intake_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        Ok(row.flatten())
    }

    pub(crate) fn delete_execution_task_inner(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM execution_tasks
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![task_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE execution_tasks SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE gate_tags SET deleted_seq = ?3, updated_seq = ?3, updated_at = ?4
             WHERE execution_task_id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![task_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE checklist_items SET deleted_seq = ?3, updated_seq = ?3, updated_at = ?4
             WHERE owner_type = 'execution_task' AND owner_id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
            params![task_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE entity_links SET missing_at = ?3, updated_seq = ?4
             WHERE plan_id = ?1 AND target_type = 'execution_task' AND target_id = ?2
               AND source_type = 'document' AND deleted_seq IS NULL",
            params![plan_id, task_id, now, seq],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "execution_task.delete",
            "execution_task",
            task_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn delete_gate_tag_inner(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM gate_tags
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![gate_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE gate_tags SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![gate_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "gate_tag.delete",
            "gate_tag",
            gate_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn delete_record_inner(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM records
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![record_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE records SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![record_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE entity_links SET missing_at = ?3, updated_seq = ?4
             WHERE plan_id = ?1 AND target_type = 'record' AND target_id = ?2
               AND source_type = 'document' AND deleted_seq IS NULL",
            params![plan_id, record_id, now, seq],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "record.delete",
            "record",
            record_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn patch_intake_inner(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchIntakeInput,
        now: &str,
    ) -> Result<Option<IntakeItem>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur: Option<IntakeItem> = tx
            .query_row(
                "SELECT id, plan_id, seq, title, description, source, intake_type, status, priority,
                        requester, target_wbs_task_id, gate_tag_type, acceptance_criteria_json,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM intakes WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![intake_id, plan_id],
                row_to_intake,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut item) = cur else {
            return Ok(None);
        };
        if let Some(ref t) = input.title {
            item.title = t.trim().to_string();
        }
        if let Some(ref d) = input.description {
            item.description.clone_from(d);
        }
        if let Some(ref st) = input.status {
            item.status.clone_from(st);
        }
        if let Some(ref pr) = input.priority {
            item.priority.clone_from(pr);
        }
        if let Some(ref tw) = input.target_wbs_task_id {
            item.target_wbs_task_id.clone_from(tw);
        }
        if let Some(ref gt) = input.gate_tag_type {
            item.gate_tag_type.clone_from(gt);
        }
        if let Some(ref ac) = input.acceptance_criteria {
            item.acceptance_criteria.clone_from(ac);
        }

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let ac_json =
            serde_json::to_string(&item.acceptance_criteria).unwrap_or_else(|_| "[]".to_string());
        tx.execute(
            "UPDATE intakes
             SET title = ?3, description = ?4, status = ?5, priority = ?6,
                 target_wbs_task_id = ?7, gate_tag_type = ?8, acceptance_criteria_json = ?9,
                 review_note = COALESCE(?10, review_note), reviewed_by = ?11, reviewed_at = ?12,
                 row_version = row_version + 1, updated_seq = ?13, updated_at = ?12
             WHERE id = ?1 AND plan_id = ?2",
            params![
                intake_id,
                plan_id,
                item.title,
                item.description,
                item.status,
                item.priority,
                item.target_wbs_task_id,
                item.gate_tag_type,
                ac_json,
                input.review_note.as_ref().and_then(Option::as_deref),
                actor_user_id,
                now,
                seq
            ],
        )
        .map_err(map_sqlite_err)?;
        item.row_version += 1;
        item.updated_seq = seq;
        item.updated_at = now.to_string();

        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "intake.update",
            "intake",
            intake_id,
            &["status", "title"],
            None,
            Some(&json!({ "status": item.status, "title": item.title }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(item))
    }

    pub(crate) fn delete_intake_inner(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM intakes
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![intake_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE intakes SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![intake_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "intake.delete",
            "intake",
            intake_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn delete_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let vis: Option<String> = tx
            .query_row(
                "SELECT visibility FROM documents
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![doc_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(visibility) = vis else {
            return Ok(None);
        };
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE documents SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![doc_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        let sens = if visibility == "private" {
            "private_doc"
        } else {
            "normal"
        };
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "document.delete",
            "document",
            doc_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            sens,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn restore_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT visibility, author_user_id FROM documents
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NOT NULL",
                params![doc_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((visibility, author_user_id)) = row else {
            return Ok(None);
        };
        if visibility == "private" && author_user_id.as_deref() != Some(actor_user_id) {
            return Err(StorageError::Domain(DomainError::Forbidden(
                "타인의 비공개 문서는 복원할 수 없습니다".to_string(),
            )));
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE documents SET deleted_seq = NULL, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![doc_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        let sens = if visibility == "private" {
            "private_doc"
        } else {
            "normal"
        };
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "document.restore",
            "document",
            doc_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "restored": true }).to_string()),
            sens,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn purge_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT visibility, author_user_id FROM documents
                 WHERE id = ?1 AND plan_id = ?2",
                params![doc_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((visibility, author_user_id)) = row else {
            return Ok(false);
        };
        if visibility == "private" && author_user_id.as_deref() != Some(actor_user_id) {
            return Err(StorageError::Domain(DomainError::Forbidden(
                "타인의 비공개 문서는 영구 삭제할 수 없습니다".to_string(),
            )));
        }
        tx.execute(
            "DELETE FROM documents WHERE id = ?1 AND plan_id = ?2",
            params![doc_id, plan_id],
        )
        .map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "DELETE FROM entity_links WHERE plan_id = ?1 AND source_type = 'document' AND source_id = ?2",
            params![plan_id, doc_id],
        )
        .map_err(map_sqlite_err)?;
        let sens = if visibility == "private" {
            "private_doc"
        } else {
            "normal"
        };
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "document.purge",
            "document",
            doc_id,
            &["purged"],
            None,
            Some(&json!({ "purged": true }).to_string()),
            sens,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn patch_comment_inner(
        &self,
        plan_id: &str,
        comment_id: &str,
        body: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<CommentRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let target: Option<(String, String)> = tx
            .query_row(
                "SELECT entity_type, entity_id FROM comments
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![comment_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((entity_type, entity_id)) = target else {
            return Ok(None);
        };
        let sens =
            check_comment_doc_privacy(&tx, plan_id, &entity_type, &entity_id, actor_user_id)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE comments SET body = ?3, row_version = row_version + 1,
                updated_seq = ?4, updated_at = ?5
             WHERE id = ?1 AND plan_id = ?2",
            params![comment_id, plan_id, body, seq, now],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, entity_type, entity_id, parent_comment_id,
                        author_user_id, body, row_version, updated_seq, deleted_seq,
                        created_at, updated_at
                 FROM comments WHERE id = ?1",
                params![comment_id],
                |r| {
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
                },
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "comment.update",
            "comment",
            comment_id,
            &["body"],
            None,
            Some(&json!({ "body": body }).to_string()),
            sens,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_comment_inner(
        &self,
        plan_id: &str,
        comment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let target: Option<(String, String)> = tx
            .query_row(
                "SELECT entity_type, entity_id FROM comments
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![comment_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((entity_type, entity_id)) = target else {
            return Ok(None);
        };
        let sens =
            check_comment_doc_privacy(&tx, plan_id, &entity_type, &entity_id, actor_user_id)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE comments SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![comment_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "comment.delete",
            "comment",
            comment_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            sens,
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn delete_plan_snapshot_inner(
        &self,
        plan_id: &str,
        snapshot_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "DELETE FROM plan_snapshots WHERE id = ?1 AND plan_id = ?2",
                params![snapshot_id, plan_id],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    // =========================================================================
    // Checklists CRUD, Convert to Task & Recurrence Spawn
    // =========================================================================

    pub(crate) fn list_checklist_items_inner(
        &self,
        plan_id: &str,
        owner_id: Option<&str>,
    ) -> Result<Vec<ChecklistItemRecord>, StorageError> {
        let conn = self.lock_conn();
        if let Some(oid) = owner_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, plan_id, owner_type, owner_id, label, state, dev_checked,
                            fail_reason, assignee, due_date, rank, row_version, updated_seq,
                            deleted_seq, created_at, updated_at
                     FROM checklist_items
                     WHERE plan_id = ?1 AND owner_id = ?2 AND deleted_seq IS NULL
                     ORDER BY rank ASC, created_at ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, oid], row_to_checklist)
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, plan_id, owner_type, owner_id, label, state, dev_checked,
                            fail_reason, assignee, due_date, rank, row_version, updated_seq,
                            deleted_seq, created_at, updated_at
                     FROM checklist_items
                     WHERE plan_id = ?1 AND deleted_seq IS NULL
                     ORDER BY owner_id ASC, rank ASC, created_at ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id], row_to_checklist)
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
        }
    }

    pub(crate) fn create_checklist_item_inner(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateChecklistItemInput,
        now: &str,
    ) -> Result<ChecklistItemRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let owner_type = input.owner_type.as_deref().unwrap_or("execution_task");
        let state = input.state.as_deref().unwrap_or("pending");
        let rank = input.rank.as_deref().unwrap_or("a0");
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        tx.execute(
            "INSERT INTO checklist_items (
                id, plan_id, owner_type, owner_id, label, state, dev_checked,
                fail_reason, assignee, due_date, rank, row_version, updated_seq,
                deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, NULL, ?13, ?13)",
            params![
                item_id,
                plan_id,
                owner_type,
                input.owner_id,
                input.label.trim(),
                state,
                i64::from(input.dev_checked),
                input.fail_reason,
                input.assignee,
                input.due_date,
                rank,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, owner_type, owner_id, label, state, dev_checked,
                        fail_reason, assignee, due_date, rank, row_version, updated_seq,
                        deleted_seq, created_at, updated_at
                 FROM checklist_items WHERE id = ?1",
                params![item_id],
                row_to_checklist,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "checklist.create",
            "checklist_item",
            item_id,
            &["label", "state"],
            None,
            Some(&json!({ "label": rec.label, "state": rec.state }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn patch_checklist_item_inner(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchChecklistItemInput,
        now: &str,
    ) -> Result<Option<ChecklistItemRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, owner_type, owner_id, label, state, dev_checked,
                        fail_reason, assignee, due_date, rank, row_version, updated_seq,
                        deleted_seq, created_at, updated_at
                 FROM checklist_items WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![item_id, plan_id],
                row_to_checklist,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref lbl) = input.label {
            rec.label = lbl.trim().to_string();
        }
        if let Some(ref st) = input.state {
            rec.state.clone_from(st);
        } else if let Some(done) = input.done {
            rec.state = if done { "done" } else { "pending" }.to_string();
        }
        if let Some(dc) = input.dev_checked {
            rec.dev_checked = dc;
        }
        if let Some(ref fr) = input.fail_reason {
            rec.fail_reason.clone_from(fr);
        }
        if let Some(ref asg) = input.assignee {
            rec.assignee.clone_from(asg);
        }
        if let Some(ref dd) = input.due_date {
            rec.due_date.clone_from(dd);
        }
        if let Some(ref rk) = input.rank {
            rec.rank.clone_from(rk);
        }

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE checklist_items
             SET label = ?3, state = ?4, dev_checked = ?5, fail_reason = ?6,
                 assignee = ?7, due_date = ?8, rank = ?9,
                 row_version = row_version + 1, updated_seq = ?10, updated_at = ?11
             WHERE id = ?1 AND plan_id = ?2",
            params![
                item_id,
                plan_id,
                rec.label,
                rec.state,
                i64::from(rec.dev_checked),
                rec.fail_reason,
                rec.assignee,
                rec.due_date,
                rec.rank,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        rec.done = matches!(rec.state.as_str(), "done" | "pass");
        rec.row_version += 1;
        rec.updated_seq = seq;
        rec.updated_at = now.to_string();

        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "checklist.update",
            "checklist_item",
            item_id,
            &["state", "devChecked"],
            None,
            Some(&json!({ "state": rec.state, "devChecked": rec.dev_checked }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_checklist_item_inner(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM checklist_items
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![item_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE checklist_items SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![item_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "checklist.delete",
            "checklist_item",
            item_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(seq))
    }

    pub(crate) fn convert_checklist_to_task_inner(
        &self,
        plan_id: &str,
        item_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, owner_type, owner_id, label, state, dev_checked,
                        fail_reason, assignee, due_date, rank, row_version, updated_seq,
                        deleted_seq, created_at, updated_at
                 FROM checklist_items WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![item_id, plan_id],
                row_to_checklist,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(item) = cur else {
            return Ok(None);
        };
        let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "INSERT INTO execution_tasks (
                id, plan_id, seq, title, status, priority, bucket_id, rank, due_date,
                created_by, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'notStarted', 'medium', NULL, 'a0', ?5, ?6, 1, ?7, NULL, ?8, ?8)",
            params![new_task_id, plan_id, task_seq, item.label, item.due_date, actor_user_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE checklist_items SET deleted_seq = ?3, updated_seq = ?3, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![item_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "checklist.convert_to_task",
            "execution_task",
            new_task_id,
            &["title"],
            None,
            Some(&json!({ "fromChecklistId": item_id }).to_string()),
            "normal",
            now,
        )?;
        let task = load_exec_task_with_gates(&tx, plan_id, new_task_id)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(task)
    }

    pub(crate) fn spawn_execution_task_recurrence_inner(
        &self,
        plan_id: &str,
        source_task_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        type RecurrenceSrc = (
            String,
            Option<String>,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
        );
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let src: Option<RecurrenceSrc> = tx
            .query_row(
                "SELECT title, priority, bucket_id, rank, notes, recurrence_json
                 FROM execution_tasks WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![source_task_id, plan_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(s) = src else {
            return Ok(None);
        };
        let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "INSERT INTO execution_tasks (
                id, plan_id, seq, title, status, priority, bucket_id, rank, notes,
                recurrence_json, recurrence_of_id, created_by, row_version,
                updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'notStarted', ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, NULL, ?13, ?13)",
            params![
                new_task_id,
                plan_id,
                task_seq,
                s.0,
                s.1,
                s.2,
                s.3,
                s.4,
                s.5,
                source_task_id,
                actor_user_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "execution_task.spawn_recurrence",
            "execution_task",
            new_task_id,
            &["recurrenceOfId"],
            None,
            Some(&json!({ "recurrenceOfId": source_task_id }).to_string()),
            "normal",
            now,
        )?;
        let task = load_exec_task_with_gates(&tx, plan_id, new_task_id)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(task)
    }

    // =========================================================================
    // Entity Links, Assignees & Labels
    // =========================================================================

    pub(crate) fn list_entity_links_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<EntityLinkRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, source_type, source_id, target_type, target_id,
                        relation_type, meta_json, missing_at, created_by,
                        updated_seq, deleted_seq, created_at
                 FROM entity_links
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_entity_link)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn create_entity_link_inner(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateEntityLinkInput,
        now: &str,
    ) -> Result<EntityLinkRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let rel = input.relation_type.as_deref().unwrap_or("related");
        let meta_json = input
            .meta
            .as_ref()
            .map_or_else(|| "{}".to_string(), Value::to_string);

        tx.execute(
            "INSERT INTO entity_links (
                id, plan_id, source_type, source_id, target_type, target_id,
                relation_type, meta_json, missing_at, created_by, updated_seq, deleted_seq, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, NULL, ?11)",
            params![
                link_id,
                plan_id,
                input.source_type,
                input.source_id,
                input.target_type,
                input.target_id,
                rel,
                meta_json,
                actor_user_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, source_type, source_id, target_type, target_id,
                        relation_type, meta_json, missing_at, created_by,
                        updated_seq, deleted_seq, created_at
                 FROM entity_links WHERE id = ?1",
                params![link_id],
                row_to_entity_link,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "entity_link.create",
            "entity_link",
            link_id,
            &["relationType"],
            None,
            Some(&json!({ "source": input.source_id, "target": input.target_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn delete_entity_link_inner(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM entity_links
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![link_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE entity_links SET deleted_seq = ?3, updated_seq = ?3
             WHERE id = ?1 AND plan_id = ?2",
            params![link_id, plan_id, seq],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "entity_link.delete",
            "entity_link",
            link_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_entity_assignees_inner(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT plan_id, entity_type, entity_id, assignee_ref, updated_seq
                 FROM entity_assignees
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                   AND (?2 IS NULL OR entity_type = ?2)
                   AND (?3 IS NULL OR entity_id = ?3)",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id, entity_type, entity_id], |r| {
                Ok(EntityAssigneeRecord {
                    plan_id: r.get(0)?,
                    entity_type: r.get(1)?,
                    entity_id: r.get(2)?,
                    assignee_ref: r.get(3)?,
                    updated_seq: r.get(4)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn put_entity_assignees_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityAssigneesInput,
        now: &str,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE entity_assignees SET deleted_seq = ?4, updated_seq = ?4
             WHERE plan_id = ?1 AND entity_type = ?2 AND entity_id = ?3 AND deleted_seq IS NULL",
            params![plan_id, input.entity_type, input.entity_id, seq],
        )
        .map_err(map_sqlite_err)?;

        let mut out = Vec::with_capacity(input.assignees.len());
        for asg in &input.assignees {
            tx.execute(
                "INSERT INTO entity_assignees (plan_id, entity_type, entity_id, assignee_ref, updated_seq, deleted_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)
                 ON CONFLICT (entity_type, entity_id, assignee_ref) DO UPDATE SET
                   updated_seq = excluded.updated_seq, deleted_seq = NULL",
                params![plan_id, input.entity_type, input.entity_id, asg, seq],
            )
            .map_err(map_sqlite_err)?;
            out.push(EntityAssigneeRecord {
                plan_id: plan_id.to_string(),
                entity_type: input.entity_type.clone(),
                entity_id: input.entity_id.clone(),
                assignee_ref: asg.clone(),
                updated_seq: seq,
            });
        }
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "entity_assignees.set",
            &input.entity_type,
            &input.entity_id,
            &["assignees"],
            None,
            Some(&json!({ "assignees": input.assignees }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    pub(crate) fn list_entity_labels_inner(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityLabelRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT plan_id, entity_type, entity_id, label_id, updated_seq
                 FROM entity_labels
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                   AND (?2 IS NULL OR entity_type = ?2)
                   AND (?3 IS NULL OR entity_id = ?3)",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id, entity_type, entity_id], |r| {
                Ok(EntityLabelRecord {
                    plan_id: r.get(0)?,
                    entity_type: r.get(1)?,
                    entity_id: r.get(2)?,
                    label_id: r.get(3)?,
                    updated_seq: r.get(4)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn put_entity_labels_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityLabelsInput,
        now: &str,
    ) -> Result<Vec<EntityLabelRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE entity_labels SET deleted_seq = ?4, updated_seq = ?4
             WHERE plan_id = ?1 AND entity_type = ?2 AND entity_id = ?3 AND deleted_seq IS NULL",
            params![plan_id, input.entity_type, input.entity_id, seq],
        )
        .map_err(map_sqlite_err)?;

        let mut out = Vec::with_capacity(input.label_ids.len());
        for lbl in &input.label_ids {
            tx.execute(
                "INSERT INTO entity_labels (plan_id, entity_type, entity_id, label_id, updated_seq, deleted_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)
                 ON CONFLICT (entity_type, entity_id, label_id) DO UPDATE SET
                   updated_seq = excluded.updated_seq, deleted_seq = NULL",
                params![plan_id, input.entity_type, input.entity_id, lbl, seq],
            )
            .map_err(map_sqlite_err)?;
            out.push(EntityLabelRecord {
                plan_id: plan_id.to_string(),
                entity_type: input.entity_type.clone(),
                entity_id: input.entity_id.clone(),
                label_id: lbl.clone(),
                updated_seq: seq,
            });
        }
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "entity_labels.set",
            &input.entity_type,
            &input.entity_id,
            &["labels"],
            None,
            Some(&json!({ "labelIds": input.label_ids }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    // =========================================================================
    // Atomic Cross-Domain Workflows: A3.2 Intake->Task, A3.3 RAID, Doc->Work
    // =========================================================================

    /// A3.2: 요구사항 수락 -> 실행 작업 + QA Gate + 외부 UAT Gate(외부 출처 시) + 수락 기준 체크리스트 + 링크 원자 생성.
    #[expect(
        clippy::too_many_lines,
        reason = "single ACID transaction enforcing A3.2 intake-to-task atomicity"
    )]
    pub(crate) fn accept_intake_to_task_inner(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<AcceptIntakeToTaskResult>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur: Option<IntakeItem> = tx
            .query_row(
                "SELECT id, plan_id, seq, title, description, source, intake_type, status, priority,
                        requester, target_wbs_task_id, gate_tag_type, acceptance_criteria_json,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM intakes WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![intake_id, plan_id],
                row_to_intake,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut intake) = cur else {
            return Ok(None);
        };
        if !matches!(intake.status.as_str(), "pending" | "reviewing") {
            return Err(StorageError::Conflict(format!(
                "대기(pending) 또는 검토 중(reviewing) 상태의 요구사항만 작업으로 수락할 수 있습니다 (현재: {})",
                intake.status
            )));
        }

        let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let task_id = Uuid::now_v7().to_string();
        let task_priority = match intake.priority.as_str() {
            "urgent" => "urgent",
            "high" => "important",
            "low" => "low",
            _ => "medium",
        };
        tx.execute(
            "INSERT INTO execution_tasks (
                id, plan_id, seq, title, status, priority, bucket_id, rank, notes,
                created_by, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'notStarted', ?5, NULL, 'a0', ?6, ?7, 1, ?8, NULL, ?9, ?9)",
            params![
                task_id,
                plan_id,
                task_seq,
                intake.title,
                task_priority,
                intake.description,
                actor_user_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        // 기본 QA 게이트 생성
        let qa_gate_id = Uuid::now_v7().to_string();
        tx.execute(
            "INSERT INTO gate_tags (
                id, plan_id, execution_task_id, gate_type, required_role, title,
                status, fail_reason, rank, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'qa', 'qa', 'QA 검수', 'unverified', NULL, 'a0', 1, ?4, NULL, ?5, ?5)",
            params![qa_gate_id, plan_id, task_id, seq, now],
        )
        .map_err(map_sqlite_err)?;

        // 외부 출처(client/voc/regulation) 또는 명시적 uat 지정 시 UAT 게이트 추가
        let needs_uat = matches!(intake.source.as_str(), "client" | "voc" | "regulation")
            || intake.gate_tag_type.as_deref() == Some("uat");
        let primary_gate_id = if needs_uat {
            let uat_gate_id = Uuid::now_v7().to_string();
            tx.execute(
                "INSERT INTO gate_tags (
                    id, plan_id, execution_task_id, gate_type, required_role, title,
                    status, fail_reason, rank, row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, 'uat', 'client', 'UAT 고객 검수', 'unverified', NULL, 'a1', 1, ?4, NULL, ?5, ?5)",
                params![uat_gate_id, plan_id, task_id, seq, now],
            )
            .map_err(map_sqlite_err)?;
            uat_gate_id
        } else {
            qa_gate_id
        };

        // 수락 기준 -> 게이트 체크리스트 복사
        for (idx, criterion) in intake.acceptance_criteria.iter().enumerate() {
            let cid = Uuid::now_v7().to_string();
            let rank = format!("a{idx:03}");
            tx.execute(
                "INSERT INTO checklist_items (
                    id, plan_id, owner_type, owner_id, label, state, dev_checked,
                    rank, row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, 'gate_tag', ?3, ?4, 'pending', 0, ?5, 1, ?6, NULL, ?7, ?7)",
                params![cid, plan_id, primary_gate_id, criterion, rank, seq, now],
            )
            .map_err(map_sqlite_err)?;
        }

        // Intake -> ExecutionTask 링크 생성
        let link_id = Uuid::now_v7().to_string();
        tx.execute(
            "INSERT INTO entity_links (
                id, plan_id, source_type, source_id, target_type, target_id,
                relation_type, meta_json, missing_at, created_by, updated_seq, deleted_seq, created_at
             ) VALUES (?1, ?2, 'intake', ?3, 'execution_task', ?4, 'intake_source', '{}', NULL, ?5, ?6, NULL, ?7)",
            params![link_id, plan_id, intake_id, task_id, actor_user_id, seq, now],
        )
        .map_err(map_sqlite_err)?;

        // Intake 상태 accepted 갱신
        tx.execute(
            "UPDATE intakes
             SET status = 'accepted', reviewed_by = ?3, reviewed_at = ?4,
                 row_version = row_version + 1, updated_seq = ?5, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![intake_id, plan_id, actor_user_id, now, seq],
        )
        .map_err(map_sqlite_err)?;
        intake.status = "accepted".to_string();
        intake.row_version += 1;
        intake.updated_seq = seq;
        intake.updated_at = now.to_string();

        let task = load_exec_task_with_gates(&tx, plan_id, &task_id)?.ok_or_else(|| {
            StorageError::Database("생성된 실행 작업을 조회할 수 없습니다".to_string())
        })?;
        let link = tx
            .query_row(
                "SELECT id, plan_id, source_type, source_id, target_type, target_id,
                        relation_type, meta_json, missing_at, created_by,
                        updated_seq, deleted_seq, created_at
                 FROM entity_links WHERE id = ?1",
                params![link_id],
                row_to_entity_link,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "intake.accept_to_task",
            "intake",
            intake_id,
            &["status"],
            None,
            Some(&json!({ "taskId": task_id, "gateCount": task.gates.len() }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        let checklist_count = intake.acceptance_criteria.len();
        Ok(Some(AcceptIntakeToTaskResult {
            intake,
            task,
            checklist_count,
            link,
        }))
    }

    /// A3.3: 리스크(risk)에서 이슈(issue) 격상 + `entity_link` 원자 생성 + 리스크 상태 `occurred` 전이.
    pub(crate) fn raise_issue_from_risk_inner(
        &self,
        plan_id: &str,
        risk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &RaiseIssueInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let src: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT kind, title, severity FROM records
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![risk_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((kind, title, severity)) = src else {
            return Ok(None);
        };
        if kind != "risk" {
            return Err(StorageError::Domain(DomainError::Validation(
                "raise-issue는 kind='risk' 기록에서만 수행할 수 있습니다".to_string(),
            )));
        }

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let issue_seq = allocate_counter(&tx, plan_id, "issue")?;
        let issue_id = Uuid::now_v7().to_string();
        let issue_title = input
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("[리스크 발현] {title}"), ToString::to_string);
        let issue_severity = input.severity.clone().or(severity);

        tx.execute(
            "INSERT INTO records (
                id, plan_id, kind, seq, title, author_user_id, status, severity,
                due_date, sections_json, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, 'issue', ?3, ?4, ?5, 'open', ?6, ?7, '{}', 1, ?8, NULL, ?9, ?9)",
            params![
                issue_id,
                plan_id,
                issue_seq,
                issue_title,
                actor_user_id,
                issue_severity,
                input.due_date,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE records SET status = 'occurred', row_version = row_version + 1,
                updated_seq = ?3, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![risk_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO entity_links (
                id, plan_id, source_type, source_id, target_type, target_id,
                relation_type, meta_json, missing_at, created_by, updated_seq, deleted_seq, created_at
             ) VALUES (?1, ?2, 'record', ?3, 'record', ?4, 'related', '{}', NULL, ?5, ?6, NULL, ?7)",
            params![Uuid::now_v7().to_string(), plan_id, risk_id, issue_id, actor_user_id, seq, now],
        )
        .map_err(map_sqlite_err)?;

        let rec = tx
            .query_row(
                "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                        probability, impact_score, due_date, sections_json, closed_at,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM records WHERE id = ?1",
                params![issue_id],
                row_to_record,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "record.raise_issue",
            "record",
            &issue_id,
            &["status", "title"],
            None,
            Some(&json!({ "fromRiskId": risk_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    /// A3.3: 결정(decision) 또는 정책(policy) 대체(Supersede) 원자 트랜잭션.
    pub(crate) fn supersede_record_inner(
        &self,
        plan_id: &str,
        old_record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &SupersedeRecordInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let kind: Option<String> = tx
            .query_row(
                "SELECT kind FROM records WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![old_record_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(kind) = kind else {
            return Ok(None);
        };
        if !matches!(kind.as_str(), "decision" | "policy") {
            return Err(StorageError::Domain(DomainError::Validation(
                "supersede는 decision 또는 policy 기록에서만 수행할 수 있습니다".to_string(),
            )));
        }

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let new_seq = allocate_counter(&tx, plan_id, &kind)?;
        let new_id = Uuid::now_v7().to_string();
        let sections_json = input
            .sections
            .as_ref()
            .map_or_else(|| "{}".to_string(), Value::to_string);

        tx.execute(
            "INSERT INTO records (
                id, plan_id, kind, seq, title, author_user_id, status, due_date,
                sections_json, supersedes_id, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'accepted', ?7, ?8, ?9, 1, ?10, NULL, ?11, ?11)",
            params![
                new_id,
                plan_id,
                kind,
                new_seq,
                input.title.trim(),
                actor_user_id,
                input.due_date,
                sections_json,
                old_record_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE records SET status = 'superseded', closed_at = ?4,
                row_version = row_version + 1, updated_seq = ?3, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![old_record_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;

        let rec = tx
            .query_row(
                "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                        probability, impact_score, due_date, sections_json, closed_at,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                 FROM records WHERE id = ?1",
                params![new_id],
                row_to_record,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "record.supersede",
            "record",
            &new_id,
            &["supersedesId", "status"],
            None,
            Some(&json!({ "supersedesId": old_record_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn create_task_from_record_inner(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateTaskFromRecordInput,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let title_opt: Option<String> = tx
            .query_row(
                "SELECT title FROM records WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![record_id, plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(rec_title) = title_opt else {
            return Ok(None);
        };
        let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let task_id = Uuid::now_v7().to_string();
        let title = input
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec_title);
        tx.execute(
            "INSERT INTO execution_tasks (
                id, plan_id, seq, title, status, priority, bucket_id, rank, due_date,
                created_by, row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 'notStarted', ?5, ?6, 'a0', ?7, ?8, 1, ?9, NULL, ?10, ?10)",
            params![
                task_id,
                plan_id,
                task_seq,
                title,
                input.priority.as_deref().unwrap_or("medium"),
                input.bucket_id,
                input.due_date,
                actor_user_id,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "INSERT INTO entity_links (
                id, plan_id, source_type, source_id, target_type, target_id,
                relation_type, meta_json, missing_at, created_by, updated_seq, deleted_seq, created_at
             ) VALUES (?1, ?2, 'record', ?3, 'execution_task', ?4, 'related', '{}', NULL, ?5, ?6, NULL, ?7)",
            params![Uuid::now_v7().to_string(), plan_id, record_id, task_id, actor_user_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        let task = load_exec_task_with_gates(&tx, plan_id, &task_id)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "record.create_task",
            "execution_task",
            &task_id,
            &["title"],
            None,
            Some(&json!({ "fromRecordId": record_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(task)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "atomically creates linked record or execution task with allocated human key from a document"
    )]
    pub(crate) fn create_work_from_document_inner(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateWorkFromDocumentInput,
        now: &str,
    ) -> Result<Option<Value>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        if check_doc_access_tx(&tx, plan_id, doc_id, actor_user_id, true)?.is_none() {
            return Ok(None);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let work_type = input.work_type.as_deref().unwrap_or("execution_task");
        let (target_type, target_id, payload) = if work_type == "record" {
            let kind = input.kind.as_deref().unwrap_or("issue");
            let rseq = allocate_counter(&tx, plan_id, kind)?;
            let rid = Uuid::now_v7().to_string();
            let status = match kind {
                "risk" => "identified",
                "change" => "requested",
                "decision" | "policy" | "assumption" => "proposed",
                _ => "open",
            };
            tx.execute(
                "INSERT INTO records (
                    id, plan_id, kind, seq, title, author_user_id, status, due_date,
                    sections_json, row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '{}', 1, ?9, NULL, ?10, ?10)",
                params![
                    rid,
                    plan_id,
                    kind,
                    rseq,
                    input.title.trim(),
                    actor_user_id,
                    status,
                    input.due_date,
                    seq,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            (
                "record",
                rid.clone(),
                json!({
                    "workType": "record",
                    "id": rid,
                    "kind": kind,
                    "seq": rseq,
                    "humanKey": format_record_key(kind, rseq)
                }),
            )
        } else {
            let task_seq = allocate_execution_task_seq(&tx, plan_id, now)?;
            let tid = Uuid::now_v7().to_string();
            tx.execute(
                "INSERT INTO execution_tasks (
                    id, plan_id, seq, title, status, priority, bucket_id, rank, due_date,
                    created_by, row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 'notStarted', ?5, NULL, 'a0', ?6, ?7, 1, ?8, NULL, ?9, ?9)",
                params![
                    tid,
                    plan_id,
                    task_seq,
                    input.title.trim(),
                    input.priority.as_deref().unwrap_or("medium"),
                    input.due_date,
                    actor_user_id,
                    seq,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            (
                "execution_task",
                tid.clone(),
                json!({
                    "workType": "execution_task",
                    "id": tid,
                    "seq": task_seq,
                    "humanKey": format_execution_task_key(task_seq)
                }),
            )
        };

        tx.execute(
            "INSERT INTO entity_links (
                id, plan_id, source_type, source_id, target_type, target_id,
                relation_type, meta_json, missing_at, created_by, updated_seq, deleted_seq, created_at
             ) VALUES (?1, ?2, 'document', ?3, ?4, ?5, 'doc_mention', '{}', NULL, ?6, ?7, NULL, ?8)",
            params![Uuid::now_v7().to_string(), plan_id, doc_id, target_type, target_id, actor_user_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "document.create_work",
            target_type,
            &target_id,
            &["title"],
            None,
            Some(&json!({ "fromDocId": doc_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(payload))
    }

    // =========================================================================
    // Governance: Stakeholders, RACI (Single-A Rule), Resource Assignments
    // =========================================================================

    pub(crate) fn list_stakeholders_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<StakeholderRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, name, org, role, interest, influence, email, memo,
                        row_version, updated_seq, created_at, updated_at
                 FROM stakeholders WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_stakeholder)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn create_stakeholder_inner(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateStakeholderInput,
        now: &str,
    ) -> Result<StakeholderRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let interest = input.interest.as_deref().unwrap_or("medium");
        let influence = input.influence.as_deref().unwrap_or("medium");
        tx.execute(
            "INSERT INTO stakeholders (
                id, plan_id, name, org, role, interest, influence, email, memo,
                row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, NULL, ?11, ?11)",
            params![
                stk_id,
                plan_id,
                input.name.trim(),
                input.org,
                input.role,
                interest,
                influence,
                input.email,
                input.memo,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, name, org, role, interest, influence, email, memo,
                        row_version, updated_seq, created_at, updated_at
                 FROM stakeholders WHERE id = ?1",
                params![stk_id],
                row_to_stakeholder,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "stakeholder.create",
            "stakeholder",
            stk_id,
            &["name"],
            None,
            Some(&json!({ "name": rec.name }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn patch_stakeholder_inner(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchStakeholderInput,
        now: &str,
    ) -> Result<Option<StakeholderRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, name, org, role, interest, influence, email, memo,
                        row_version, updated_seq, created_at, updated_at
                 FROM stakeholders WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![stk_id, plan_id],
                row_to_stakeholder,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref n) = input.name {
            rec.name = n.trim().to_string();
        }
        if let Some(ref o) = input.org {
            rec.org.clone_from(o);
        }
        if let Some(ref r) = input.role {
            rec.role.clone_from(r);
        }
        if let Some(ref i) = input.interest {
            rec.interest.clone_from(i);
        }
        if let Some(ref f) = input.influence {
            rec.influence.clone_from(f);
        }
        if let Some(ref e) = input.email {
            rec.email.clone_from(e);
        }
        if let Some(ref m) = input.memo {
            rec.memo.clone_from(m);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE stakeholders
             SET name = ?3, org = ?4, role = ?5, interest = ?6, influence = ?7,
                 email = ?8, memo = ?9, row_version = row_version + 1, updated_seq = ?10, updated_at = ?11
             WHERE id = ?1 AND plan_id = ?2",
            params![stk_id, plan_id, rec.name, rec.org, rec.role, rec.interest, rec.influence, rec.email, rec.memo, seq, now],
        )
        .map_err(map_sqlite_err)?;
        rec.row_version += 1;
        rec.updated_seq = seq;
        rec.updated_at = now.to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "stakeholder.update",
            "stakeholder",
            stk_id,
            &["name"],
            None,
            Some(&json!({ "name": rec.name }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_stakeholder_inner(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM stakeholders
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![stk_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE stakeholders SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![stk_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE raci_entries SET deleted_seq = ?3, updated_seq = ?3
             WHERE plan_id = ?1 AND stakeholder_id = ?2 AND deleted_seq IS NULL",
            params![plan_id, stk_id, seq],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE intakes SET stakeholder_id = NULL, updated_seq = ?3, updated_at = ?4
             WHERE plan_id = ?1 AND stakeholder_id = ?2 AND deleted_seq IS NULL",
            params![plan_id, stk_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "stakeholder.delete",
            "stakeholder",
            stk_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_raci_entries_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<RaciEntryRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, stakeholder_id, wbs_task_id, letter, updated_seq
                 FROM raci_entries WHERE plan_id = ?1 AND deleted_seq IS NULL",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], |r| {
                Ok(RaciEntryRecord {
                    id: r.get(0)?,
                    plan_id: r.get(1)?,
                    stakeholder_id: r.get(2)?,
                    wbs_task_id: r.get(3)?,
                    letter: r.get(4)?,
                    updated_seq: r.get(5)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    /// RACI 일괄 저장 + **Single-A 불변식 강제** (동일 `wbs_task_id`에 `'A'`는 최대 1명!).
    pub(crate) fn put_raci_entries_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutRaciBatchInput,
        now: &str,
    ) -> Result<Vec<RaciEntryRecord>, StorageError> {
        validate_raci_batch(&input.entries)?;

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;

        let mut out = Vec::with_capacity(input.entries.len());
        for e in &input.entries {
            if e.letter == "A" {
                let conflict: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM raci_entries
                         WHERE plan_id = ?1 AND wbs_task_id = ?2 AND letter = 'A'
                           AND stakeholder_id <> ?3 AND deleted_seq IS NULL",
                        params![plan_id, e.wbs_task_id, e.stakeholder_id],
                        |r| r.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                if conflict > 0 {
                    return Err(StorageError::Domain(DomainError::Validation(format!(
                        "RACI Single-A 위반: 작업({})에 이미 다른 승인자(A)가 지정되어 있습니다",
                        e.wbs_task_id
                    ))));
                }
            }

            let existing_id: Option<String> = tx
                .query_row(
                    "SELECT id FROM raci_entries
                     WHERE plan_id = ?1 AND stakeholder_id = ?2 AND wbs_task_id = ?3
                       AND deleted_seq IS NULL",
                    params![plan_id, e.stakeholder_id, e.wbs_task_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;

            let rid = if let Some(eid) = existing_id {
                tx.execute(
                    "UPDATE raci_entries SET letter = ?2, updated_seq = ?3 WHERE id = ?1",
                    params![eid, e.letter, seq],
                )
                .map_err(map_sqlite_err)?;
                eid
            } else {
                let new_id =
                    e.id.clone()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| Uuid::now_v7().to_string());
                tx.execute(
                    "INSERT INTO raci_entries (
                        id, plan_id, stakeholder_id, wbs_task_id, letter, updated_seq, deleted_seq
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                    params![
                        new_id,
                        plan_id,
                        e.stakeholder_id,
                        e.wbs_task_id,
                        e.letter,
                        seq
                    ],
                )
                .map_err(map_sqlite_err)?;
                new_id
            };
            out.push(RaciEntryRecord {
                id: rid,
                plan_id: plan_id.to_string(),
                stakeholder_id: e.stakeholder_id.clone(),
                wbs_task_id: e.wbs_task_id.clone(),
                letter: e.letter.clone(),
                updated_seq: seq,
            });
        }
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "raci.put",
            "raci_entry",
            plan_id,
            &["entries"],
            None,
            Some(&json!({ "count": out.len() }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    pub(crate) fn delete_raci_entry_inner(
        &self,
        plan_id: &str,
        entry_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM raci_entries
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![entry_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE raci_entries SET deleted_seq = ?3, updated_seq = ?3
             WHERE id = ?1 AND plan_id = ?2",
            params![entry_id, plan_id, seq],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "raci.delete",
            "raci_entry",
            entry_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_resource_assignments_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                        allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                        updated_seq, created_at, updated_at
                 FROM resource_assignments
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_assignment)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn create_resource_assignment_inner(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateResourceAssignmentInput,
        now: &str,
    ) -> Result<ResourceAssignmentRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let access_role = input.access_role.as_deref().unwrap_or("member");
        let ratio = input.allocation_ratio.unwrap_or(1.0);
        let mm = input.planned_mm.unwrap_or(0.0);
        let monthly = input.monthly_overrides.as_ref().map(Value::to_string);

        tx.execute(
            "INSERT INTO resource_assignments (
                id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, NULL, ?12, ?12)",
            params![
                asg_id,
                plan_id,
                input.resource_id,
                input.project_role,
                access_role,
                input.start_date,
                input.end_date,
                ratio,
                mm,
                monthly,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                        allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                        updated_seq, created_at, updated_at
                 FROM resource_assignments WHERE id = ?1",
                params![asg_id],
                row_to_assignment,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "resource_assignment.create",
            "resource_assignment",
            asg_id,
            &["resourceId", "plannedMm"],
            None,
            Some(&json!({ "resourceId": rec.resource_id }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn patch_resource_assignment_inner(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchResourceAssignmentInput,
        now: &str,
    ) -> Result<Option<ResourceAssignmentRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                        allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                        updated_seq, created_at, updated_at
                 FROM resource_assignments WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![asg_id, plan_id],
                row_to_assignment,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref pr) = input.project_role {
            rec.project_role.clone_from(pr);
        }
        if let Some(ref ar) = input.access_role {
            rec.access_role.clone_from(ar);
        }
        if let Some(ref sd) = input.start_date {
            rec.start_date.clone_from(sd);
        }
        if let Some(ref ed) = input.end_date {
            rec.end_date.clone_from(ed);
        }
        if let Some(r) = input.allocation_ratio {
            rec.allocation_ratio = r;
        }
        if let Some(m) = input.planned_mm {
            rec.planned_mm = m;
        }
        if let Some(ref mo) = input.monthly_overrides {
            rec.monthly_overrides.clone_from(mo);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let mo_json = rec.monthly_overrides.as_ref().map(Value::to_string);
        tx.execute(
            "UPDATE resource_assignments
             SET project_role = ?3, access_role = ?4, start_date = ?5, end_date = ?6,
                 allocation_ratio = ?7, planned_mm = ?8, monthly_overrides_json = ?9,
                 row_version = row_version + 1, updated_seq = ?10, updated_at = ?11
             WHERE id = ?1 AND plan_id = ?2",
            params![
                asg_id,
                plan_id,
                rec.project_role,
                rec.access_role,
                rec.start_date,
                rec.end_date,
                rec.allocation_ratio,
                rec.planned_mm,
                mo_json,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        rec.row_version += 1;
        rec.updated_seq = seq;
        rec.updated_at = now.to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "resource_assignment.update",
            "resource_assignment",
            asg_id,
            &["plannedMm"],
            None,
            Some(&json!({ "plannedMm": rec.planned_mm }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_resource_assignment_inner(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM resource_assignments
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![asg_id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE resource_assignments SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![asg_id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "DELETE FROM finance_assignment_rates WHERE assignment_id = ?1",
            params![asg_id],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "resource_assignment.delete",
            "resource_assignment",
            asg_id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    // =========================================================================
    // S4 Financial Remaining 4 Tables (ALL OpLogs tagged sensitivity='s4_financial')
    // =========================================================================

    pub(crate) fn list_cost_actuals_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                        row_version, updated_seq, created_at, updated_at
                 FROM finance_cost_actuals
                 WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY period_start ASC, created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_cost_actual)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn create_cost_actual_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateCostActualInput,
        now: &str,
    ) -> Result<FinanceCostActualRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "INSERT INTO finance_cost_actuals (
                id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, NULL, ?9, ?9)",
            params![
                id,
                plan_id,
                input.wbs_task_id,
                input.period_start,
                input.period_end,
                input.amount,
                input.note,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                        row_version, updated_seq, created_at, updated_at
                 FROM finance_cost_actuals WHERE id = ?1",
                params![id],
                row_to_cost_actual,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.cost_actual.create",
            "finance_cost_actual",
            id,
            &["amount"],
            None,
            Some(&json!({ "amount": rec.amount }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn patch_cost_actual_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchCostActualInput,
        now: &str,
    ) -> Result<Option<FinanceCostActualRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                        row_version, updated_seq, created_at, updated_at
                 FROM finance_cost_actuals WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![id, plan_id],
                row_to_cost_actual,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref w) = input.wbs_task_id {
            rec.wbs_task_id.clone_from(w);
        }
        if let Some(ref ps) = input.period_start {
            rec.period_start.clone_from(ps);
        }
        if let Some(ref pe) = input.period_end {
            rec.period_end.clone_from(pe);
        }
        if let Some(a) = input.amount {
            rec.amount = a;
        }
        if let Some(ref n) = input.note {
            rec.note.clone_from(n);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE finance_cost_actuals
             SET wbs_task_id = ?3, period_start = ?4, period_end = ?5, amount = ?6, note = ?7,
                 row_version = row_version + 1, updated_seq = ?8, updated_at = ?9
             WHERE id = ?1 AND plan_id = ?2",
            params![
                id,
                plan_id,
                rec.wbs_task_id,
                rec.period_start,
                rec.period_end,
                rec.amount,
                rec.note,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        rec.row_version += 1;
        rec.updated_seq = seq;
        rec.updated_at = now.to_string();
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.cost_actual.update",
            "finance_cost_actual",
            id,
            &["amount"],
            None,
            Some(&json!({ "amount": rec.amount }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_cost_actual_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM finance_cost_actuals
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE finance_cost_actuals SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.cost_actual.delete",
            "finance_cost_actual",
            id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_task_costs_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceTaskCostRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT wbs_task_id, plan_id, actual_cost, row_version, updated_seq, updated_at
                 FROM finance_task_costs WHERE plan_id = ?1 ORDER BY wbs_task_id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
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
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn upsert_task_cost_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertTaskCostInput,
        now: &str,
    ) -> Result<FinanceTaskCostRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        ensure_row_in_plan(&tx, "wbs_tasks", &input.wbs_task_id, plan_id)?;
        let changed = tx.execute(
            "INSERT INTO finance_task_costs (wbs_task_id, plan_id, actual_cost, row_version, updated_seq, updated_at)
             VALUES (?1, ?2, ?3, 1, ?4, ?5)
             ON CONFLICT (wbs_task_id) DO UPDATE SET
               actual_cost = excluded.actual_cost,
               row_version = finance_task_costs.row_version + 1,
               updated_seq = excluded.updated_seq,
               updated_at = excluded.updated_at
           WHERE finance_task_costs.plan_id = excluded.plan_id",
            params![input.wbs_task_id, plan_id, input.actual_cost, seq, now],
        )
        .map_err(map_sqlite_err)?;
        ensure_upsert_in_plan(changed, "finance_task_cost", &input.wbs_task_id)?;
        let rec = tx
            .query_row(
                "SELECT wbs_task_id, plan_id, actual_cost, row_version, updated_seq, updated_at
                 FROM finance_task_costs WHERE wbs_task_id = ?1",
                params![input.wbs_task_id],
                |r| {
                    Ok(FinanceTaskCostRecord {
                        wbs_task_id: r.get(0)?,
                        plan_id: r.get(1)?,
                        actual_cost: r.get(2)?,
                        row_version: r.get(3)?,
                        updated_seq: r.get(4)?,
                        updated_at: r.get(5)?,
                    })
                },
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.task_cost.upsert",
            "finance_task_cost",
            &input.wbs_task_id,
            &["actualCost"],
            None,
            Some(&json!({ "actualCost": input.actual_cost }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn put_task_costs_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutTaskCostsInput,
        now: &str,
    ) -> Result<Vec<FinanceTaskCostRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        for (tid, cost) in &input.task_actual_costs {
            ensure_row_in_plan(&tx, "wbs_tasks", tid, plan_id)?;
            let changed = tx.execute(
                "INSERT INTO finance_task_costs (wbs_task_id, plan_id, actual_cost, row_version, updated_seq, updated_at)
                 VALUES (?1, ?2, ?3, 1, ?4, ?5)
                 ON CONFLICT (wbs_task_id) DO UPDATE SET
                   actual_cost = excluded.actual_cost,
                   row_version = finance_task_costs.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   updated_at = excluded.updated_at
               WHERE finance_task_costs.plan_id = excluded.plan_id",
                params![tid, plan_id, cost, seq, now],
            )
            .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "finance_task_cost", tid)?;
        }
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.task_costs.put",
            "finance_task_cost",
            plan_id,
            &["taskActualCosts"],
            None,
            Some(&json!({ "count": input.task_actual_costs.len() }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        drop(conn);
        self.list_task_costs_inner(plan_id)
    }

    pub(crate) fn delete_task_cost_inner(
        &self,
        plan_id: &str,
        wbs_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let changed = tx
            .execute(
                "DELETE FROM finance_task_costs WHERE plan_id = ?1 AND wbs_task_id = ?2",
                params![plan_id, wbs_task_id],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.task_cost.delete",
            "finance_task_cost",
            wbs_task_id,
            &["deleted"],
            None,
            Some(&json!({ "deleted": true }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_solutions_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceSolutionRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, name, category, vendor, billing_cycle,
                        unit_cost, quantity, total_cost, status, row_version, updated_seq
                 FROM finance_solutions WHERE plan_id = ?1 AND deleted_seq IS NULL
                 ORDER BY created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_solution)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn create_solution_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateSolutionInput,
        now: &str,
    ) -> Result<FinanceSolutionRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let cat = input.category.as_deref().unwrap_or("software");
        let cycle = input.billing_cycle.as_deref().unwrap_or("monthly");
        let qty = input.quantity.unwrap_or(1.0);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            reason = "default total cost multiplication from integer unit cost and small quantity"
        )]
        let total = input
            .total_cost
            .unwrap_or_else(|| ((input.unit_cost as f64) * qty).round() as i64);
        let status = input.status.as_deref().unwrap_or("planned");
        tx.execute(
            "INSERT INTO finance_solutions (
                id, plan_id, name, category, vendor, billing_cycle, unit_cost, quantity,
                total_cost, start_date, end_date, assigned_resource_id, status, notes,
                row_version, updated_seq, deleted_seq, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 1, ?15, NULL, ?16, ?16)",
            params![
                id, plan_id, input.name.trim(), cat, input.vendor, cycle, input.unit_cost,
                qty, total, input.start_date, input.end_date, input.assigned_resource_id,
                status, input.notes, seq, now
            ],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, name, category, vendor, billing_cycle,
                        unit_cost, quantity, total_cost, status, row_version, updated_seq
                 FROM finance_solutions WHERE id = ?1",
                params![id],
                row_to_solution,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.solution.create",
            "finance_solution",
            id,
            &["totalCost"],
            None,
            Some(&json!({ "totalCost": rec.total_cost }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn patch_solution_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchSolutionInput,
        now: &str,
    ) -> Result<Option<FinanceSolutionRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let cur = tx
            .query_row(
                "SELECT id, plan_id, name, category, vendor, billing_cycle,
                        unit_cost, quantity, total_cost, status, row_version, updated_seq
                 FROM finance_solutions WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![id, plan_id],
                row_to_solution,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref n) = input.name {
            rec.name = n.trim().to_string();
        }
        if let Some(ref c) = input.category {
            rec.category.clone_from(c);
        }
        if let Some(ref v) = input.vendor {
            rec.vendor.clone_from(v);
        }
        if let Some(ref bc) = input.billing_cycle {
            rec.billing_cycle.clone_from(bc);
        }
        if let Some(uc) = input.unit_cost {
            rec.unit_cost = uc;
        }
        if let Some(q) = input.quantity {
            rec.quantity = q;
        }
        if let Some(tc) = input.total_cost {
            rec.total_cost = tc;
        }
        if let Some(ref st) = input.status {
            rec.status.clone_from(st);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE finance_solutions
             SET name = ?3, category = ?4, vendor = ?5, billing_cycle = ?6,
                 unit_cost = ?7, quantity = ?8, total_cost = ?9, status = ?10,
                 row_version = row_version + 1, updated_seq = ?11, updated_at = ?12
             WHERE id = ?1 AND plan_id = ?2",
            params![
                id,
                plan_id,
                rec.name,
                rec.category,
                rec.vendor,
                rec.billing_cycle,
                rec.unit_cost,
                rec.quantity,
                rec.total_cost,
                rec.status,
                seq,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        rec.row_version += 1;
        rec.updated_seq = seq;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.solution.update",
            "finance_solution",
            id,
            &["totalCost"],
            None,
            Some(&json!({ "totalCost": rec.total_cost }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_solution_inner(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM finance_solutions
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![id, plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE finance_solutions SET deleted_seq = ?3, updated_seq = ?3,
                row_version = row_version + 1, updated_at = ?4
             WHERE id = ?1 AND plan_id = ?2",
            params![id, plan_id, seq, now],
        )
        .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.solution.delete",
            "finance_solution",
            id,
            &["deletedSeq"],
            None,
            Some(&json!({ "deletedSeq": seq }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_assignment_rates_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT assignment_id, plan_id, monthly_rate, daily_rate, billing_rate,
                        row_version, updated_seq, updated_at
                 FROM finance_assignment_rates WHERE plan_id = ?1 ORDER BY assignment_id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], |r| {
                Ok(FinanceAssignmentRateRecord {
                    assignment_id: r.get(0)?,
                    plan_id: r.get(1)?,
                    monthly_rate: r.get(2)?,
                    daily_rate: r.get(3)?,
                    billing_rate: r.get(4)?,
                    row_version: r.get(5)?,
                    updated_seq: r.get(6)?,
                    updated_at: r.get(7)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn upsert_assignment_rate_inner(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertAssignmentRateInput,
        now: &str,
    ) -> Result<FinanceAssignmentRateRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        ensure_row_in_plan(&tx, "resource_assignments", assignment_id, plan_id)?;
        let changed = tx
            .execute(
                "INSERT INTO finance_assignment_rates (
                assignment_id, plan_id, monthly_rate, daily_rate, billing_rate,
                row_version, updated_seq, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
             ON CONFLICT (assignment_id) DO UPDATE SET
               monthly_rate = excluded.monthly_rate,
               daily_rate = excluded.daily_rate,
               billing_rate = excluded.billing_rate,
               row_version = finance_assignment_rates.row_version + 1,
               updated_seq = excluded.updated_seq,
               updated_at = excluded.updated_at
           WHERE finance_assignment_rates.plan_id = excluded.plan_id",
                params![
                    assignment_id,
                    plan_id,
                    input.monthly_rate,
                    input.daily_rate,
                    input.billing_rate,
                    seq,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
        ensure_upsert_in_plan(changed, "finance_assignment_rate", assignment_id)?;
        let rec = tx
            .query_row(
                "SELECT assignment_id, plan_id, monthly_rate, daily_rate, billing_rate,
                        row_version, updated_seq, updated_at
                 FROM finance_assignment_rates WHERE assignment_id = ?1",
                params![assignment_id],
                |r| {
                    Ok(FinanceAssignmentRateRecord {
                        assignment_id: r.get(0)?,
                        plan_id: r.get(1)?,
                        monthly_rate: r.get(2)?,
                        daily_rate: r.get(3)?,
                        billing_rate: r.get(4)?,
                        row_version: r.get(5)?,
                        updated_seq: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.assignment_rate.upsert",
            "finance_assignment_rate",
            assignment_id,
            &["monthlyRate", "dailyRate"],
            None,
            Some(&json!({ "monthlyRate": rec.monthly_rate }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn put_assignment_rates_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutAssignmentRatesInput,
        now: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        for (asg_id, rate) in &input.assignment_rates {
            ensure_row_in_plan(&tx, "resource_assignments", asg_id, plan_id)?;
            let changed = tx
                .execute(
                    "INSERT INTO finance_assignment_rates (
                    assignment_id, plan_id, monthly_rate, daily_rate, billing_rate,
                    row_version, updated_seq, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
                 ON CONFLICT (assignment_id) DO UPDATE SET
                   monthly_rate = excluded.monthly_rate,
                   daily_rate = excluded.daily_rate,
                   billing_rate = excluded.billing_rate,
                   row_version = finance_assignment_rates.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   updated_at = excluded.updated_at
               WHERE finance_assignment_rates.plan_id = excluded.plan_id",
                    params![
                        asg_id,
                        plan_id,
                        rate.monthly_rate,
                        rate.daily_rate,
                        rate.billing_rate,
                        seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "finance_assignment_rate", asg_id)?;
        }
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.assignment_rates.put",
            "finance_assignment_rate",
            plan_id,
            &["assignmentRates"],
            None,
            Some(&json!({ "count": input.assignment_rates.len() }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        drop(conn);
        self.list_assignment_rates_inner(plan_id)
    }

    pub(crate) fn delete_assignment_rate_inner(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let changed = tx
            .execute(
                "DELETE FROM finance_assignment_rates WHERE plan_id = ?1 AND assignment_id = ?2",
                params![plan_id, assignment_id],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Ok(false);
        }
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.assignment_rate.delete",
            "finance_assignment_rate",
            assignment_id,
            &["deleted"],
            None,
            Some(&json!({ "deleted": true }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    // =========================================================================
    // Weekly Draft / Close / Closed
    // =========================================================================

    pub(crate) fn get_weekly_draft_inner(
        &self,
        plan_id: &str,
        status_date: Option<&str>,
    ) -> Result<Option<WeeklyDraftRecord>, StorageError> {
        let conn = self.lock_conn();
        let row = if let Some(sd) = status_date {
            conn.query_row(
                "SELECT id, plan_id, status_date, payload_json, row_version, updated_seq, updated_at
                 FROM weekly_drafts WHERE plan_id = ?1 AND status_date = ?2",
                params![plan_id, sd],
                row_to_weekly_draft,
            )
            .optional()
            .map_err(map_sqlite_err)?
        } else {
            conn.query_row(
                "SELECT id, plan_id, status_date, payload_json, row_version, updated_seq, updated_at
                 FROM weekly_drafts WHERE plan_id = ?1 ORDER BY updated_at DESC LIMIT 1",
                params![plan_id],
                row_to_weekly_draft,
            )
            .optional()
            .map_err(map_sqlite_err)?
        };
        Ok(row)
    }

    pub(crate) fn put_weekly_draft_inner(
        &self,
        plan_id: &str,
        draft_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutWeeklyDraftInput,
        now: &str,
    ) -> Result<WeeklyDraftRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let payload_json = input.draft.to_string();
        tx.execute(
            "INSERT INTO weekly_drafts (id, plan_id, status_date, payload_json, row_version, updated_seq, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)
             ON CONFLICT (plan_id, status_date) DO UPDATE SET
               payload_json = excluded.payload_json,
               row_version = weekly_drafts.row_version + 1,
               updated_seq = excluded.updated_seq,
               updated_at = excluded.updated_at",
            params![draft_id, plan_id, input.status_date, payload_json, seq, now],
        )
        .map_err(map_sqlite_err)?;
        let rec = tx
            .query_row(
                "SELECT id, plan_id, status_date, payload_json, row_version, updated_seq, updated_at
                 FROM weekly_drafts WHERE plan_id = ?1 AND status_date = ?2",
                params![plan_id, input.status_date],
                row_to_weekly_draft,
            )
            .map_err(map_sqlite_err)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "weekly.draft.put",
            "weekly_draft",
            &rec.id,
            &["payload"],
            None,
            Some(&json!({ "statusDate": input.status_date }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn close_weekly_draft_inner(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CloseWeeklyInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let draft_payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM weekly_drafts WHERE plan_id = ?1 AND status_date = ?2",
                params![plan_id, input.status_date],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let raw_payload = if let Some(ref p) = input.payload {
            p.clone()
        } else if let Some(raw) = draft_payload {
            serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
        } else {
            return Err(StorageError::Conflict(
                "마감할 주간 보고 초안이 존재하지 않습니다".to_string(),
            ));
        };

        let next_ver: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM plan_snapshots
                 WHERE plan_id = ?1 AND kind = 'weekly_closed' AND period_key = ?2",
                params![plan_id, input.status_date],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        // B3: Ensure payload conforms to FE WeeklyReportSnapshot envelope (`document.report`).
        let payload_val = wrap_weekly_closed_snapshot(
            snapshot_id,
            &input.status_date,
            next_ver,
            now,
            raw_payload,
        );

        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let name = format!("주간보고 {} v{next_ver}", input.status_date);
        tx.execute(
            "INSERT INTO plan_snapshots (
                id, plan_id, kind, at_seq, name, period_key, version, note,
                payload_json, created_by, created_at
             ) VALUES (?1, ?2, 'weekly_closed', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                snapshot_id,
                plan_id,
                seq,
                name,
                input.status_date,
                next_ver,
                input.note,
                payload_val.to_string(),
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "DELETE FROM weekly_drafts WHERE plan_id = ?1 AND status_date = ?2",
            params![plan_id, input.status_date],
        )
        .map_err(map_sqlite_err)?;

        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "weekly.close",
            "plan_snapshot",
            snapshot_id,
            &["version"],
            None,
            Some(&json!({ "periodKey": input.status_date, "version": next_ver }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(PlanSnapshotRecord {
            id: snapshot_id.to_string(),
            plan_id: plan_id.to_string(),
            kind: "weekly_closed".to_string(),
            at_seq: seq,
            name,
            period_key: Some(input.status_date.clone()),
            version: next_ver,
            note: input.note.clone(),
            payload: payload_val,
            created_by: Some(actor_user_id.to_string()),
            created_at: now.to_string(),
        })
    }

    // =========================================================================
    // Plan History & Selective Compensating Undo
    // =========================================================================

    pub(crate) fn query_plan_history_inner(
        &self,
        plan_id: &str,
        can_view_s4: bool,
        viewer_user_id: &str,
        query: &PlanHistoryQuery,
    ) -> Result<PlanHistoryResponse, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT plan_id, seq, tx_id, client_op_id, actor_user_id,
                        op_type, entity_type, entity_id, changed_fields,
                        before_json, after_json, sensitivity, created_at
                 FROM plan_op_logs
                 WHERE plan_id = ?1
                   AND (?2 IS NULL OR actor_user_id = ?2)
                   AND (?3 IS NULL OR entity_type = ?3)
                 ORDER BY seq DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                params![plan_id, query.actor_id, query.entity_type],
                row_to_op_log,
            )
            .map_err(map_sqlite_err)?;

        let mut filtered = Vec::new();
        for item in rows {
            let entry = item.map_err(map_sqlite_err)?;
            if entry.sensitivity == Sensitivity::S4Financial && !can_view_s4 {
                continue;
            }
            if entry.sensitivity == Sensitivity::PrivateDoc
                && entry.actor_user_id.as_deref() != Some(viewer_user_id)
            {
                continue;
            }
            filtered.push(entry);
        }
        let total = filtered.len();
        let offset = usize::try_from(query.offset.unwrap_or(0)).unwrap_or(0);
        let limit = usize::try_from(query.limit.unwrap_or(50).clamp(1, 200)).unwrap_or(50);
        let items = filtered.into_iter().skip(offset).take(limit).collect();

        Ok(PlanHistoryResponse {
            plan_id: plan_id.to_string(),
            items,
            total,
        })
    }

    /// 최근 트랜잭션(또는 지정 `tx_id`)의 WBS/의존성 연산에 대해 보상(Compensating) Undo를 실행한다.
    #[expect(
        clippy::too_many_lines,
        reason = "single ACID transaction applying inverse compensating operations for undo"
    )]
    pub(crate) fn undo_plan_transaction_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        target_tx_id: Option<&str>,
        undo_tx_id: &str,
        now: &str,
    ) -> Result<UndoPlanResult, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let tx_to_revert: Option<String> = if let Some(tid) = target_tx_id {
            Some(tid.to_string())
        } else {
            tx.query_row(
                "SELECT tx_id FROM plan_op_logs
                 WHERE plan_id = ?1 AND actor_user_id = ?2
                   AND op_type NOT LIKE 'undo.%'
                   AND entity_type IN ('wbs_task','wbs_dependency')
                 ORDER BY seq DESC LIMIT 1",
                params![plan_id, actor_user_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
        };
        let Some(reverted_tx_id) = tx_to_revert else {
            return Err(StorageError::NotFound(
                "되돌릴 수 있는 최근 작업 트랜잭션이 없습니다".to_string(),
            ));
        };

        let mut ops = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT plan_id, seq, tx_id, client_op_id, actor_user_id,
                            op_type, entity_type, entity_id, changed_fields,
                            before_json, after_json, sensitivity, created_at
                     FROM plan_op_logs
                     WHERE plan_id = ?1 AND tx_id = ?2
                     ORDER BY seq DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, reverted_tx_id], row_to_op_log)
                .map_err(map_sqlite_err)?;
            for item in rows {
                ops.push(item.map_err(map_sqlite_err)?);
            }
        }
        if ops.is_empty() {
            return Err(StorageError::NotFound(format!("tx={reverted_tx_id}")));
        }

        let mut applied_seq: i64 = tx
            .query_row(
                "SELECT current_seq FROM plans WHERE id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        let mut reverted_ops = 0usize;

        for op in &ops {
            match (op.entity_type.as_str(), op.op_type.as_str()) {
                ("wbs_task", "wbs.task.create") => {
                    applied_seq += 1;
                    tx.execute(
                        "UPDATE wbs_tasks SET deleted_seq = ?3, updated_seq = ?3,
                            row_version = row_version + 1, updated_at = ?4
                         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                        params![op.entity_id, plan_id, applied_seq, now],
                    )
                    .map_err(map_sqlite_err)?;
                    insert_op_log(
                        &tx,
                        plan_id,
                        applied_seq,
                        undo_tx_id,
                        None,
                        actor_user_id,
                        "undo.wbs.task.create",
                        "wbs_task",
                        &op.entity_id,
                        &["deletedSeq"],
                        None,
                        Some(&json!({ "revertedTx": reverted_tx_id }).to_string()),
                        "normal",
                        now,
                    )?;
                    reverted_ops += 1;
                }
                ("wbs_task", "wbs.task.delete") => {
                    applied_seq += 1;
                    tx.execute(
                        "UPDATE wbs_tasks SET deleted_seq = NULL, updated_seq = ?3,
                            row_version = row_version + 1, updated_at = ?4
                         WHERE id = ?1 AND plan_id = ?2",
                        params![op.entity_id, plan_id, applied_seq, now],
                    )
                    .map_err(map_sqlite_err)?;
                    insert_op_log(
                        &tx,
                        plan_id,
                        applied_seq,
                        undo_tx_id,
                        None,
                        actor_user_id,
                        "undo.wbs.task.delete",
                        "wbs_task",
                        &op.entity_id,
                        &["deletedSeq"],
                        None,
                        Some(&json!({ "restored": true }).to_string()),
                        "normal",
                        now,
                    )?;
                    reverted_ops += 1;
                }
                ("wbs_task", "wbs.task.update" | "wbs.task.move") => {
                    if let Some(Value::Object(ref before)) = op.before_json {
                        applied_seq += 1;
                        apply_wbs_before_snapshot(
                            &tx,
                            plan_id,
                            &op.entity_id,
                            before,
                            applied_seq,
                            now,
                        )?;
                        insert_op_log(
                            &tx,
                            plan_id,
                            applied_seq,
                            undo_tx_id,
                            None,
                            actor_user_id,
                            "undo.wbs.task.update",
                            "wbs_task",
                            &op.entity_id,
                            &["restored"],
                            op.after_json.as_ref().map(Value::to_string).as_deref(),
                            op.before_json.as_ref().map(Value::to_string).as_deref(),
                            "normal",
                            now,
                        )?;
                        reverted_ops += 1;
                    }
                }
                ("wbs_dependency", "wbs.dep.add") => {
                    applied_seq += 1;
                    tx.execute(
                        "UPDATE wbs_dependencies SET deleted_seq = ?3, updated_seq = ?3,
                            row_version = row_version + 1, updated_at = ?4
                         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                        params![op.entity_id, plan_id, applied_seq, now],
                    )
                    .map_err(map_sqlite_err)?;
                    insert_op_log(
                        &tx,
                        plan_id,
                        applied_seq,
                        undo_tx_id,
                        None,
                        actor_user_id,
                        "undo.wbs.dep.add",
                        "wbs_dependency",
                        &op.entity_id,
                        &["deletedSeq"],
                        None,
                        Some(&json!({ "deletedSeq": applied_seq }).to_string()),
                        "normal",
                        now,
                    )?;
                    reverted_ops += 1;
                }
                ("wbs_dependency", "wbs.dep.delete" | "wbs.dep.prune") => {
                    applied_seq += 1;
                    tx.execute(
                        "UPDATE wbs_dependencies SET deleted_seq = NULL, updated_seq = ?3,
                            row_version = row_version + 1, updated_at = ?4
                         WHERE id = ?1 AND plan_id = ?2",
                        params![op.entity_id, plan_id, applied_seq, now],
                    )
                    .map_err(map_sqlite_err)?;
                    insert_op_log(
                        &tx,
                        plan_id,
                        applied_seq,
                        undo_tx_id,
                        None,
                        actor_user_id,
                        "undo.wbs.dep.delete",
                        "wbs_dependency",
                        &op.entity_id,
                        &["deletedSeq"],
                        None,
                        Some(&json!({ "restored": true }).to_string()),
                        "normal",
                        now,
                    )?;
                    reverted_ops += 1;
                }
                _ => {}
            }
        }

        tx.execute(
            "UPDATE plans SET current_seq = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?1",
            params![plan_id, applied_seq, actor_user_id, now],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;

        Ok(UndoPlanResult {
            plan_id: plan_id.to_string(),
            tx_id: undo_tx_id.to_string(),
            reverted_tx_id,
            applied_seq,
            reverted_ops,
        })
    }

    /// `PUT /api/v2/plans/{plan_id}/stakeholders` 이해관계자 배치 동기화(업서트 + 미포함 항목 soft-delete).
    pub(crate) fn put_stakeholders_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateStakeholderInput],
        now: &str,
    ) -> Result<Vec<StakeholderRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let mut keep_ids: Vec<String> = Vec::with_capacity(items.len());
        let mut out: Vec<StakeholderRecord> = Vec::with_capacity(items.len());

        for item in items {
            let sid = item
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let interest = item.interest.as_deref().unwrap_or("medium");
            let influence = item.influence.as_deref().unwrap_or("medium");
            let changed = tx
                .execute(
                    "INSERT INTO stakeholders (
                    id, plan_id, name, org, role, interest, influence, email, memo,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, NULL, ?11, ?11)
                 ON CONFLICT (id) DO UPDATE SET
                   name = excluded.name,
                   org = excluded.org,
                   role = excluded.role,
                   interest = excluded.interest,
                   influence = excluded.influence,
                   email = excluded.email,
                   memo = excluded.memo,
                   row_version = stakeholders.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   deleted_seq = NULL,
                   updated_at = excluded.updated_at
               WHERE stakeholders.plan_id = excluded.plan_id",
                    params![
                        sid,
                        plan_id,
                        item.name.trim(),
                        item.org,
                        item.role,
                        interest,
                        influence,
                        item.email,
                        item.memo,
                        seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "stakeholder", &sid)?;
            let rec = tx
                .query_row(
                    "SELECT id, plan_id, name, org, role, interest, influence, email, memo,
                            row_version, updated_seq, created_at, updated_at
                     FROM stakeholders WHERE id = ?1",
                    params![sid],
                    row_to_stakeholder,
                )
                .map_err(map_sqlite_err)?;
            keep_ids.push(sid);
            out.push(rec);
        }

        soft_delete_missing_rows(&tx, "stakeholders", plan_id, &keep_ids, seq, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "stakeholders.put",
            "stakeholder",
            plan_id,
            &["stakeholders"],
            None,
            Some(&json!({ "count": out.len() }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    /// `PUT /api/v2/plans/{plan_id}/resource-assignments` 인력 배정 배치 동기화.
    pub(crate) fn put_resource_assignments_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateResourceAssignmentInput],
        now: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let mut keep_ids: Vec<String> = Vec::with_capacity(items.len());
        let mut out: Vec<ResourceAssignmentRecord> = Vec::with_capacity(items.len());

        for item in items {
            let aid = item
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let access_role = item.access_role.as_deref().unwrap_or("member");
            let ratio = item.allocation_ratio.unwrap_or(1.0);
            let mm = item.planned_mm.unwrap_or(0.0);
            let monthly = item.monthly_overrides.as_ref().map(Value::to_string);
            let changed = tx
                .execute(
                    "INSERT INTO resource_assignments (
                    id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                    allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                    updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, NULL, ?12, ?12)
                 ON CONFLICT (id) DO UPDATE SET
                   resource_id = excluded.resource_id,
                   project_role = excluded.project_role,
                   access_role = excluded.access_role,
                   start_date = excluded.start_date,
                   end_date = excluded.end_date,
                   allocation_ratio = excluded.allocation_ratio,
                   planned_mm = excluded.planned_mm,
                   monthly_overrides_json = excluded.monthly_overrides_json,
                   row_version = resource_assignments.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   deleted_seq = NULL,
                   updated_at = excluded.updated_at
               WHERE resource_assignments.plan_id = excluded.plan_id",
                    params![
                        aid,
                        plan_id,
                        item.resource_id,
                        item.project_role,
                        access_role,
                        item.start_date,
                        item.end_date,
                        ratio,
                        mm,
                        monthly,
                        seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "resource_assignment", &aid)?;
            let rec = tx
                .query_row(
                    "SELECT id, plan_id, resource_id, project_role, access_role, start_date, end_date,
                            allocation_ratio, planned_mm, monthly_overrides_json, row_version,
                            updated_seq, created_at, updated_at
                     FROM resource_assignments WHERE id = ?1",
                    params![aid],
                    row_to_assignment,
                )
                .map_err(map_sqlite_err)?;
            keep_ids.push(aid);
            out.push(rec);
        }

        soft_delete_missing_rows(&tx, "resource_assignments", plan_id, &keep_ids, seq, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "resource_assignments.put",
            "resource_assignment",
            plan_id,
            &["assignments"],
            None,
            Some(&json!({ "count": out.len() }).to_string()),
            "normal",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    /// `PUT /api/v2/plans/{plan_id}/finance/cost-actuals` S4 실적 원가 배치 동기화.
    pub(crate) fn put_cost_actuals_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateCostActualInput],
        now: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let mut keep_ids: Vec<String> = Vec::with_capacity(items.len());
        let mut out: Vec<FinanceCostActualRecord> = Vec::with_capacity(items.len());

        for item in items {
            let cid = item
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let changed = tx
                .execute(
                    "INSERT INTO finance_cost_actuals (
                    id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, NULL, ?9, ?9)
                 ON CONFLICT (id) DO UPDATE SET
                   wbs_task_id = excluded.wbs_task_id,
                   period_start = excluded.period_start,
                   period_end = excluded.period_end,
                   amount = excluded.amount,
                   note = excluded.note,
                   row_version = finance_cost_actuals.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   deleted_seq = NULL,
                   updated_at = excluded.updated_at
               WHERE finance_cost_actuals.plan_id = excluded.plan_id",
                    params![
                        cid,
                        plan_id,
                        item.wbs_task_id,
                        item.period_start,
                        item.period_end,
                        item.amount,
                        item.note,
                        seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "finance_cost_actual", &cid)?;
            let rec = tx
                .query_row(
                    "SELECT id, plan_id, wbs_task_id, period_start, period_end, amount, note,
                            row_version, updated_seq, created_at, updated_at
                     FROM finance_cost_actuals WHERE id = ?1",
                    params![cid],
                    row_to_cost_actual,
                )
                .map_err(map_sqlite_err)?;
            keep_ids.push(cid);
            out.push(rec);
        }

        soft_delete_missing_rows(&tx, "finance_cost_actuals", plan_id, &keep_ids, seq, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.cost_actuals.put",
            "finance_cost_actual",
            plan_id,
            &["items"],
            None,
            Some(&json!({ "count": out.len() }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    /// `PUT /api/v2/plans/{plan_id}/finance/solutions` S4 솔루션 비용 배치 동기화.
    pub(crate) fn put_solutions_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateSolutionInput],
        now: &str,
    ) -> Result<Vec<FinanceSolutionRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        let mut keep_ids: Vec<String> = Vec::with_capacity(items.len());
        let mut out: Vec<FinanceSolutionRecord> = Vec::with_capacity(items.len());

        for item in items {
            let sid = item
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let cat = item.category.as_deref().unwrap_or("software");
            let cycle = item.billing_cycle.as_deref().unwrap_or("monthly");
            let qty = item.quantity.unwrap_or(1.0);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_precision_loss,
                reason = "default total cost multiplication from integer unit cost and small quantity"
            )]
            let total = item
                .total_cost
                .unwrap_or_else(|| ((item.unit_cost as f64) * qty).round() as i64);
            let status = item.status.as_deref().unwrap_or("planned");
            let changed = tx.execute(
                "INSERT INTO finance_solutions (
                    id, plan_id, name, category, vendor, billing_cycle, unit_cost, quantity,
                    total_cost, start_date, end_date, assigned_resource_id, status, notes,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 1, ?15, NULL, ?16, ?16)
                 ON CONFLICT (id) DO UPDATE SET
                   name = excluded.name,
                   category = excluded.category,
                   vendor = excluded.vendor,
                   billing_cycle = excluded.billing_cycle,
                   unit_cost = excluded.unit_cost,
                   quantity = excluded.quantity,
                   total_cost = excluded.total_cost,
                   start_date = excluded.start_date,
                   end_date = excluded.end_date,
                   assigned_resource_id = excluded.assigned_resource_id,
                   status = excluded.status,
                   notes = excluded.notes,
                   row_version = finance_solutions.row_version + 1,
                   updated_seq = excluded.updated_seq,
                   deleted_seq = NULL,
                   updated_at = excluded.updated_at
               WHERE finance_solutions.plan_id = excluded.plan_id",
                params![
                    sid,
                    plan_id,
                    item.name.trim(),
                    cat,
                    item.vendor,
                    cycle,
                    item.unit_cost,
                    qty,
                    total,
                    item.start_date,
                    item.end_date,
                    item.assigned_resource_id,
                    status,
                    item.notes,
                    seq,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            ensure_upsert_in_plan(changed, "finance_solution", &sid)?;
            let rec = tx
                .query_row(
                    "SELECT id, plan_id, name, category, vendor, billing_cycle,
                            unit_cost, quantity, total_cost, status, row_version, updated_seq
                     FROM finance_solutions WHERE id = ?1",
                    params![sid],
                    row_to_solution,
                )
                .map_err(map_sqlite_err)?;
            keep_ids.push(sid);
            out.push(rec);
        }

        soft_delete_missing_rows(&tx, "finance_solutions", plan_id, &keep_ids, seq, now)?;
        insert_op_log(
            &tx,
            plan_id,
            seq,
            tx_id,
            None,
            actor_user_id,
            "finance.solutions.put",
            "finance_solution",
            plan_id,
            &["items"],
            None,
            Some(&json!({ "count": out.len() }).to_string()),
            "s4_financial",
            now,
        )?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }
}

fn check_doc_access_tx(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    doc_id: &str,
    actor_user_id: &str,
    active_only: bool,
) -> Result<Option<String>, StorageError> {
    let sql = if active_only {
        "SELECT visibility, author_user_id FROM documents
         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL"
    } else {
        "SELECT visibility, author_user_id FROM documents
         WHERE id = ?1 AND plan_id = ?2"
    };
    let doc_row: Option<(String, Option<String>)> = tx
        .query_row(sql, params![doc_id, plan_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()
        .map_err(map_sqlite_err)?;
    let Some((visibility, author_user_id)) = doc_row else {
        return Ok(None);
    };
    if visibility == "private" && author_user_id.as_deref() != Some(actor_user_id) {
        return Err(StorageError::Domain(DomainError::Forbidden(
            "타인의 비공개 문서에는 접근할 수 없습니다".to_string(),
        )));
    }
    Ok(Some(visibility))
}

fn check_comment_doc_privacy(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    entity_type: &str,
    entity_id: &str,
    actor_user_id: &str,
) -> Result<&'static str, StorageError> {
    if entity_type != "document" {
        return Ok("normal");
    }
    let doc: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT visibility, author_user_id FROM documents WHERE id = ?1 AND plan_id = ?2",
            params![entity_id, plan_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    if let Some((vis, author)) = doc {
        if vis == "private" {
            if author.as_deref() != Some(actor_user_id) {
                return Err(StorageError::Domain(DomainError::Forbidden(
                    "타인의 비공개 문서 댓글은 수정/삭제할 수 없습니다".to_string(),
                )));
            }
            return Ok("private_doc");
        }
    }
    Ok("normal")
}

fn soft_delete_missing_rows(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    plan_id: &str,
    keep_ids: &[String],
    seq: i64,
    now: &str,
) -> Result<(), StorageError> {
    let keep_set: std::collections::HashSet<&str> = keep_ids.iter().map(String::as_str).collect();
    let select_sql = format!("SELECT id FROM {table} WHERE plan_id = ?1 AND deleted_seq IS NULL");
    let mut stmt = tx.prepare(&select_sql).map_err(map_sqlite_err)?;
    let existing: Vec<String> = stmt
        .query_map(params![plan_id], |r| r.get(0))
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;
    drop(stmt);

    let update_sql = format!(
        "UPDATE {table} SET deleted_seq = ?2, updated_seq = ?2, row_version = row_version + 1, updated_at = ?3
         WHERE id = ?1 AND plan_id = ?4"
    );
    for id in existing {
        if !keep_set.contains(id.as_str()) {
            tx.execute(&update_sql, params![id, seq, now, plan_id])
                .map_err(map_sqlite_err)?;
        }
    }
    Ok(())
}

fn apply_wbs_before_snapshot(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    task_id: &str,
    before: &serde_json::Map<String, Value>,
    seq: i64,
    now: &str,
) -> Result<(), StorageError> {
    if let Some(v) = before.get("name").and_then(Value::as_str) {
        tx.execute(
            "UPDATE wbs_tasks SET name = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v],
        )
        .map_err(map_sqlite_err)?;
    }
    if let Some(v) = before.get("duration").and_then(Value::as_i64) {
        tx.execute(
            "UPDATE wbs_tasks SET duration = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v],
        )
        .map_err(map_sqlite_err)?;
    }
    if let Some(v) = before.get("percentComplete").and_then(Value::as_f64) {
        tx.execute(
            "UPDATE wbs_tasks SET percent_complete = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v],
        )
        .map_err(map_sqlite_err)?;
    }
    if let Some(v) = before.get("parentId") {
        tx.execute(
            "UPDATE wbs_tasks SET parent_id = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v.as_str()],
        )
        .map_err(map_sqlite_err)?;
    }
    if let Some(v) = before.get("rank").and_then(Value::as_str) {
        tx.execute(
            "UPDATE wbs_tasks SET rank = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v],
        )
        .map_err(map_sqlite_err)?;
    }
    if let Some(v) = before.get("note") {
        tx.execute(
            "UPDATE wbs_tasks SET note = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![task_id, plan_id, v.as_str()],
        )
        .map_err(map_sqlite_err)?;
    }
    tx.execute(
        "UPDATE wbs_tasks SET row_version = row_version + 1, updated_seq = ?3, updated_at = ?4
         WHERE id = ?1 AND plan_id = ?2",
        params![task_id, plan_id, seq, now],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn row_to_intake(r: &rusqlite::Row<'_>) -> rusqlite::Result<IntakeItem> {
    let ac_raw: String = r.get(12)?;
    let acceptance_criteria: Vec<String> = serde_json::from_str(&ac_raw).unwrap_or_default();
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
        acceptance_criteria,
        row_version: r.get(13)?,
        updated_seq: r.get(14)?,
        deleted_seq: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecordItem> {
    let sec_raw: String = r.get(11)?;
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
        sections: serde_json::from_str(&sec_raw).unwrap_or_else(|_| json!({})),
        closed_at: r.get(12)?,
        row_version: r.get(13)?,
        updated_seq: r.get(14)?,
        deleted_seq: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

fn row_to_weekly_draft(r: &rusqlite::Row<'_>) -> rusqlite::Result<WeeklyDraftRecord> {
    let raw: String = r.get(3)?;
    Ok(WeeklyDraftRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        status_date: r.get(2)?,
        draft: serde_json::from_str(&raw).unwrap_or_else(|_| json!({})),
        row_version: r.get(4)?,
        updated_seq: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

fn row_to_op_log(r: &rusqlite::Row<'_>) -> rusqlite::Result<OpLogEntry> {
    let cf_raw: String = r.get(8)?;
    let before_raw: Option<String> = r.get(9)?;
    let after_raw: Option<String> = r.get(10)?;
    let sens_raw: String = r.get(11)?;
    let sensitivity = match sens_raw.as_str() {
        "s4_financial" => Sensitivity::S4Financial,
        "private_doc" => Sensitivity::PrivateDoc,
        _ => Sensitivity::Normal,
    };
    Ok(OpLogEntry {
        plan_id: r.get(0)?,
        seq: r.get(1)?,
        tx_id: r.get(2)?,
        client_op_id: r.get(3)?,
        actor_user_id: r.get(4)?,
        op_type: r.get(5)?,
        entity_type: r.get(6)?,
        entity_id: r.get(7)?,
        changed_fields: serde_json::from_str(&cf_raw).unwrap_or_default(),
        before_json: before_raw.and_then(|s| serde_json::from_str(&s).ok()),
        after_json: after_raw.and_then(|s| serde_json::from_str(&s).ok()),
        sensitivity,
        created_at: r.get(12)?,
    })
}

fn validate_raci_batch(entries: &[xplanner_domain::PutRaciEntryInput]) -> Result<(), StorageError> {
    let mut a_owner_by_task: HashMap<&str, &str> = HashMap::new();
    for e in entries {
        if !matches!(e.letter.as_str(), "R" | "A" | "C" | "I") {
            return Err(StorageError::Domain(DomainError::invalid_enum(
                "letter",
                &e.letter,
                &["R", "A", "C", "I"],
            )));
        }
        if e.letter == "A" {
            if let Some(prev) = a_owner_by_task.insert(&e.wbs_task_id, &e.stakeholder_id) {
                if prev != e.stakeholder_id {
                    return Err(StorageError::Domain(DomainError::Validation(format!(
                        "RACI Single-A 위반: 작업({})에는 최종 승인자(A)를 1명만 지정할 수 있습니다",
                        e.wbs_task_id
                    ))));
                }
            }
        }
    }
    Ok(())
}

fn wrap_weekly_closed_snapshot(
    snapshot_id: &str,
    status_date: &str,
    version: i64,
    closed_at: &str,
    raw_payload: Value,
) -> Value {
    let already_wrapped = raw_payload.get("weekId").and_then(Value::as_str).is_some()
        && raw_payload
            .get("document")
            .and_then(|d| d.get("report"))
            .is_some_and(Value::is_object);
    if already_wrapped {
        let mut wrapped = raw_payload;
        if let Some(obj) = wrapped.as_object_mut() {
            obj.entry("id".to_string())
                .or_insert_with(|| Value::String(snapshot_id.to_string()));
            obj.entry("statusDate".to_string())
                .or_insert_with(|| Value::String(status_date.to_string()));
            obj.entry("closedAt".to_string())
                .or_insert_with(|| Value::String(closed_at.to_string()));
            obj.entry("version".to_string())
                .or_insert_with(|| json!(version));
        }
        return wrapped;
    }

    let week_id = format!("live:{status_date}");
    let period_label = raw_payload
        .get("periodLabel")
        .and_then(Value::as_str)
        .unwrap_or(status_date)
        .to_string();
    let mut report = match raw_payload {
        Value::Object(map) => Value::Object(map),
        other => json!({ "value": other }),
    };
    if let Some(obj) = report.as_object_mut() {
        obj.entry("weekId".to_string())
            .or_insert_with(|| Value::String(week_id.clone()));
        obj.entry("statusDate".to_string())
            .or_insert_with(|| Value::String(status_date.to_string()));
    }
    json!({
        "id": snapshot_id,
        "weekId": week_id,
        "statusDate": status_date,
        "periodLabel": period_label,
        "closedAt": closed_at,
        "version": version,
        "document": {
            "capturedAt": closed_at,
            "weekId": week_id,
            "statusDate": status_date,
            "report": report,
        },
    })
}
