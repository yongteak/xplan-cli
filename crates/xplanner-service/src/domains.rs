//! 확장 도메인 서비스 (`BL-SYNC-005` & `BL-SYNC-006`):
//! 실행작업·QA Gate·RAID·Intake·문서·댓글 + S4 민감 재무 격리 + 통합 스냅샷.

use chrono::Utc;
use uuid::Uuid;
use xplanner_domain::{
    redact_s4_financial_json, CommentRecord, CreateCommentInput, CreateDocumentInput,
    CreateExecutionTaskInput, CreateGateTagInput, CreateIntakeInput, CreateRecordInput,
    CreateSnapshotInput, DocumentDetail, DocumentEditContext, DocumentSummary, ExecutionTaskRecord,
    FinanceBudgetRecord, GateTagRecord, IntakeItem, PatchDocumentInput, PatchExecutionTaskInput,
    PatchGateTagInput, PatchRecordInput, PlanFinancialsResponse, PlanSnapshotRecord,
    RecordEditContext, RecordItem, UpsertFinanceBudgetInput,
};
use xplanner_storage::StorageError;

use crate::{AppService, ServiceError};

impl AppService {
    // =========================================================================
    // BL-SYNC-005: 실행작업 · QA Gate · RAID · Intake · 문서 · 댓글
    // =========================================================================

    pub fn list_execution_tasks(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<ExecutionTaskRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_execution_tasks(plan_id)?)
    }

    pub fn create_execution_task(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateExecutionTaskInput,
    ) -> Result<ExecutionTaskRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "실행 작업 생성 권한이 없습니다 (contributor 이상 필요)".to_string(),
            ));
        }
        let id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let created = self
            .storage
            .create_execution_task(plan_id, &id, user_id, &tx_id, input, &now)?;
        Ok(created)
    }

    pub fn patch_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
        input: &PatchExecutionTaskInput,
    ) -> Result<ExecutionTaskRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let is_own_or_assigned = self
            .storage
            .is_execution_task_owned_or_assigned(plan_id, task_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("execution_task={task_id}")))
            })?;
        if !ctx.can_edit_execution_task(is_own_or_assigned, &now) {
            return Err(ServiceError::Forbidden(
                "실행 작업 수정 권한이 없습니다 (editor 이상 또는 본인 담당 작업만 가능)"
                    .to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        // 알림 판정을 위해 변경 전 값을 읽어 둔다(상태나 마감일을 바꾸는 경우만).
        let before = if input.status.is_some() || input.due_date.is_some() {
            self.storage
                .list_execution_tasks(plan_id)
                .ok()
                .and_then(|tasks| tasks.into_iter().find(|t| t.id == task_id))
        } else {
            None
        };
        let updated = self
            .storage
            .patch_execution_task(plan_id, task_id, user_id, &tx_id, input, &now)?;
        self.notify_execution_task_patched(
            &ctx.workspace_id,
            plan_id,
            user_id,
            before.as_ref(),
            &updated,
            input,
            &now,
        );
        Ok(updated)
    }

    pub fn create_gate_tag(
        &self,
        plan_id: &str,
        execution_task_id: &str,
        user_id: &str,
        input: &CreateGateTagInput,
    ) -> Result<GateTagRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let is_own_or_assigned = self
            .storage
            .is_execution_task_owned_or_assigned(plan_id, execution_task_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!(
                    "execution_task={execution_task_id}"
                )))
            })?;
        if !ctx.can_edit_execution_task(is_own_or_assigned, &now) {
            return Err(ServiceError::Forbidden(
                "QA 게이트 생성 권한이 없습니다".to_string(),
            ));
        }
        let gate_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        Ok(self.storage.create_gate_tag(
            plan_id,
            execution_task_id,
            &gate_id,
            user_id,
            &tx_id,
            input,
            &now,
        )?)
    }

    pub fn patch_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        user_id: &str,
        input: &PatchGateTagInput,
    ) -> Result<GateTagRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let parent_task_id = self
            .storage
            .get_gate_parent_execution_task_id(plan_id, gate_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("gate_tag={gate_id}")))
            })?;
        let is_own_or_assigned = self
            .storage
            .is_execution_task_owned_or_assigned(plan_id, &parent_task_id, user_id)?
            .unwrap_or(false);
        if !ctx.can_edit_execution_task(is_own_or_assigned, &now) {
            return Err(ServiceError::Forbidden(
                "QA 게이트 수정 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .patch_gate_tag(plan_id, gate_id, user_id, &tx_id, input, &now)?)
    }

    pub fn list_records(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<RecordItem>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_records(plan_id)?)
    }

    pub fn create_record(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateRecordInput,
    ) -> Result<RecordItem, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_record(&input.kind, &input.status, &now) {
            return Err(ServiceError::Forbidden(format!(
                "RAID 기록(kind={}, status={}) 생성 권한이 없습니다",
                input.kind, input.status
            )));
        }
        let id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .create_record(plan_id, &id, user_id, &tx_id, input, &now)?)
    }

    pub fn patch_record(
        &self,
        plan_id: &str,
        record_id: &str,
        user_id: &str,
        input: &PatchRecordInput,
    ) -> Result<RecordItem, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let (kind, current_status, author_user_id) = self
            .storage
            .get_record_meta(plan_id, record_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("record={record_id}")))
            })?;
        let next_status = input.status.as_deref().unwrap_or(&current_status);
        let status_changed = next_status != current_status;
        let is_author = author_user_id.as_deref() == Some(user_id);
        if !ctx.can_edit_record(
            RecordEditContext {
                kind: &kind,
                is_author,
                status_changed,
                next_status,
            },
            &now,
        ) {
            return Err(ServiceError::Forbidden(
                "RAID 기록 수정 또는 상태 전환 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .patch_record(plan_id, record_id, user_id, &tx_id, input, &now)?)
    }

    pub fn list_intakes(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<IntakeItem>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_intakes(plan_id)?)
    }

    pub fn create_intake(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateIntakeInput,
    ) -> Result<IntakeItem, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_intake(&now) {
            return Err(ServiceError::Forbidden(
                "요구사항(Intake) 등록 권한이 없습니다".to_string(),
            ));
        }
        let id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .create_intake(plan_id, &id, user_id, &tx_id, input, &now)?)
    }

    pub fn list_documents(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<DocumentSummary>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_documents(plan_id, user_id)?)
    }

    pub fn get_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<DocumentDetail, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        self.storage
            .get_document(plan_id, doc_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })
    }

    pub fn create_document(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateDocumentInput,
    ) -> Result<DocumentDetail, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_document(&now) {
            return Err(ServiceError::Forbidden(
                "문서 작성 권한이 없습니다".to_string(),
            ));
        }
        if let Some(ref kind) = input.kind {
            if !matches!(kind.as_str(), "meeting" | "memo" | "material") {
                return Err(ServiceError::invalid_enum(
                    "kind",
                    kind,
                    &["meeting", "memo", "material"],
                ));
            }
        }
        if let Some(ref vis) = input.visibility {
            if !matches!(vis.as_str(), "private" | "plan") {
                return Err(ServiceError::invalid_enum(
                    "visibility",
                    vis,
                    &["private", "plan"],
                ));
            }
        }
        let id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .create_document(plan_id, &id, user_id, &tx_id, input, &now)?)
    }

    pub fn patch_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
        input: &PatchDocumentInput,
    ) -> Result<DocumentDetail, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let (visibility, author_user_id, linked_own) = self
            .storage
            .get_document_edit_info(plan_id, doc_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })?;
        let is_author = author_user_id.as_deref() == Some(user_id);
        if visibility == "private" && !is_author {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "document={doc_id}"
            ))));
        }
        if !ctx.can_edit_document(
            DocumentEditContext {
                visibility: &visibility,
                is_author,
                linked_to_own_execution_task: linked_own,
            },
            &now,
        ) {
            return Err(ServiceError::Forbidden(
                "문서 수정 권한이 없습니다".to_string(),
            ));
        }
        if let Some(ref vis) = input.visibility {
            if !matches!(vis.as_str(), "private" | "plan") {
                return Err(ServiceError::invalid_enum(
                    "visibility",
                    vis,
                    &["private", "plan"],
                ));
            }
        }
        // Bug 3 (canMakePrivate): 비작성자의 plan -> private 전환 차단
        if input.visibility.as_deref() == Some("private")
            && visibility != "private"
            && !ctx.can_make_document_private(is_author, &now)
        {
            return Err(ServiceError::Forbidden(
                "타인이 작성한 공개 문서를 비공개(private)로 전환할 수 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .patch_document(plan_id, doc_id, user_id, &tx_id, input, &now)?)
    }

    pub fn list_comments(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        user_id: &str,
    ) -> Result<Vec<CommentRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        if entity_type == "document" {
            let Some((visibility, author_user_id, _)) = self
                .storage
                .get_document_edit_info(plan_id, entity_id, user_id)?
            else {
                return Err(ServiceError::Storage(StorageError::NotFound(format!(
                    "document={entity_id}"
                ))));
            };
            if visibility == "private" && author_user_id.as_deref() != Some(user_id) {
                return Err(ServiceError::Forbidden(
                    "타인의 비공개 문서 댓글은 조회할 수 없습니다".to_string(),
                ));
            }
        }
        Ok(self
            .storage
            .list_comments(plan_id, entity_type, entity_id)?)
    }

    pub fn create_comment(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        user_id: &str,
        input: &CreateCommentInput,
    ) -> Result<CommentRecord, ServiceError> {
        if input.body.trim().is_empty() {
            return Err(ServiceError::Validation(
                "댓글 내용을 입력해 주세요".to_string(),
            ));
        }
        if !matches!(
            entity_type,
            "wbs_task" | "execution_task" | "record" | "intake" | "document"
        ) {
            return Err(ServiceError::invalid_enum(
                "entityType",
                entity_type,
                &["wbs_task", "execution_task", "record", "intake", "document"],
            ));
        }
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_comment(&now) {
            return Err(ServiceError::Forbidden(
                "댓글 작성 권한이 없습니다".to_string(),
            ));
        }
        // Bug 7: 타인의 비공개 문서에 댓글 작성 원천 차단
        let mut is_private_doc = false;
        if entity_type == "document" {
            let Some((visibility, author_user_id, _)) = self
                .storage
                .get_document_edit_info(plan_id, entity_id, user_id)?
            else {
                return Err(ServiceError::Storage(StorageError::NotFound(format!(
                    "document={entity_id}"
                ))));
            };
            if visibility == "private" {
                is_private_doc = true;
                if author_user_id.as_deref() != Some(user_id) {
                    return Err(ServiceError::Forbidden(
                        "타인의 비공개 문서에는 댓글을 작성할 수 없습니다".to_string(),
                    ));
                }
            }
        }
        let id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let comment = self.storage.create_comment(
            plan_id,
            entity_type,
            entity_id,
            &id,
            user_id,
            &tx_id,
            input,
            &now,
        )?;
        if !is_private_doc {
            self.notify_comment_created(
                &ctx.workspace_id,
                plan_id,
                user_id,
                entity_type,
                entity_id,
                &input.body,
                &now,
            );
        }
        Ok(comment)
    }

    // =========================================================================
    // BL-SYNC-006: S4 민감 재무 격리 & 통합 스냅샷
    // =========================================================================

    /// [S4 민감] `cost.view` 권한 보유자 또는 `admin+`만 조회 가능 (미보유 시 `403`).
    pub fn get_plan_financials(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanFinancialsResponse, ServiceError> {
        let _ctx = self.require_s4_view_access(plan_id, user_id)?;
        Ok(self.storage.get_plan_financials(plan_id)?)
    }

    /// [S4 민감] `admin+` 역할만 예산 수정 가능.
    pub fn upsert_finance_budget(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &UpsertFinanceBudgetInput,
    ) -> Result<FinanceBudgetRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_s4_financials(&now) {
            return Err(ServiceError::Forbidden(
                "S4 민감 재무 수정은 admin 이상 권한이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .upsert_finance_budget(plan_id, user_id, &tx_id, input, &now)?)
    }

    pub fn list_plan_snapshots(
        &self,
        plan_id: &str,
        user_id: &str,
        kind: Option<&str>,
    ) -> Result<Vec<PlanSnapshotRecord>, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let mut snapshots = self.storage.list_plan_snapshots(plan_id, kind)?;
        // Bug 4: S4 재무 조회 권한이 없으면 스냅샷 payload_json의 모든 재무 키를 완전 제거
        if !ctx.can_view_s4_financials(&now) {
            for snap in &mut snapshots {
                redact_s4_financial_json(&mut snap.payload);
            }
        }
        Ok(snapshots)
    }

    pub fn create_plan_snapshot(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateSnapshotInput,
    ) -> Result<PlanSnapshotRecord, ServiceError> {
        if !matches!(
            input.kind.as_str(),
            "baseline" | "checkpoint" | "weekly_closed" | "report_period" | "auto_compaction"
        ) {
            return Err(ServiceError::invalid_enum(
                "kind",
                &input.kind,
                &[
                    "baseline",
                    "checkpoint",
                    "weekly_closed",
                    "report_period",
                    "auto_compaction",
                ],
            ));
        }
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if input.kind == "baseline" {
            if !ctx.can_approve_baseline(&now) {
                return Err(ServiceError::Forbidden(
                    "기준선(Baseline) 생성은 cap_baseline_approve 또는 admin 이상 권한이 필요합니다"
                        .to_string(),
                ));
            }
        } else if !ctx.can_write_schedule(&now) {
            return Err(ServiceError::Forbidden(
                "스냅샷 생성 권한이 없습니다 (editor 이상 필요)".to_string(),
            ));
        }

        let snapshot_id = Uuid::now_v7().to_string();
        let mut effective_input = input.clone();
        if input.kind == "baseline"
            && crate::baseline_capture::is_empty_snapshot_payload(&input.payload)
        {
            if let Some(core) = self.storage.get_plan_core(plan_id, user_id, ctx.clone())? {
                effective_input.payload = crate::baseline_capture::build_baseline_payload(
                    &core.plan.start_date,
                    &core.calendar,
                    &core.tasks,
                    &core.dependencies,
                    &now,
                );
            }
        }
        let mut snap = self.storage.create_plan_snapshot(
            plan_id,
            &snapshot_id,
            user_id,
            &effective_input,
            &now,
        )?;
        if !ctx.can_view_s4_financials(&now) {
            redact_s4_financial_json(&mut snap.payload);
        }
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{AppConfig, CreatePlanInput, SetupOwnerInput, SignupInput};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test covering BL-SYNC-005 and BL-SYNC-006 invariants"
    )]
    fn extended_domains_hard_lock_counters_private_docs_and_s4_isolation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "Owner".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.unwrap_or_default();
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id,
                name: "확장 도메인 검증".to_string(),
                visibility: None,
                start_date: "2026-01-05".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;

        // 1. 실행 작업 + QA Gate Hard Lock(A3.1) 검증
        let task = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "S3 드라이버 QA".to_string(),
                status: Some("inProgress".to_string()),
                priority: Some("important".to_string()),
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        let gate = svc.create_gate_tag(
            &plan.id,
            &task.id,
            &owner.user.id,
            &CreateGateTagInput {
                gate_type: Some("qa".to_string()),
                required_role: Some("qa".to_string()),
                title: "보안 게이트".to_string(),
                rank: "a0".to_string(),
            },
        )?;

        // 미통과 게이트가 있으면 done 차단
        let blocked_done = svc.patch_execution_task(
            &plan.id,
            &task.id,
            &owner.user.id,
            &PatchExecutionTaskInput {
                title: None,
                status: Some("done".to_string()),
                priority: None,
                bucket_id: None,
                rank: None,
                due_date: None,
                notes: None,
            },
        );
        assert!(
            blocked_done.is_err(),
            "미통과 Gate 상태에서 done 전이는 차단되어야 합니다"
        );

        // Gate 반려 -> ready -> passed 전이 시 fail_reason 자동 제거 및 자동 done 확정 확인
        let failed = svc.patch_gate_tag(
            &plan.id,
            &gate.id,
            &owner.user.id,
            &PatchGateTagInput {
                status: "failed".to_string(),
                fail_reason: Some("테스트 누락".to_string()),
            },
        )?;
        assert_eq!(failed.fail_reason.as_deref(), Some("테스트 누락"));

        let passed = svc.patch_gate_tag(
            &plan.id,
            &gate.id,
            &owner.user.id,
            &PatchGateTagInput {
                status: "passed".to_string(),
                fail_reason: Some("잔존하면 안 됨".to_string()),
            },
        )?;
        assert_eq!(passed.fail_reason, None);

        let done_task = svc.patch_execution_task(
            &plan.id,
            &task.id,
            &owner.user.id,
            &PatchExecutionTaskInput {
                title: None,
                status: Some("done".to_string()),
                priority: None,
                bucket_id: None,
                rank: None,
                due_date: None,
                notes: None,
            },
        )?;
        assert_eq!(done_task.status, "done");

        // 2. RAID 서버 채번(plan_counters) & A3.3 곱집합 검증
        let r1 = svc.create_record(
            &plan.id,
            &owner.user.id,
            &CreateRecordInput {
                kind: "issue".to_string(),
                title: "첫 번째 이슈".to_string(),
                status: "open".to_string(),
                severity: Some("high".to_string()),
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        let r2 = svc.create_record(
            &plan.id,
            &owner.user.id,
            &CreateRecordInput {
                kind: "issue".to_string(),
                title: "두 번째 이슈".to_string(),
                status: "open".to_string(),
                severity: None,
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert_eq!((r1.seq, r2.seq), (1, 2));

        // 3. Intake · 문서(private/plan) · 댓글 · S4 재무 · 통합 스냅샷 검증
        let intake = svc.create_intake(
            &plan.id,
            &owner.user.id,
            &CreateIntakeInput {
                title: "신규 요구사항".to_string(),
                description: None,
                source: None,
                intake_type: None,
                priority: None,
                requester: None,
                target_wbs_task_id: None,
                gate_tag_type: Some("uat".to_string()),
                acceptance_criteria: Some(vec!["기준 1".to_string()]),
            },
        )?;
        assert_eq!(intake.seq, 1);

        let priv_doc = svc.create_document(
            &plan.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "비공개 메모".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("private".to_string()),
                blocks: Some(json!([{"type":"paragraph","text":"비밀"}])),
                plain_text: Some("비밀".to_string()),
                held_at: None,
            },
        )?;
        assert_eq!(priv_doc.summary.seq, 1);

        let comment = svc.create_comment(
            &plan.id,
            "execution_task",
            &task.id,
            &owner.user.id,
            &CreateCommentInput {
                parent_comment_id: None,
                body: "검수 통과 확인했습니다.".to_string(),
            },
        )?;
        assert_eq!(
            svc.list_comments(&plan.id, "execution_task", &task.id, &owner.user.id)?
                .len(),
            1
        );
        assert_eq!(comment.body, "검수 통과 확인했습니다.");

        let budget = svc.upsert_finance_budget(
            &plan.id,
            &owner.user.id,
            &UpsertFinanceBudgetInput {
                total_budget: 500_000_000,
                target_labor_cost: 350_000_000,
                target_solution_cost: 80_000_000,
                target_expense_cost: 40_000_000,
                contingency_cost: 30_000_000,
                currency: Some("KRW".to_string()),
                cost_options: None,
            },
        )?;
        assert_eq!(budget.total_budget, 500_000_000);

        let fin = svc.get_plan_financials(&plan.id, &owner.user.id)?;
        assert_eq!(
            fin.budget.as_ref().map(|b| b.total_budget),
            Some(500_000_000)
        );

        // 비인가 외부 사용자는 플랜 및 S4 재무에 접근 불가
        let outsider = svc.signup(SignupInput {
            email: "outsider@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "외부인".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        assert!(svc
            .get_plan_financials(&plan.id, &outsider.user.id)
            .is_err());

        let baseline = svc.create_plan_snapshot(
            &plan.id,
            &owner.user.id,
            &CreateSnapshotInput {
                kind: "baseline".to_string(),
                name: "v1.0 기준선".to_string(),
                period_key: None,
                note: Some("착수 승인".to_string()),
                payload: json!({ "projectFinish": "2026-06-30", "tasks": {} }),
            },
        )?;
        assert_eq!(baseline.kind, "baseline");
        assert_eq!(
            svc.list_plan_snapshots(&plan.id, &owner.user.id, Some("baseline"))?
                .len(),
            1
        );

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "comprehensive end-to-end adversarial test proving Wave 0 P0 security and invariant fixes 1-5 and 7"
    )]
    fn wave0_p0_security_and_invariant_fixes_hold_adversarially(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("xplanner.db");
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = db_path.clone();
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        // Owner sets up workspace and creates a plan
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "WS Owner".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.clone().unwrap_or_default();

        // Create additional users: ws_admin, editor, contributor, viewer
        let mk_user = |email: &str, name: &str| -> Result<String, Box<dyn std::error::Error>> {
            let res = svc.signup(SignupInput {
                email: email.to_string(),
                password: "strong-password-123".to_string(),
                display_name: name.to_string(),
                invite_token: None,
                device_label: None,
                ip_address: None,
            })?;
            Ok(res.user.id)
        };
        let ws_admin_id = mk_user("wsadmin@corp.kr", "WS Admin")?;
        let editor_id = mk_user("editor@corp.kr", "Plan Editor")?;
        let contrib_id = mk_user("contrib@corp.kr", "Plan Contributor")?;
        let viewer_id = mk_user("viewer@corp.kr", "Plan Viewer")?;

        let now = "2026-12-17T06:00:00.000Z";
        let conn = rusqlite::Connection::open(&db_path)?;
        for (wm_id, uid, role) in [
            ("wm_admin", &ws_admin_id, "admin"),
            ("wm_editor", &editor_id, "editor"),
            ("wm_contrib", &contrib_id, "editor"),
            ("wm_viewer", &viewer_id, "viewer"),
        ] {
            conn.execute(
                "INSERT INTO workspace_members (id, workspace_id, user_id, role, member_type, status, joined_at)
                 VALUES (?1, ?2, ?3, ?4, 'member', 'active', ?5)",
                rusqlite::params![wm_id, ws_id, uid, role, now],
            )?;
        }

        // Create a workspace-visible plan (owned by editor_id so owner & ws_admin are NON-MEMBERS!)
        let ws_plan = svc.create_plan(
            &editor_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "워크스페이스 공개 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-05".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        // Create a private plan owned by editor_id
        let priv_plan = svc.create_plan(
            &editor_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "비공개 기밀 플랜".to_string(),
                visibility: Some("private".to_string()),
                start_date: "2026-01-05".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        conn.execute(
            "UPDATE plans SET visibility = 'private' WHERE id = ?1",
            rusqlite::params![priv_plan.id],
        )?;

        // =====================================================================
        // BUG 1: PRD2 D4 Private-Plan Leak & Workspace-Visible Non-Member Cap
        // =====================================================================
        // Non-member WS owner & WS admin MUST be blocked from private plan content & financials
        assert!(
            svc.get_plan_core(&priv_plan.id, &owner.user.id).is_err(),
            "non-member WS owner must NOT read private plan core"
        );
        assert!(
            svc.get_plan_core(&priv_plan.id, &ws_admin_id).is_err(),
            "non-member WS admin must NOT read private plan core"
        );
        assert!(
            svc.get_plan_financials(&priv_plan.id, &ws_admin_id)
                .is_err(),
            "non-member WS admin must NOT read private plan S4 financials"
        );
        // Bootstrap metadata must NOT grant PlanRole::Owner/Admin or cap_cost_view=true
        let ws_admin_boot = svc.get_workspace_bootstrap(&ws_id, &ws_admin_id)?;
        let priv_summary = ws_admin_boot
            .plans
            .iter()
            .find(|p| p.id == priv_plan.id)
            .ok_or("private plan meta missing in ws_admin bootstrap")?;
        assert_eq!(priv_summary.my_role, "workspaceAdmin");
        assert!(!priv_summary.cap_cost_view);

        // On workspace-visible plan, non-member WS admin gets Viewer ONLY (never Admin, never cap_cost_view)
        let ws_plan_core = svc.get_plan_core(&ws_plan.id, &ws_admin_id)?;
        assert_eq!(
            ws_plan_core.access.plan_role,
            xplanner_domain::PlanRole::Viewer
        );
        assert!(!ws_plan_core.access.cap_cost_view);
        assert!(
            svc.get_plan_financials(&ws_plan.id, &ws_admin_id).is_err(),
            "non-member WS admin must NOT auto-receive cap_cost_view on workspace plan"
        );

        // =====================================================================
        // BUG 2: admin_grant_until Break-Glass Active vs Expired
        // =====================================================================
        // Active non-expired break-glass row (read-only viewer) grants read access on private plan
        conn.execute(
            "INSERT INTO plan_members (id, plan_id, user_id, role, cap_cost_view, admin_grant_until, created_at, updated_at)
             VALUES ('pm_bg', ?1, ?2, 'viewer', 0, '2099-01-01T00:00:00.000Z', ?3, ?3)",
            rusqlite::params![priv_plan.id, ws_admin_id, now],
        )?;
        assert!(svc.get_plan_core(&priv_plan.id, &ws_admin_id).is_ok());
        assert!(svc
            .get_plan_financials(&priv_plan.id, &ws_admin_id)
            .is_err());

        // Expire the break-glass row -> access MUST be completely revoked (NEVER demoted to Editor!)
        conn.execute(
            "UPDATE plan_members SET role = 'admin', cap_cost_view = 1, admin_grant_until = '2020-01-01T00:00:00.000Z' WHERE id = 'pm_bg'",
            [],
        )?;
        assert!(
            svc.get_plan_core(&priv_plan.id, &ws_admin_id).is_err(),
            "expired break-glass row must deny private plan access completely"
        );
        assert!(
            svc.get_plan_financials(&priv_plan.id, &ws_admin_id)
                .is_err(),
            "expired break-glass row must deny S4 financials"
        );

        // Setup explicit plan memberships on ws_plan for Bugs 3, 4, 5, 7:
        // editor_id is owner (creator), add ws_admin_id as editor (no cost.view), contrib_id as contributor, viewer_id as viewer
        conn.execute(
            "INSERT INTO plan_members (id, plan_id, user_id, role, cap_cost_view, created_at, updated_at)
             VALUES ('pm_ed', ?1, ?2, 'editor', 0, ?3, ?3)",
            rusqlite::params![ws_plan.id, ws_admin_id, now],
        )?;
        conn.execute(
            "INSERT INTO plan_members (id, plan_id, user_id, role, cap_cost_view, created_at, updated_at)
             VALUES ('pm_co', ?1, ?2, 'contributor', 0, ?3, ?3)",
            rusqlite::params![ws_plan.id, contrib_id, now],
        )?;
        conn.execute(
            "INSERT INTO plan_members (id, plan_id, user_id, role, cap_cost_view, created_at, updated_at)
             VALUES ('pm_vw', ?1, ?2, 'viewer', 0, ?3, ?3)",
            rusqlite::params![ws_plan.id, viewer_id, now],
        )?;

        // =====================================================================
        // BUG 3: plan -> private Document Hijack Protection (canMakePrivate)
        // =====================================================================
        let shared_doc = svc.create_document(
            &ws_plan.id,
            &editor_id,
            &CreateDocumentInput {
                title: "아키텍처 공용 문서".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("plan".to_string()),
                blocks: Some(json!([{"type":"paragraph","text":"팀 공유"}])),
                plain_text: Some("팀 공유".to_string()),
                held_at: None,
            },
        )?;
        // Non-author editor CAN edit content of plan doc
        let edited_shared = svc.patch_document(
            &ws_plan.id,
            &shared_doc.summary.id,
            &ws_admin_id,
            &PatchDocumentInput {
                title: Some("아키텍처 공용 문서 (수정)".to_string()),
                visibility: None,
                blocks: None,
                plain_text: None,
            },
        )?;
        assert_eq!(edited_shared.summary.visibility, "plan");

        // Non-author editor MUST NOT flip plan -> private
        let hijack_attempt = svc.patch_document(
            &ws_plan.id,
            &shared_doc.summary.id,
            &ws_admin_id,
            &PatchDocumentInput {
                title: None,
                visibility: Some("private".to_string()),
                blocks: None,
                plain_text: None,
            },
        );
        assert!(
            matches!(hijack_attempt, Err(ServiceError::Forbidden(_))),
            "non-author editor must be forbidden from flipping plan doc to private"
        );

        // Author CAN flip own plan doc -> private
        let author_private = svc.patch_document(
            &ws_plan.id,
            &shared_doc.summary.id,
            &editor_id,
            &PatchDocumentInput {
                title: None,
                visibility: Some("private".to_string()),
                blocks: None,
                plain_text: None,
            },
        )?;
        assert_eq!(author_private.summary.visibility, "private");

        // =====================================================================
        // BUG 4: S4 Financial Leakage Redaction in plan_snapshots
        // =====================================================================
        svc.create_plan_snapshot(
            &ws_plan.id,
            &editor_id,
            &CreateSnapshotInput {
                kind: "checkpoint".to_string(),
                name: "체크포인트 #1".to_string(),
                period_key: None,
                note: None,
                payload: json!({
                    "projectFinish": "2026-06-30",
                    "budget": { "totalBudget": 500_000_000 },
                    "costActuals": [{ "amount": 25_000_000 }],
                    "taskCosts": { "t1": 8_000_000 },
                    "solutions": [{ "name": "Cloud", "totalCost": 12_000_000 }],
                    "assignmentRates": { "a1": { "monthlyRate": 15_000_000 } },
                    "resourceRates": { "r1": { "defaultMonthlyRate": 10_000_000 } },
                    "financeSecret": 42,
                    "tasks": [{ "id": "t1", "name": "설계", "actualCost": 8_000_000 }],
                    "metrics": { "spi": 0.98, "costTotal": 33_000_000, "budget": 500_000_000, "burn": 0.06 }
                }),
            },
        )?;
        // Owner (with S4 access) sees financial data
        let owner_snaps = svc.list_plan_snapshots(&ws_plan.id, &editor_id, Some("checkpoint"))?;
        assert!(owner_snaps[0].payload.get("budget").is_some());
        assert!(owner_snaps[0].payload["tasks"][0]
            .get("actualCost")
            .is_some());

        // Editor WITHOUT cap_cost_view MUST NOT receive ANY S4 financial key
        let editor_snaps =
            svc.list_plan_snapshots(&ws_plan.id, &ws_admin_id, Some("checkpoint"))?;
        let redacted = &editor_snaps[0].payload;
        assert_eq!(redacted.get("projectFinish"), Some(&json!("2026-06-30")));
        assert_eq!(redacted["metrics"]["spi"], json!(0.98));
        for key in [
            "budget",
            "costActuals",
            "taskCosts",
            "solutions",
            "assignmentRates",
            "resourceRates",
            "financeSecret",
        ] {
            assert!(
                redacted.get(key).is_none(),
                "S4 key {key} leaked in snapshot response"
            );
        }
        assert!(redacted["tasks"][0].get("actualCost").is_none());
        assert!(redacted["metrics"].get("costTotal").is_none());
        assert!(redacted["metrics"].get("budget").is_none());
        assert!(redacted["metrics"].get("burn").is_none());

        // =====================================================================
        // BUG 5: QA Gate Hard Lock FSM + Auto-Settle (done <-> inProgress)
        // =====================================================================
        let exec_task = svc.create_execution_task(
            &ws_plan.id,
            &editor_id,
            &CreateExecutionTaskInput {
                title: "게이트 정산 검증 작업".to_string(),
                status: Some("inProgress".to_string()),
                priority: Some("urgent".to_string()),
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        let g1 = svc.create_gate_tag(
            &ws_plan.id,
            &exec_task.id,
            &editor_id,
            &CreateGateTagInput {
                gate_type: Some("qa".to_string()),
                required_role: Some("qa".to_string()),
                title: "QA 게이트".to_string(),
                rank: "a0".to_string(),
            },
        )?;
        let g2 = svc.create_gate_tag(
            &ws_plan.id,
            &exec_task.id,
            &editor_id,
            &CreateGateTagInput {
                gate_type: Some("security".to_string()),
                required_role: Some("security".to_string()),
                title: "보안 게이트".to_string(),
                rank: "a1".to_string(),
            },
        )?;
        // Reject unverified -> passed shortcut
        assert!(svc
            .patch_gate_tag(
                &ws_plan.id,
                &g1.id,
                &editor_id,
                &PatchGateTagInput {
                    status: "passed".to_string(),
                    fail_reason: None,
                },
            )
            .is_err());
        // Reject failed without non-empty fail_reason
        assert!(svc
            .patch_gate_tag(
                &ws_plan.id,
                &g1.id,
                &editor_id,
                &PatchGateTagInput {
                    status: "failed".to_string(),
                    fail_reason: Some("   ".to_string()),
                },
            )
            .is_err());

        // Pass g1 via ready -> passed (task stays inProgress because g2 is still unverified)
        svc.patch_gate_tag(
            &ws_plan.id,
            &g1.id,
            &editor_id,
            &PatchGateTagInput {
                status: "ready".to_string(),
                fail_reason: None,
            },
        )?;
        svc.patch_gate_tag(
            &ws_plan.id,
            &g1.id,
            &editor_id,
            &PatchGateTagInput {
                status: "passed".to_string(),
                fail_reason: None,
            },
        )?;
        let tasks_mid = svc.list_execution_tasks(&ws_plan.id, &editor_id)?;
        assert_eq!(tasks_mid[0].status, "inProgress");

        // Pass g2 via ready -> passed => ALL gates passed => task AUTO-SETS to done!
        svc.patch_gate_tag(
            &ws_plan.id,
            &g2.id,
            &editor_id,
            &PatchGateTagInput {
                status: "ready".to_string(),
                fail_reason: None,
            },
        )?;
        svc.patch_gate_tag(
            &ws_plan.id,
            &g2.id,
            &editor_id,
            &PatchGateTagInput {
                status: "passed".to_string(),
                fail_reason: None,
            },
        )?;
        let tasks_done = svc.list_execution_tasks(&ws_plan.id, &editor_id)?;
        assert_eq!(tasks_done[0].status, "done");
        assert!(tasks_done[0].completed_at.is_some());

        // Failing g1 from passed reverts parent task from done -> inProgress!
        svc.patch_gate_tag(
            &ws_plan.id,
            &g1.id,
            &editor_id,
            &PatchGateTagInput {
                status: "failed".to_string(),
                fail_reason: Some("회귀 결함 발견".to_string()),
            },
        )?;
        let tasks_reverted_fail = svc.list_execution_tasks(&ws_plan.id, &editor_id)?;
        assert_eq!(tasks_reverted_fail[0].status, "inProgress");
        assert!(tasks_reverted_fail[0].completed_at.is_none());

        // Re-pass g1 => auto-done again, then reopen g2 to unverified => reverts to inProgress!
        svc.patch_gate_tag(
            &ws_plan.id,
            &g1.id,
            &editor_id,
            &PatchGateTagInput {
                status: "passed".to_string(),
                fail_reason: None,
            },
        )?;
        assert_eq!(
            svc.list_execution_tasks(&ws_plan.id, &editor_id)?[0].status,
            "done"
        );
        svc.patch_gate_tag(
            &ws_plan.id,
            &g2.id,
            &editor_id,
            &PatchGateTagInput {
                status: "unverified".to_string(),
                fail_reason: None,
            },
        )?;
        assert_eq!(
            svc.list_execution_tasks(&ws_plan.id, &editor_id)?[0].status,
            "inProgress"
        );

        // =====================================================================
        // BUG 7: Exact matrix.ts Domain RBAC Enforcement
        // =====================================================================
        // 7a. decision / policy require editor+; contributor is forbidden
        assert!(matches!(
            svc.create_record(
                &ws_plan.id,
                &contrib_id,
                &CreateRecordInput {
                    kind: "decision".to_string(),
                    title: "기여자 결정 시도".to_string(),
                    status: "proposed".to_string(),
                    severity: None,
                    probability: None,
                    impact_score: None,
                    due_date: None,
                    sections: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.create_record(
                &ws_plan.id,
                &contrib_id,
                &CreateRecordInput {
                    kind: "policy".to_string(),
                    title: "기여자 정책 시도".to_string(),
                    status: "proposed".to_string(),
                    severity: None,
                    probability: None,
                    impact_score: None,
                    due_date: None,
                    sections: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        // Editor can draft proposed decision, but cannot confirm to 'accepted' by default (fn 9)
        let dec = svc.create_record(
            &ws_plan.id,
            &ws_admin_id,
            &CreateRecordInput {
                kind: "decision".to_string(),
                title: "편집자 초안 결정".to_string(),
                status: "proposed".to_string(),
                severity: None,
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert!(matches!(
            svc.patch_record(
                &ws_plan.id,
                &dec.id,
                &ws_admin_id,
                &PatchRecordInput {
                    title: None,
                    status: Some("accepted".to_string()),
                    severity: None,
                    sections: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        // Owner can confirm decision to 'accepted'
        let dec_accepted = svc.patch_record(
            &ws_plan.id,
            &dec.id,
            &editor_id,
            &PatchRecordInput {
                title: None,
                status: Some("accepted".to_string()),
                severity: None,
                sections: None,
            },
        )?;
        assert_eq!(dec_accepted.status, "accepted");
        assert_eq!(dec_accepted.closed_at, None);

        // 7b. Contributor write boundaries: own issue text edit OK, status change & others' tasks forbidden
        let contrib_issue = svc.create_record(
            &ws_plan.id,
            &contrib_id,
            &CreateRecordInput {
                kind: "issue".to_string(),
                title: "기여자 등록 이슈".to_string(),
                status: "open".to_string(),
                severity: Some("medium".to_string()),
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert!(svc
            .patch_record(
                &ws_plan.id,
                &contrib_issue.id,
                &contrib_id,
                &PatchRecordInput {
                    title: Some("기여자 제목 보완".to_string()),
                    status: None,
                    severity: None,
                    sections: None,
                },
            )
            .is_ok());
        assert!(matches!(
            svc.patch_record(
                &ws_plan.id,
                &contrib_issue.id,
                &contrib_id,
                &PatchRecordInput {
                    title: None,
                    status: Some("resolved".to_string()),
                    severity: None,
                    sections: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        // Contributor cannot edit owner's unassigned execution task
        assert!(matches!(
            svc.patch_execution_task(
                &ws_plan.id,
                &exec_task.id,
                &contrib_id,
                &PatchExecutionTaskInput {
                    title: Some("탈취 시도".to_string()),
                    status: None,
                    priority: None,
                    bucket_id: None,
                    rank: None,
                    due_date: None,
                    notes: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // 7c. Block commenting & reading comments on another user's private document
        assert!(matches!(
            svc.create_comment(
                &ws_plan.id,
                "document",
                &shared_doc.summary.id,
                &ws_admin_id,
                &CreateCommentInput {
                    parent_comment_id: None,
                    body: "비공개 문서 침입 댓글".to_string(),
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.list_comments(
                &ws_plan.id,
                "document",
                &shared_doc.summary.id,
                &ws_admin_id
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // 7d. Enforce plans.viewer_can_comment for viewers
        assert!(matches!(
            svc.create_comment(
                &ws_plan.id,
                "execution_task",
                &exec_task.id,
                &viewer_id,
                &CreateCommentInput {
                    parent_comment_id: None,
                    body: "기본 차단 댓글".to_string(),
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        conn.execute(
            "UPDATE plans SET viewer_can_comment = 1 WHERE id = ?1",
            rusqlite::params![ws_plan.id],
        )?;
        let viewer_cmt = svc.create_comment(
            &ws_plan.id,
            "execution_task",
            &exec_task.id,
            &viewer_id,
            &CreateCommentInput {
                parent_comment_id: None,
                body: "허용 후 뷰어 댓글".to_string(),
            },
        )?;
        assert_eq!(viewer_cmt.body, "허용 후 뷰어 댓글");
        // Even with viewer_can_comment=1, viewer still cannot comment on another user's private doc
        assert!(matches!(
            svc.create_comment(
                &ws_plan.id,
                "document",
                &shared_doc.summary.id,
                &viewer_id,
                &CreateCommentInput {
                    parent_comment_id: None,
                    body: "뷰어 비공개 문서 댓글 시도".to_string(),
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "permanent regression oracle for DEF-31 resource-linked assignee ownership and workspace isolation"
    )]
    fn def31_resource_linked_assignee_ownership_and_workspace_isolation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use xplanner_domain::{
            CreateEntityLinkInput, CreateInviteItem, CreateInvitesInput, CreateResourceInput,
            CreateWorkspaceInput, DomainCommand, GlobalQueryParams, MutationBatch,
            PutEntityAssigneesInput,
        };

        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("xplanner.db");
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = db_path;
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;

        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;

        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner-def31@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("워크스페이스 A".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_a = owner
            .default_workspace_id
            .clone()
            .ok_or("default workspace missing")?;
        let ws_b = svc
            .create_workspace(
                &owner.user.id,
                &CreateWorkspaceInput {
                    name: "워크스페이스 B".to_string(),
                    description: None,
                    icon: None,
                    color: None,
                    image_url: None,
                    template: None,
                },
                None,
            )?
            .id;

        let contrib = svc.signup(SignupInput {
            email: "contrib-def31@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "기여자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let peer = svc.signup(SignupInput {
            email: "peer-def31@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "동료".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;

        let plan_a = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_a.clone(),
                name: "실행 검증 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-05".to_string(),
                status_date: "2026-12-17".to_string(),
            },
        )?;
        let inv_a = svc.create_invites_batch(
            &owner.user.id,
            &ws_a,
            &CreateInvitesInput {
                invites: vec![
                    CreateInviteItem {
                        email: "contrib-def31@corp.kr".to_string(),
                        plan_id: Some(plan_a.id.clone()),
                        role: "contributor".to_string(),
                        member_type: Some("member".to_string()),
                        cap_cost_view: false,
                        cap_share_create: false,
                        cap_export: false,
                        cap_baseline_manage: false,
                        expires_in_days: Some(7),
                    },
                    CreateInviteItem {
                        email: "peer-def31@corp.kr".to_string(),
                        plan_id: Some(plan_a.id.clone()),
                        role: "contributor".to_string(),
                        member_type: Some("member".to_string()),
                        cap_cost_view: false,
                        cap_share_create: false,
                        cap_export: false,
                        cap_baseline_manage: false,
                        expires_in_days: Some(7),
                    },
                ],
            },
            None,
        )?;
        svc.accept_invite_token(&contrib.user.id, &inv_a[0].token, None)?;
        svc.accept_invite_token(&peer.user.id, &inv_a[1].token, None)?;

        let inv_b = svc.create_invites_batch(
            &owner.user.id,
            &ws_b,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "contrib-def31@corp.kr".to_string(),
                    plan_id: None,
                    role: "viewer".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: false,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&contrib.user.id, &inv_b[0].token, None)?;

        let contrib_res_a = svc.create_resource(
            &owner.user.id,
            &ws_a,
            &CreateResourceInput {
                id: None,
                display_name: "기여자 리소스 A".to_string(),
                team_id: None,
                linked_user_id: Some(contrib.user.id.clone()),
                email: Some("contrib-def31@corp.kr".to_string()),
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        let peer_res_a = svc.create_resource(
            &owner.user.id,
            &ws_a,
            &CreateResourceInput {
                id: None,
                display_name: "동료 리소스 A".to_string(),
                team_id: None,
                linked_user_id: Some(peer.user.id.clone()),
                email: Some("peer-def31@corp.kr".to_string()),
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        let contrib_res_b = svc.create_resource(
            &owner.user.id,
            &ws_b,
            &CreateResourceInput {
                id: None,
                display_name: "기여자 타 워크스페이스 리소스 B".to_string(),
                team_id: None,
                linked_user_id: Some(contrib.user.id.clone()),
                email: Some("contrib-def31@corp.kr".to_string()),
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;

        let mk_task = |title: &str, rank: &str| -> Result<ExecutionTaskRecord, ServiceError> {
            svc.create_execution_task(
                &plan_a.id,
                &owner.user.id,
                &CreateExecutionTaskInput {
                    title: title.to_string(),
                    status: Some("notStarted".to_string()),
                    priority: None,
                    bucket_id: None,
                    rank: rank.to_string(),
                    start_date: None,
                    due_date: None,
                    notes: None,
                },
            )
        };
        let assigned_task = mk_task("리소스 연결 담당 작업", "a0")?;
        let unassigned_task = mk_task("미배정 작업", "a1")?;
        let peer_task = mk_task("동료 리소스 담당 작업", "a2")?;
        let cross_ws_task = mk_task("타 워크스페이스 리소스 배정 작업", "a3")?;

        svc.put_entity_assignees(
            &plan_a.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: assigned_task.id.clone(),
                assignees: vec![contrib_res_a.id.clone()],
            },
        )?;
        svc.put_entity_assignees(
            &plan_a.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: peer_task.id.clone(),
                assignees: vec![peer_res_a.id.clone()],
            },
        )?;
        svc.put_entity_assignees(
            &plan_a.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: cross_ws_task.id.clone(),
                assignees: vec![contrib_res_b.id.clone()],
            },
        )?;

        // 1. Contributor CAN patch their resource-linked execution task and manage its QA gate
        let patched = svc.patch_execution_task(
            &plan_a.id,
            &assigned_task.id,
            &contrib.user.id,
            &PatchExecutionTaskInput {
                title: Some("리소스 연결 담당 작업 수정 완료".to_string()),
                status: Some("inProgress".to_string()),
                priority: None,
                bucket_id: None,
                rank: None,
                due_date: None,
                notes: Some("담당자 갱신".to_string()),
            },
        )?;
        assert_eq!(patched.title, "리소스 연결 담당 작업 수정 완료");
        assert_eq!(patched.status, "inProgress");

        let gate = svc.create_gate_tag(
            &plan_a.id,
            &assigned_task.id,
            &contrib.user.id,
            &CreateGateTagInput {
                gate_type: Some("qa".to_string()),
                required_role: None,
                title: "단위 테스트 통과".to_string(),
                rank: "a0".to_string(),
            },
        )?;
        let gate_ready = svc.patch_gate_tag(
            &plan_a.id,
            &gate.id,
            &contrib.user.id,
            &PatchGateTagInput {
                status: "ready".to_string(),
                fail_reason: None,
            },
        )?;
        assert_eq!(gate_ready.status, "ready");
        let gate_passed = svc.patch_gate_tag(
            &plan_a.id,
            &gate.id,
            &contrib.user.id,
            &PatchGateTagInput {
                status: "passed".to_string(),
                fail_reason: None,
            },
        )?;
        assert_eq!(gate_passed.status, "passed");

        // 2. Contributor CAN edit a plan document linked to their resource-assigned execution task
        let linked_doc = svc.create_document(
            &plan_a.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "연결 설계 문서".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("plan".to_string()),
                blocks: Some(json!([{"type": "paragraph", "text": "초안"}])),
                plain_text: Some("초안".to_string()),
                held_at: None,
            },
        )?;
        svc.create_entity_link(
            &plan_a.id,
            &owner.user.id,
            &CreateEntityLinkInput {
                source_type: "document".to_string(),
                source_id: linked_doc.summary.id.clone(),
                target_type: "execution_task".to_string(),
                target_id: assigned_task.id.clone(),
                relation_type: Some("relates".to_string()),
                meta: None,
            },
        )?;
        let doc_updated = svc.patch_document(
            &plan_a.id,
            &linked_doc.summary.id,
            &contrib.user.id,
            &PatchDocumentInput {
                title: Some("연결 설계 문서 보완".to_string()),
                visibility: None,
                blocks: None,
                plain_text: Some("본문 갱신".to_string()),
            },
        )?;
        assert_eq!(doc_updated.summary.title, "연결 설계 문서 보완");

        // 3. Contributor CANNOT patch unassigned task, peer's task, or cross-workspace resource task
        for forbidden_task_id in [&unassigned_task.id, &peer_task.id, &cross_ws_task.id] {
            assert!(matches!(
                svc.patch_execution_task(
                    &plan_a.id,
                    forbidden_task_id,
                    &contrib.user.id,
                    &PatchExecutionTaskInput {
                        title: Some("권한 우회 시도".to_string()),
                        status: None,
                        priority: None,
                        bucket_id: None,
                        rank: None,
                        due_date: None,
                        notes: None,
                    },
                ),
                Err(ServiceError::Forbidden(_))
            ));
        }

        // Cross-workspace resource linked to a document must NOT grant Contributor edit access
        let cross_ws_doc = svc.create_document(
            &plan_a.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "타 워크스페이스 연결 문서".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("plan".to_string()),
                blocks: Some(json!([{"type": "paragraph", "text": "원본"}])),
                plain_text: Some("원본".to_string()),
                held_at: None,
            },
        )?;
        svc.create_entity_link(
            &plan_a.id,
            &owner.user.id,
            &CreateEntityLinkInput {
                source_type: "document".to_string(),
                source_id: cross_ws_doc.summary.id.clone(),
                target_type: "execution_task".to_string(),
                target_id: cross_ws_task.id.clone(),
                relation_type: Some("relates".to_string()),
                meta: None,
            },
        )?;
        assert!(matches!(
            svc.patch_document(
                &plan_a.id,
                &cross_ws_doc.summary.id,
                &contrib.user.id,
                &PatchDocumentInput {
                    title: Some("타 워크스페이스 우회 수정".to_string()),
                    visibility: None,
                    blocks: None,
                    plain_text: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // Cross-workspace resource on WBS task must NOT grant Contributor progress patch
        let core = svc.get_plan_core(&plan_a.id, &owner.user.id)?;
        svc.apply_plan_mutations(
            &plan_a.id,
            &owner.user.id,
            &MutationBatch {
                base_seq: core.plan.current_seq,
                client_op_id: Some("op-wbs-create".to_string()),
                tx_id: "tx-wbs-create".to_string(),
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "wbs-cross-ws".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "타 워크스페이스 WBS".to_string(),
                        duration: 3,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskPatch {
                        task_id: "wbs-cross-ws".to_string(),
                        base_row_version: 1,
                        fields: json!({ "assignedResourceId": contrib_res_b.id }),
                    },
                ],
            },
        )?;
        let core2 = svc.get_plan_core(&plan_a.id, &owner.user.id)?;
        let wbs_row_ver = core2
            .tasks
            .iter()
            .find(|t| t.id == "wbs-cross-ws")
            .ok_or("wbs-cross-ws missing")?
            .row_version;
        assert!(matches!(
            svc.apply_plan_mutations(
                &plan_a.id,
                &contrib.user.id,
                &MutationBatch {
                    base_seq: core2.plan.current_seq,
                    client_op_id: Some("op-wbs-contrib".to_string()),
                    tx_id: "tx-wbs-contrib".to_string(),
                    commands: vec![DomainCommand::WbsTaskPatch {
                        task_id: "wbs-cross-ws".to_string(),
                        base_row_version: wbs_row_ver,
                        fields: json!({ "percentComplete": 50.0 }),
                    }],
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // 4. Member profile, member impact, and global tasks reflect ONLY active same-workspace resource
        let profile = svc.get_member_profile(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert_eq!(profile.tasks.len(), 1);
        assert_eq!(profile.tasks[0]["id"], assigned_task.id);

        let impact = svc.get_member_impact(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert_eq!(impact.assigned_tasks_count, 1);

        let global_by_uid = svc.get_global_tasks(
            &owner.user.id,
            &ws_a,
            &GlobalQueryParams {
                assignee: Some(contrib.user.id.clone()),
                ..Default::default()
            },
        )?;
        assert_eq!(global_by_uid.total, 1);
        assert_eq!(global_by_uid.items[0]["id"], assigned_task.id);

        // Assigning BOTH resource_id and direct user_id must not double-count in profile or impact
        svc.put_entity_assignees(
            &plan_a.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: assigned_task.id.clone(),
                assignees: vec![contrib_res_a.id.clone(), contrib.user.id.clone()],
            },
        )?;
        let profile_dedup = svc.get_member_profile(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert_eq!(profile_dedup.tasks.len(), 1);
        let impact_dedup = svc.get_member_impact(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert_eq!(impact_dedup.assigned_tasks_count, 1);

        // Restore resource-only assignment, then soft-delete the linked resource
        svc.put_entity_assignees(
            &plan_a.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: assigned_task.id.clone(),
                assignees: vec![contrib_res_a.id.clone()],
            },
        )?;
        assert!(svc.delete_resource(&owner.user.id, &contrib_res_a.id, None)?);

        // 5. Deleted resource MUST NOT grant Contributor edit permission or appear in profile/impact/global
        assert!(matches!(
            svc.patch_execution_task(
                &plan_a.id,
                &assigned_task.id,
                &contrib.user.id,
                &PatchExecutionTaskInput {
                    title: Some("삭제 리소스 권한 유지 시도".to_string()),
                    status: None,
                    priority: None,
                    bucket_id: None,
                    rank: None,
                    due_date: None,
                    notes: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.patch_gate_tag(
                &plan_a.id,
                &gate.id,
                &contrib.user.id,
                &PatchGateTagInput {
                    status: "failed".to_string(),
                    fail_reason: Some("삭제 리소스 게이트 수정 시도".to_string()),
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.patch_document(
                &plan_a.id,
                &linked_doc.summary.id,
                &contrib.user.id,
                &PatchDocumentInput {
                    title: Some("삭제 리소스 문서 수정 시도".to_string()),
                    visibility: None,
                    blocks: None,
                    plain_text: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        let profile_after = svc.get_member_profile(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert!(profile_after.tasks.is_empty());
        let impact_after = svc.get_member_impact(&owner.user.id, &ws_a, &contrib.user.id)?;
        assert_eq!(impact_after.assigned_tasks_count, 0);
        let global_after = svc.get_global_tasks(
            &owner.user.id,
            &ws_a,
            &GlobalQueryParams {
                assignee: Some(contrib.user.id),
                ..Default::default()
            },
        )?;
        assert_eq!(global_after.total, 0);

        Ok(())
    }
}
