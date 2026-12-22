//! Wave 2 Group 04 서비스 계층:
//! 도메인 DELETE/복원/영구삭제 · 체크리스트/작업전환 · 반복작업 · 링크/담당자/라벨 ·
//! A3.2 Intake->Task · A3.3 RAID 워크플로우 · 문서->작업 · 이해관계자/RACI(Single-A)/인력배정 ·
//! S4 재무 4테이블(`cost.view` 강제) · 주간보고 · 히스토리 & 선택적 Undo.

use chrono::Utc;
use serde_json::Value;
use uuid::Uuid;
use xplanner_domain::{
    redact_s4_financial_json, AcceptIntakeToTaskResult, ChecklistItemRecord, CloseWeeklyInput,
    CommentRecord, CreateChecklistItemInput, CreateCostActualInput, CreateEntityLinkInput,
    CreateResourceAssignmentInput, CreateSolutionInput, CreateStakeholderInput,
    CreateTaskFromRecordInput, CreateWorkFromDocumentInput, DocumentDetail, DocumentEditContext,
    EntityAssigneeRecord, EntityLabelRecord, EntityLinkRecord, ExecutionTaskRecord,
    FinanceAssignmentRateRecord, FinanceCostActualRecord, FinanceSolutionRecord,
    FinanceTaskCostRecord, IntakeItem, PatchChecklistItemInput, PatchCostActualInput,
    PatchIntakeInput, PatchResourceAssignmentInput, PatchSolutionInput, PatchStakeholderInput,
    PlanHistoryQuery, PlanHistoryResponse, PlanRole, PlanSnapshotRecord, PutAssignmentRatesInput,
    PutCostActualsBatchInput, PutEntityAssigneesInput, PutEntityLabelsInput, PutRaciBatchInput,
    PutResourceAssignmentsBatchInput, PutSolutionsBatchInput, PutStakeholdersBatchInput,
    PutTaskCostsInput, PutWeeklyDraftInput, RaciEntryRecord, RaiseIssueInput, RecordItem,
    ResourceAssignmentRecord, StakeholderRecord, SupersedeRecordInput, UndoPlanInput,
    UndoPlanResult, UpsertAssignmentRateInput, UpsertTaskCostInput, WeeklyDraftRecord,
};
use xplanner_storage::StorageError;

use crate::{AppService, ServiceError};

struct NormalizedSolutionEnums {
    category: Option<String>,
    billing_cycle: Option<String>,
    status: Option<String>,
}

fn normalize_solution_enums(
    category: Option<&str>,
    billing_cycle: Option<&str>,
    status: Option<&str>,
) -> Result<NormalizedSolutionEnums, ServiceError> {
    let norm_cat = match category.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cat) => {
            let lower = cat.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "software" | "saas" | "cloud" | "hardware" | "license"
            ) {
                Some(lower)
            } else {
                return Err(ServiceError::invalid_enum(
                    "category",
                    cat,
                    &["software", "saas", "cloud", "hardware", "license"],
                ));
            }
        }
        None => None,
    };
    let norm_cycle = match billing_cycle.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cycle) => {
            let lower = cycle.to_ascii_lowercase();
            match lower.as_str() {
                "once" | "one_time" => Some("once".to_string()),
                "monthly" | "yearly" => Some(lower),
                _ => {
                    return Err(ServiceError::invalid_enum(
                        "billingCycle",
                        cycle,
                        &["once", "monthly", "yearly"],
                    ));
                }
            }
        }
        None => None,
    };
    let norm_status = match status.map(str::trim).filter(|s| !s.is_empty()) {
        Some(st) => {
            let lower = st.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "planned" | "approved" | "contracted" | "paid" | "active" | "terminated"
            ) {
                Some(lower)
            } else {
                return Err(ServiceError::invalid_enum(
                    "status",
                    st,
                    &[
                        "planned",
                        "approved",
                        "contracted",
                        "paid",
                        "active",
                        "terminated",
                    ],
                ));
            }
        }
        None => None,
    };
    Ok(NormalizedSolutionEnums {
        category: norm_cat,
        billing_cycle: norm_cycle,
        status: norm_status,
    })
}

fn normalize_access_role(raw: Option<&str>) -> Result<Option<String>, ServiceError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = val.to_ascii_lowercase();
    if matches!(lower.as_str(), "admin" | "pm" | "pl" | "member" | "viewer") {
        Ok(Some(lower))
    } else {
        Err(ServiceError::invalid_enum(
            "accessRole",
            val,
            &["admin", "pm", "pl", "member", "viewer"],
        ))
    }
}

impl AppService {
    fn require_plan_editor(&self, plan_id: &str, user_id: &str) -> Result<String, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_schedule(&now) {
            return Err(ServiceError::Forbidden(
                "편집 권한(editor 이상)이 없거나 아카이브된 플랜입니다".to_string(),
            ));
        }
        Ok(now)
    }

    fn require_s4_write(&self, plan_id: &str, user_id: &str) -> Result<String, ServiceError> {
        let ctx = self.require_s4_view_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_s4_financials(&now) {
            return Err(ServiceError::Forbidden(
                "S4 민감 재무 수정 권한(admin 이상 및 cost.view)이 필요합니다".to_string(),
            ));
        }
        Ok(now)
    }

    // =========================================================================
    // Domain DELETEs, Restore/Purge, Patch Intake & Patch Comment
    // =========================================================================

    pub fn delete_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some(is_own) = self
            .storage
            .is_execution_task_owned_or_assigned(plan_id, task_id, user_id)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "execution_task={task_id}"
            ))));
        };
        if !ctx.can_edit_execution_task(is_own, &now) {
            return Err(ServiceError::Forbidden(
                "실행 작업 삭제 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_execution_task(plan_id, task_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("execution_task={task_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "execution_task.delete");
        Ok(seq)
    }

    pub fn delete_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_gate_tag(plan_id, gate_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("gate_tag={gate_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "gate_tag.delete");
        Ok(seq)
    }

    pub fn delete_record(
        &self,
        plan_id: &str,
        record_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some((kind, _status, author)) = self.storage.get_record_meta(plan_id, record_id)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "record={record_id}"
            ))));
        };
        let role = ctx.effective_role(&now);
        let allowed = ctx.is_writable_lifecycle()
            && match role {
                Some(r) if r >= PlanRole::Editor => true,
                Some(PlanRole::Contributor) => {
                    !matches!(kind.as_str(), "decision" | "policy")
                        && author.as_deref() == Some(user_id)
                }
                _ => false,
            };
        if !allowed {
            return Err(ServiceError::Forbidden(
                "기록 삭제 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_record(plan_id, record_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("record={record_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "record.delete");
        Ok(seq)
    }

    pub fn patch_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        user_id: &str,
        input: &PatchIntakeInput,
    ) -> Result<IntakeItem, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let item = self
            .storage
            .patch_intake(plan_id, intake_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("intake={intake_id}")))
            })?;
        self.publish_plan_event(plan_id, item.updated_seq, user_id, "intake.update");
        Ok(item)
    }

    pub fn delete_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let author = self.storage.get_intake_author(plan_id, intake_id)?;
        let allowed = ctx.is_writable_lifecycle()
            && match ctx.effective_role(&now) {
                Some(r) if r >= PlanRole::Editor => true,
                Some(PlanRole::Contributor) => author.as_deref() == Some(user_id),
                _ => false,
            };
        if !allowed {
            return Err(ServiceError::Forbidden(
                "요구사항 삭제 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_intake(plan_id, intake_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("intake={intake_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "intake.delete");
        Ok(seq)
    }

    pub fn delete_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some((visibility, author, linked_own)) = self
            .storage
            .get_document_edit_info(plan_id, doc_id, user_id)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "document={doc_id}"
            ))));
        };
        let is_author = author.as_deref() == Some(user_id);
        if !ctx.can_edit_document(
            DocumentEditContext {
                visibility: &visibility,
                is_author,
                linked_to_own_execution_task: linked_own,
            },
            &now,
        ) {
            return Err(ServiceError::Forbidden(
                "문서 삭제 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_document(plan_id, doc_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "document.delete");
        Ok(seq)
    }

    pub fn restore_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<DocumentDetail, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .restore_document(plan_id, doc_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "document.restore");
        self.storage
            .get_document(plan_id, doc_id, user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })
    }

    pub fn purge_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_manage_members(&now) {
            return Err(ServiceError::Forbidden(
                "문서 영구 삭제는 admin 이상 권한이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .purge_document(plan_id, doc_id, user_id, &tx_id, &now)?)
    }

    pub fn patch_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        user_id: &str,
        body: &str,
    ) -> Result<CommentRecord, ServiceError> {
        if body.trim().is_empty() {
            return Err(ServiceError::Validation(
                "댓글 본문을 입력해 주세요".to_string(),
            ));
        }
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let author = self.storage.get_comment_author(plan_id, comment_id)?;
        let allowed = ctx.is_writable_lifecycle()
            && (author.as_deref() == Some(user_id)
                || ctx
                    .effective_role(&now)
                    .is_some_and(|r| r >= PlanRole::Admin));
        if !allowed {
            return Err(ServiceError::Forbidden(
                "본인이 작성한 댓글만 수정할 수 있습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .patch_comment(plan_id, comment_id, body.trim(), user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("comment={comment_id}")))
            })?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "comment.update");
        Ok(rec)
    }

    pub fn delete_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let author = self.storage.get_comment_author(plan_id, comment_id)?;
        let allowed = ctx.is_writable_lifecycle()
            && (author.as_deref() == Some(user_id)
                || ctx
                    .effective_role(&now)
                    .is_some_and(|r| r >= PlanRole::Admin));
        if !allowed {
            return Err(ServiceError::Forbidden(
                "댓글 삭제 권한이 없습니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_comment(plan_id, comment_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("comment={comment_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "comment.delete");
        Ok(seq)
    }

    pub fn delete_plan_snapshot(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_approve_baseline(&now) {
            return Err(ServiceError::Forbidden(
                "스냅샷/기준선 삭제 권한이 없습니다".to_string(),
            ));
        }
        Ok(self.storage.delete_plan_snapshot(plan_id, snapshot_id)?)
    }

    // =========================================================================
    // Checklists, Recurrence & Common Relations
    // =========================================================================

    pub fn list_checklist_items(
        &self,
        plan_id: &str,
        owner_id: Option<&str>,
        user_id: &str,
    ) -> Result<Vec<ChecklistItemRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_checklist_items(plan_id, owner_id)?)
    }

    pub fn create_checklist_item(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateChecklistItemInput,
    ) -> Result<ChecklistItemRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "체크리스트 생성 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        if input.label.trim().is_empty() {
            return Err(ServiceError::Validation(
                "체크리스트 항목 내용을 입력해 주세요".to_string(),
            ));
        }
        let item_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .create_checklist_item(plan_id, &item_id, user_id, &tx_id, input, &now)?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "checklist.create");
        Ok(rec)
    }

    pub fn patch_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        user_id: &str,
        input: &PatchChecklistItemInput,
    ) -> Result<ChecklistItemRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "체크리스트 수정 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .patch_checklist_item(plan_id, item_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("checklist={item_id}")))
            })?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "checklist.update");
        Ok(rec)
    }

    pub fn delete_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        user_id: &str,
    ) -> Result<i64, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "체크리스트 삭제 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let seq = self
            .storage
            .delete_checklist_item(plan_id, item_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("checklist={item_id}")))
            })?;
        self.publish_plan_event(plan_id, seq, user_id, "checklist.delete");
        Ok(seq)
    }

    pub fn convert_checklist_to_task(
        &self,
        plan_id: &str,
        item_id: &str,
        user_id: &str,
    ) -> Result<ExecutionTaskRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "실행 작업 전환 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let new_task_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let task = self
            .storage
            .convert_checklist_to_task(plan_id, item_id, &new_task_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("checklist={item_id}")))
            })?;
        self.publish_plan_event(plan_id, task.updated_seq, user_id, "checklist.convert");
        Ok(task)
    }

    pub fn spawn_execution_task_recurrence(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<ExecutionTaskRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "반복 작업 생성 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let new_task_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let task = self
            .storage
            .spawn_execution_task_recurrence(plan_id, task_id, &new_task_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("execution_task={task_id}")))
            })?;
        self.publish_plan_event(plan_id, task.updated_seq, user_id, "execution_task.spawn");
        Ok(task)
    }

    pub fn list_entity_links(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<EntityLinkRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_entity_links(plan_id)?)
    }

    pub fn create_entity_link(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateEntityLinkInput,
    ) -> Result<EntityLinkRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "엔티티 링크 생성 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let link_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .create_entity_link(plan_id, &link_id, user_id, &tx_id, input, &now)?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "entity_link.create");
        Ok(rec)
    }

    pub fn delete_entity_link(
        &self,
        plan_id: &str,
        link_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "엔티티 링크 삭제 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_entity_link(plan_id, link_id, user_id, &tx_id, &now)?)
    }

    pub fn list_entity_assignees(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        user_id: &str,
    ) -> Result<Vec<EntityAssigneeRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self
            .storage
            .list_entity_assignees(plan_id, entity_type, entity_id)?)
    }

    pub fn put_entity_assignees(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutEntityAssigneesInput,
    ) -> Result<Vec<EntityAssigneeRecord>, ServiceError> {
        if !matches!(input.entity_type.as_str(), "execution_task" | "record") {
            return Err(ServiceError::invalid_enum(
                "entityType",
                &input.entity_type,
                &["execution_task", "record"],
            ));
        }
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "담당자 배정 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let mut normalized = input.clone();
        if let Ok(resolved) =
            self.resolve_plan_key(plan_id, user_id, &input.entity_id, Some(&input.entity_type))
        {
            normalized.entity_id = resolved.entity_id;
        }
        let tx_id = Uuid::now_v7().to_string();
        let before_users = self.assignee_user_ids_best_effort(
            plan_id,
            &normalized.entity_type,
            &normalized.entity_id,
        );
        let saved =
            self.storage
                .put_entity_assignees(plan_id, user_id, &tx_id, &normalized, &now)?;
        self.notify_assignees_added(
            &ctx.workspace_id,
            plan_id,
            user_id,
            &normalized.entity_type,
            &normalized.entity_id,
            &before_users,
            &now,
        );
        Ok(saved)
    }

    pub fn list_entity_labels(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
        user_id: &str,
    ) -> Result<Vec<EntityLabelRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self
            .storage
            .list_entity_labels(plan_id, entity_type, entity_id)?)
    }

    pub fn put_entity_labels(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutEntityLabelsInput,
    ) -> Result<Vec<EntityLabelRecord>, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_create_execution_task(&now) {
            return Err(ServiceError::Forbidden(
                "라벨 설정 권한(contributor+)이 필요합니다".to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .put_entity_labels(plan_id, user_id, &tx_id, input, &now)?)
    }

    // =========================================================================
    // Atomic Cross-Domain Workflows (A3.2 / A3.3 / Document->Work)
    // =========================================================================

    pub fn accept_intake_to_task(
        &self,
        plan_id: &str,
        intake_id: &str,
        user_id: &str,
    ) -> Result<AcceptIntakeToTaskResult, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let res = self
            .storage
            .accept_intake_to_task(plan_id, intake_id, user_id, &tx_id, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("intake={intake_id}")))
            })?;
        self.publish_plan_event(plan_id, res.task.updated_seq, user_id, "intake.accept");
        Ok(res)
    }

    pub fn raise_issue_from_risk(
        &self,
        plan_id: &str,
        risk_id: &str,
        user_id: &str,
        input: &RaiseIssueInput,
    ) -> Result<RecordItem, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .raise_issue_from_risk(plan_id, risk_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("record={risk_id}")))
            })?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "record.raise_issue");
        Ok(rec)
    }

    pub fn supersede_record(
        &self,
        plan_id: &str,
        record_id: &str,
        user_id: &str,
        input: &SupersedeRecordInput,
    ) -> Result<RecordItem, ServiceError> {
        if input.title.trim().is_empty() {
            return Err(ServiceError::Validation(
                "대체 기록 제목을 입력해 주세요".to_string(),
            ));
        }
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some((kind, _, _)) = self.storage.get_record_meta(plan_id, record_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "record={record_id}"
            ))));
        };
        if !ctx.can_create_record(&kind, "accepted", &now) {
            return Err(ServiceError::Forbidden(
                "의사결정/정책 확정 대체(supersede -> accepted) 권한(admin 이상)이 필요합니다"
                    .to_string(),
            ));
        }
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .supersede_record(plan_id, record_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("record={record_id}")))
            })?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "record.supersede");
        Ok(rec)
    }

    pub fn create_task_from_record(
        &self,
        plan_id: &str,
        record_id: &str,
        user_id: &str,
        input: &CreateTaskFromRecordInput,
    ) -> Result<ExecutionTaskRecord, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let task = self
            .storage
            .create_task_from_record(plan_id, record_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("record={record_id}")))
            })?;
        self.publish_plan_event(plan_id, task.updated_seq, user_id, "record.create_task");
        Ok(task)
    }

    pub fn create_work_from_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
        input: &CreateWorkFromDocumentInput,
    ) -> Result<Value, ServiceError> {
        if input.title.trim().is_empty() {
            return Err(ServiceError::Validation(
                "생성할 작업 제목을 입력해 주세요".to_string(),
            ));
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let val = self
            .storage
            .create_work_from_document(plan_id, doc_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("document={doc_id}")))
            })?;
        Ok(val)
    }

    // =========================================================================
    // Governance: Stakeholders, RACI (Single-A), Resource Assignments
    // =========================================================================

    pub fn list_stakeholders(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<StakeholderRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_stakeholders(plan_id)?)
    }

    pub fn create_stakeholder(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateStakeholderInput,
    ) -> Result<StakeholderRecord, ServiceError> {
        if input.name.trim().is_empty() {
            return Err(ServiceError::Validation(
                "이해관계자 이름을 입력해 주세요".to_string(),
            ));
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let id = input
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .create_stakeholder(plan_id, &id, user_id, &tx_id, input, &now)?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "stakeholder.create");
        Ok(rec)
    }

    pub fn patch_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        user_id: &str,
        input: &PatchStakeholderInput,
    ) -> Result<StakeholderRecord, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .patch_stakeholder(plan_id, stk_id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("stakeholder={stk_id}")))
            })?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "stakeholder.update");
        Ok(rec)
    }

    pub fn delete_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_stakeholder(plan_id, stk_id, user_id, &tx_id, &now)?)
    }

    pub fn list_raci_entries(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<RaciEntryRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_raci_entries(plan_id)?)
    }

    pub fn put_raci_entries(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutRaciBatchInput,
    ) -> Result<Vec<RaciEntryRecord>, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .put_raci_entries(plan_id, user_id, &tx_id, input, &now)?)
    }

    pub fn delete_raci_entry(
        &self,
        plan_id: &str,
        entry_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_raci_entry(plan_id, entry_id, user_id, &tx_id, &now)?)
    }

    pub fn list_resource_assignments(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, user_id)?;
        Ok(self.storage.list_resource_assignments(plan_id)?)
    }

    pub fn create_resource_assignment(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateResourceAssignmentInput,
    ) -> Result<ResourceAssignmentRecord, ServiceError> {
        let mut normalized = input.clone();
        if input.access_role.is_some() {
            normalized.access_role = normalize_access_role(input.access_role.as_deref())?;
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let id = normalized
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let tx_id = Uuid::now_v7().to_string();
        let rec = self.storage.create_resource_assignment(
            plan_id,
            &id,
            user_id,
            &tx_id,
            &normalized,
            &now,
        )?;
        self.publish_plan_event(
            plan_id,
            rec.updated_seq,
            user_id,
            "resource_assignment.create",
        );
        Ok(rec)
    }

    pub fn patch_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        user_id: &str,
        input: &PatchResourceAssignmentInput,
    ) -> Result<ResourceAssignmentRecord, ServiceError> {
        let mut normalized = input.clone();
        if input.access_role.is_some() {
            normalized.access_role = normalize_access_role(input.access_role.as_deref())?;
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .patch_resource_assignment(plan_id, asg_id, user_id, &tx_id, &normalized, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!(
                    "resource_assignment={asg_id}"
                )))
            })?;
        self.publish_plan_event(
            plan_id,
            rec.updated_seq,
            user_id,
            "resource_assignment.update",
        );
        Ok(rec)
    }

    pub fn delete_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_resource_assignment(plan_id, asg_id, user_id, &tx_id, &now)?)
    }

    // =========================================================================
    // S4 Remaining 4 Plan Tables (`cost.view` STRICTLY enforced on READ & WRITE)
    // =========================================================================

    pub fn list_cost_actuals(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, ServiceError> {
        let _ctx = self.require_s4_view_access(plan_id, user_id)?;
        Ok(self.storage.list_cost_actuals(plan_id)?)
    }

    pub fn create_cost_actual(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateCostActualInput,
    ) -> Result<FinanceCostActualRecord, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let id = input
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .create_cost_actual(plan_id, &id, user_id, &tx_id, input, &now)?)
    }

    pub fn patch_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        user_id: &str,
        input: &PatchCostActualInput,
    ) -> Result<FinanceCostActualRecord, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        self.storage
            .patch_cost_actual(plan_id, id, user_id, &tx_id, input, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("cost_actual={id}")))
            })
    }

    pub fn delete_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_cost_actual(plan_id, id, user_id, &tx_id, &now)?)
    }

    pub fn list_task_costs(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<FinanceTaskCostRecord>, ServiceError> {
        let _ctx = self.require_s4_view_access(plan_id, user_id)?;
        Ok(self.storage.list_task_costs(plan_id)?)
    }

    pub fn upsert_task_cost(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &UpsertTaskCostInput,
    ) -> Result<FinanceTaskCostRecord, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .upsert_task_cost(plan_id, user_id, &tx_id, input, &now)?)
    }

    pub fn put_task_costs_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutTaskCostsInput,
    ) -> Result<Vec<FinanceTaskCostRecord>, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .put_task_costs_batch(plan_id, user_id, &tx_id, input, &now)?)
    }

    pub fn delete_task_cost(
        &self,
        plan_id: &str,
        wbs_task_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_task_cost(plan_id, wbs_task_id, user_id, &tx_id, &now)?)
    }

    pub fn list_solutions(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<FinanceSolutionRecord>, ServiceError> {
        let _ctx = self.require_s4_view_access(plan_id, user_id)?;
        Ok(self.storage.list_solutions(plan_id)?)
    }

    pub fn create_solution(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CreateSolutionInput,
    ) -> Result<FinanceSolutionRecord, ServiceError> {
        if input.name.trim().is_empty() {
            return Err(ServiceError::validation_detail(
                "name",
                "required",
                None,
                "Solution name must not be empty",
            ));
        }
        let norm = normalize_solution_enums(
            input.category.as_deref(),
            input.billing_cycle.as_deref(),
            input.status.as_deref(),
        )?;
        let mut normalized = input.clone();
        if norm.category.is_some() {
            normalized.category = norm.category;
        }
        if norm.billing_cycle.is_some() {
            normalized.billing_cycle = norm.billing_cycle;
        }
        if norm.status.is_some() {
            normalized.status = norm.status;
        }
        let now = self.require_s4_write(plan_id, user_id)?;
        let id = normalized
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .create_solution(plan_id, &id, user_id, &tx_id, &normalized, &now)?)
    }

    pub fn patch_solution(
        &self,
        plan_id: &str,
        id: &str,
        user_id: &str,
        input: &PatchSolutionInput,
    ) -> Result<FinanceSolutionRecord, ServiceError> {
        let norm = normalize_solution_enums(
            input.category.as_deref(),
            input.billing_cycle.as_deref(),
            input.status.as_deref(),
        )?;
        let mut normalized = input.clone();
        if norm.category.is_some() {
            normalized.category = norm.category;
        }
        if norm.billing_cycle.is_some() {
            normalized.billing_cycle = norm.billing_cycle;
        }
        if norm.status.is_some() {
            normalized.status = norm.status;
        }
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        self.storage
            .patch_solution(plan_id, id, user_id, &tx_id, &normalized, &now)?
            .ok_or_else(|| ServiceError::Storage(StorageError::NotFound(format!("solution={id}"))))
    }

    pub fn delete_solution(
        &self,
        plan_id: &str,
        id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_solution(plan_id, id, user_id, &tx_id, &now)?)
    }

    pub fn list_assignment_rates(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, ServiceError> {
        let _ctx = self.require_s4_view_access(plan_id, user_id)?;
        Ok(self.storage.list_assignment_rates(plan_id)?)
    }

    pub fn upsert_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        user_id: &str,
        input: &UpsertAssignmentRateInput,
    ) -> Result<FinanceAssignmentRateRecord, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self.storage.upsert_assignment_rate(
            plan_id,
            assignment_id,
            user_id,
            &tx_id,
            input,
            &now,
        )?)
    }

    pub fn put_assignment_rates_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutAssignmentRatesInput,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .put_assignment_rates_batch(plan_id, user_id, &tx_id, input, &now)?)
    }

    pub fn delete_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        user_id: &str,
    ) -> Result<bool, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        Ok(self
            .storage
            .delete_assignment_rate(plan_id, assignment_id, user_id, &tx_id, &now)?)
    }

    // =========================================================================
    // Weekly Draft / Close / Closed
    // =========================================================================

    pub fn get_weekly_draft(
        &self,
        plan_id: &str,
        status_date: Option<&str>,
        user_id: &str,
    ) -> Result<Option<WeeklyDraftRecord>, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let mut draft = self.storage.get_weekly_draft(plan_id, status_date)?;
        if !ctx.can_view_s4_financials(&now) {
            if let Some(ref mut d) = draft {
                redact_s4_financial_json(&mut d.draft);
            }
        }
        Ok(draft)
    }

    pub fn put_weekly_draft(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutWeeklyDraftInput,
    ) -> Result<WeeklyDraftRecord, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let draft_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let rec = self
            .storage
            .put_weekly_draft(plan_id, &draft_id, user_id, &tx_id, input, &now)?;
        self.publish_plan_event(plan_id, rec.updated_seq, user_id, "weekly.draft.put");
        Ok(rec)
    }

    pub fn close_weekly_draft(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &CloseWeeklyInput,
    ) -> Result<PlanSnapshotRecord, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        if !ctx.can_write_schedule(&now) {
            return Err(ServiceError::Forbidden(
                "주간 보고 마감 권한(editor 이상)이 없거나 아카이브된 플랜입니다".to_string(),
            ));
        }
        let snap_id = Uuid::now_v7().to_string();
        let tx_id = Uuid::now_v7().to_string();
        let mut snap = self
            .storage
            .close_weekly_draft(plan_id, &snap_id, user_id, &tx_id, input, &now)?;
        if !ctx.can_view_s4_financials(&now) {
            xplanner_domain::redact_s4_financial_json(&mut snap.payload);
        }
        self.publish_plan_event(plan_id, snap.at_seq, user_id, "weekly.close");
        Ok(snap)
    }

    pub fn put_stakeholders_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutStakeholdersBatchInput,
    ) -> Result<Vec<StakeholderRecord>, ServiceError> {
        for item in &input.stakeholders {
            if item.name.trim().is_empty() {
                return Err(ServiceError::Validation(
                    "이해관계자 이름을 입력해 주세요".to_string(),
                ));
            }
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let out = self.storage.put_stakeholders_batch(
            plan_id,
            user_id,
            &tx_id,
            &input.stakeholders,
            &now,
        )?;
        if let Some(first) = out.first() {
            self.publish_plan_event(plan_id, first.updated_seq, user_id, "stakeholders.put");
        }
        Ok(out)
    }

    pub fn put_resource_assignments_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutResourceAssignmentsBatchInput,
    ) -> Result<Vec<ResourceAssignmentRecord>, ServiceError> {
        let mut normalized = input.clone();
        for item in &mut normalized.assignments {
            if item.access_role.is_some() {
                item.access_role = normalize_access_role(item.access_role.as_deref())?;
            }
        }
        let now = self.require_plan_editor(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let out = self.storage.put_resource_assignments_batch(
            plan_id,
            user_id,
            &tx_id,
            &normalized.assignments,
            &now,
        )?;
        if let Some(first) = out.first() {
            self.publish_plan_event(
                plan_id,
                first.updated_seq,
                user_id,
                "resource_assignments.put",
            );
        }
        Ok(out)
    }

    pub fn put_cost_actuals_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutCostActualsBatchInput,
    ) -> Result<Vec<FinanceCostActualRecord>, ServiceError> {
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let out =
            self.storage
                .put_cost_actuals_batch(plan_id, user_id, &tx_id, &input.items, &now)?;
        if let Some(first) = out.first() {
            self.publish_plan_event(
                plan_id,
                first.updated_seq,
                user_id,
                "finance.cost_actuals.put",
            );
        }
        Ok(out)
    }

    pub fn put_solutions_batch(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &PutSolutionsBatchInput,
    ) -> Result<Vec<FinanceSolutionRecord>, ServiceError> {
        let mut normalized = input.clone();
        for item in &mut normalized.items {
            if item.name.trim().is_empty() {
                return Err(ServiceError::validation_detail(
                    "name",
                    "required",
                    None,
                    "Solution name must not be empty",
                ));
            }
            let norm = normalize_solution_enums(
                item.category.as_deref(),
                item.billing_cycle.as_deref(),
                item.status.as_deref(),
            )?;
            if norm.category.is_some() {
                item.category = norm.category;
            }
            if norm.billing_cycle.is_some() {
                item.billing_cycle = norm.billing_cycle;
            }
            if norm.status.is_some() {
                item.status = norm.status;
            }
        }
        let now = self.require_s4_write(plan_id, user_id)?;
        let tx_id = Uuid::now_v7().to_string();
        let out =
            self.storage
                .put_solutions_batch(plan_id, user_id, &tx_id, &normalized.items, &now)?;
        if let Some(first) = out.first() {
            self.publish_plan_event(plan_id, first.updated_seq, user_id, "finance.solutions.put");
        }
        Ok(out)
    }

    pub fn list_weekly_closed(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Vec<PlanSnapshotRecord>, ServiceError> {
        self.list_plan_snapshots(plan_id, user_id, Some("weekly_closed"))
    }

    // =========================================================================
    // Plan History & Selective Undo
    // =========================================================================

    pub fn get_plan_history(
        &self,
        plan_id: &str,
        user_id: &str,
        query: &PlanHistoryQuery,
    ) -> Result<PlanHistoryResponse, ServiceError> {
        let ctx = self.require_plan_access(plan_id, user_id)?;
        let now = Utc::now().to_rfc3339();
        let can_view_s4 = ctx.can_view_s4_financials(&now);
        Ok(self
            .storage
            .query_plan_history(plan_id, can_view_s4, user_id, query)?)
    }

    pub fn undo_plan_transaction(
        &self,
        plan_id: &str,
        user_id: &str,
        input: &UndoPlanInput,
    ) -> Result<UndoPlanResult, ServiceError> {
        let now = self.require_plan_editor(plan_id, user_id)?;
        let undo_tx_id = Uuid::now_v7().to_string();
        let res = self.storage.undo_plan_transaction(
            plan_id,
            user_id,
            input.tx_id.as_deref(),
            &undo_tx_id,
            &now,
        )?;
        self.publish_plan_event(plan_id, res.applied_seq, user_id, "plan.undo");
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xplanner_domain::{
        AttachmentEntityType, CreateCommentInput, CreateDocumentInput, CreateExecutionTaskInput,
        CreateIntakeInput, CreateInviteItem, CreateInvitesInput, CreateRecordInput,
        CreateResourceInput, DomainCommand, DomainError, GlobalQueryParams, MutationBatch,
        PatchWorkspaceInput, PutRaciEntryInput, ReauthInput, Sensitivity, UpsertPlanMemberInput,
    };

    use super::*;
    use crate::{AppConfig, CreatePlanInput, SetupOwnerInput, SignupInput};

    fn test_service() -> Result<(tempfile::TempDir, AppService), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = true;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;
        Ok((dir, svc))
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end Group 04 WBS 16-field, Contributor progress-only, DepUpdate, Undo & WS broadcast test"
    )]
    fn group04_wbs_16_fields_contributor_progress_only_dep_update_and_undo(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "WBS 코어".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;

        let contrib = svc.signup(SignupInput {
            email: "contrib@corp.kr".to_string(),
            password: "contrib-password-123".to_string(),
            display_name: "기여자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "contrib@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "contributor".to_string(),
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
        svc.accept_invite_token(&contrib.user.id, &invs[0].token, None)?;

        let contrib_res = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &CreateResourceInput {
                id: None,
                display_name: "기여자 리소스".to_string(),
                team_id: None,
                linked_user_id: Some(contrib.user.id.clone()),
                email: Some("contrib@corp.kr".to_string()),
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: Some(true),
            },
        )?;

        // 실시간 브로드캐스트 수신 구독
        let mut rx = svc.subscribe_plan_events();

        // 1. WBS 16필드 패치 + WbsDepUpdate + ReleaseAutoConstraints
        svc.apply_plan_mutations(
            &plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-1".to_string()),
                tx_id: "tx-1".to_string(),
                base_seq: 0,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "t1".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "백엔드 구현".to_string(),
                        duration: 5,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskCreate {
                        task_id: "t2".to_string(),
                        parent_id: None,
                        rank: "a1".to_string(),
                        name: "프론트 연동".to_string(),
                        duration: 4,
                        custom_code: None,
                    },
                    DomainCommand::WbsDepAdd {
                        dependency_id: "d1".to_string(),
                        predecessor_id: "t1".to_string(),
                        successor_id: "t2".to_string(),
                        dep_type: "FS".to_string(),
                        lag: 0,
                    },
                ],
            },
        )?;
        let ws_evt = rx.try_recv()?;
        assert_eq!(ws_evt.plan_id, plan.id);
        assert_eq!(ws_evt.seq, 3);

        svc.apply_plan_mutations(
            &plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-16f".to_string()),
                tx_id: "tx-16f".to_string(),
                base_seq: 3,
                commands: vec![
                    DomainCommand::WbsTaskPatch {
                        task_id: "t1".to_string(),
                        base_row_version: 1,
                        fields: json!({
                            "name": "백엔드 코어 구현",
                            "duration": 8,
                            "constraintType": "SNET",
                            "constraintDate": "2026-01-10",
                            "constraintAuto": true,
                            "deadline": "2026-02-01",
                            "percentComplete": 25.0,
                            "progressMethod": "percent",
                            "weight": 2.0,
                            "assignedResourceId": contrib_res.id,
                            "assigneeLabel": "기여자",
                            "plannedMm": 1.5,
                            "deliverable": "API 스펙",
                            "acceptance": "테스트 통과",
                            "note": "메모",
                            "externalRef": "JIRA-101"
                        }),
                    },
                    DomainCommand::WbsDepUpdate {
                        dependency_id: "d1".to_string(),
                        dep_type: "SS".to_string(),
                        lag: 2,
                    },
                ],
            },
        )?;
        let core = svc.get_plan_core(&plan.id, &owner.user.id)?;
        let t1 = core
            .tasks
            .iter()
            .find(|t| t.id == "t1")
            .ok_or("t1 missing")?;
        assert_eq!(t1.name, "백엔드 코어 구현");
        assert_eq!(t1.external_ref.as_deref(), Some("JIRA-101"));
        assert_eq!(t1.constraint_auto, Some(true));
        assert_eq!(core.dependencies[0].dep_type, "SS");
        assert_eq!(core.dependencies[0].lag, 2);

        // ReleaseAutoConstraints 동작 검증
        svc.apply_plan_mutations(
            &plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-rel".to_string()),
                tx_id: "tx-rel".to_string(),
                base_seq: 5,
                commands: vec![DomainCommand::ReleaseAutoConstraints { task_ids: None }],
            },
        )?;
        let core_rel = svc.get_plan_core(&plan.id, &owner.user.id)?;
        let t1_rel = core_rel
            .tasks
            .iter()
            .find(|t| t.id == "t1")
            .ok_or("t1 missing")?;
        assert_eq!(t1_rel.constraint_type, None);
        assert_eq!(t1_rel.constraint_auto, Some(false));

        // 2. Contributor 진척률 전용 패치 허용 + 타 필드/미배정 작업 차단
        let ok_contrib = svc.apply_plan_mutations(
            &plan.id,
            &contrib.user.id,
            &MutationBatch {
                client_op_id: Some("op-c-ok".to_string()),
                tx_id: "tx-c-ok".to_string(),
                base_seq: 6,
                commands: vec![DomainCommand::WbsTaskPatch {
                    task_id: "t1".to_string(),
                    base_row_version: 3,
                    fields: json!({ "percentComplete": 80.0 }),
                }],
            },
        )?;
        assert_eq!(ok_contrib.applied_ops, 1);

        // 이름 변경 시도 -> 403
        assert!(matches!(
            svc.apply_plan_mutations(
                &plan.id,
                &contrib.user.id,
                &MutationBatch {
                    client_op_id: Some("op-c-bad-field".to_string()),
                    tx_id: "tx-c-bad-field".to_string(),
                    base_seq: 7,
                    commands: vec![DomainCommand::WbsTaskPatch {
                        task_id: "t1".to_string(),
                        base_row_version: 4,
                        fields: json!({ "name": "불법 변경" }),
                    }],
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        // 미배정 작업(t2) 진척률 변경 시도 -> 403
        assert!(matches!(
            svc.apply_plan_mutations(
                &plan.id,
                &contrib.user.id,
                &MutationBatch {
                    client_op_id: Some("op-c-bad-task".to_string()),
                    tx_id: "tx-c-bad-task".to_string(),
                    base_seq: 7,
                    commands: vec![DomainCommand::WbsTaskPatch {
                        task_id: "t2".to_string(),
                        base_row_version: 1,
                        fields: json!({ "percentComplete": 50.0 }),
                    }],
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // 3. Compensating Undo 검증 (tx-c-ok 되돌리면 80% -> 25% 복원!)
        let undo_res = svc.undo_plan_transaction(
            &plan.id,
            &owner.user.id,
            &UndoPlanInput {
                tx_id: Some("tx-c-ok".to_string()),
                client_op_id: None,
            },
        )?;
        assert_eq!(undo_res.reverted_ops, 1);
        let core_after_undo = svc.get_plan_core(&plan.id, &owner.user.id)?;
        let t1_undone = core_after_undo
            .tasks
            .iter()
            .find(|t| t.id == "t1")
            .ok_or("t1 missing")?;
        assert!((t1_undone.percent_complete - 25.0).abs() < 0.01);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end Group 04 A3.2, A3.3, RACI Single-A, S4 4 tables, Weekly, and /changes test"
    )]
    fn group04_a32_intake_a33_raid_raci_single_a_s4_tables_weekly_and_changes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "도메인 통합".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;

        // S4 권한 없는 일반 editor 추가
        let editor = svc.signup(SignupInput {
            email: "editor@corp.kr".to_string(),
            password: "editor-password-123".to_string(),
            display_name: "편집자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "editor@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "editor".to_string(),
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
        svc.accept_invite_token(&editor.user.id, &invs[0].token, None)?;
        svc.upsert_plan_member(
            &owner.user.id,
            &plan.id,
            &editor.user.id,
            &UpsertPlanMemberInput {
                role: Some("editor".to_string()),
                cap_cost_view: Some(false),
                ..Default::default()
            },
            None,
        )?;

        // 1. A3.2 Intake -> Task (외부 client 출처 -> qa + uat 게이트 2개 + 수락 기준 체크리스트 2개 원자 생성)
        let intake = svc.create_intake(
            &plan.id,
            &owner.user.id,
            &CreateIntakeInput {
                title: "고객사 SSO 연동".to_string(),
                description: "SAML 2.0 지원".to_string().into(),
                source: Some("client".to_string()),
                intake_type: Some("newScope".to_string()),
                priority: Some("high".to_string()),
                requester: Some("고객 PM".to_string()),
                target_wbs_task_id: None,
                gate_tag_type: None,
                acceptance_criteria: Some(vec![
                    "IdP 메타 검증".to_string(),
                    "로그아웃 검증".to_string(),
                ]),
            },
        )?;
        let accepted = svc.accept_intake_to_task(&plan.id, &intake.id, &owner.user.id)?;
        assert_eq!(accepted.intake.status, "accepted");
        assert_eq!(accepted.task.gates.len(), 2);
        assert_eq!(accepted.checklist_count, 2);
        assert_eq!(accepted.link.relation_type, "intake_source");

        // 2. A3.3 RAID: Risk -> Issue 격상 & Decision Supersede
        let risk = svc.create_record(
            &plan.id,
            &owner.user.id,
            &CreateRecordInput {
                kind: "risk".to_string(),
                title: "외부 API 지연".to_string(),
                status: "identified".to_string(),
                severity: Some("high".to_string()),
                probability: Some(4),
                impact_score: Some(5),
                due_date: None,
                sections: None,
            },
        )?;
        let raised = svc.raise_issue_from_risk(
            &plan.id,
            &risk.id,
            &owner.user.id,
            &RaiseIssueInput::default(),
        )?;
        assert_eq!(raised.kind, "issue");
        assert_eq!(raised.status, "open");

        let dec1 = svc.create_record(
            &plan.id,
            &owner.user.id,
            &CreateRecordInput {
                kind: "decision".to_string(),
                title: "v1 아키텍처".to_string(),
                status: "accepted".to_string(),
                severity: None,
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        let dec2 = svc.supersede_record(
            &plan.id,
            &dec1.id,
            &owner.user.id,
            &SupersedeRecordInput {
                title: "v2 Rust 아키텍처".to_string(),
                sections: None,
                due_date: None,
            },
        )?;
        assert_eq!(dec2.status, "accepted");
        let all_recs = svc.list_records(&plan.id, &owner.user.id)?;
        let old_dec = all_recs
            .iter()
            .find(|r| r.id == dec1.id)
            .ok_or("dec1 missing")?;
        assert_eq!(old_dec.status, "superseded");

        // 3. RACI Single-A 불변식 강제
        svc.apply_plan_mutations(
            &plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-wbs-raci".to_string()),
                tx_id: "tx-wbs-raci".to_string(),
                base_seq: 0,
                commands: vec![DomainCommand::WbsTaskCreate {
                    task_id: "wt_raci".to_string(),
                    parent_id: None,
                    rank: "a0".to_string(),
                    name: "거버넌스 작업".to_string(),
                    duration: 3,
                    custom_code: None,
                }],
            },
        )?;
        let s1 = svc.create_stakeholder(
            &plan.id,
            &owner.user.id,
            &CreateStakeholderInput {
                id: None,
                name: "스폰서 A".to_string(),
                org: "임원실".to_string(),
                role: "Sponsor".to_string(),
                interest: Some("high".to_string()),
                influence: Some("high".to_string()),
                email: None,
                memo: None,
            },
        )?;
        let s2 = svc.create_stakeholder(
            &plan.id,
            &owner.user.id,
            &CreateStakeholderInput {
                id: None,
                name: "팀장 B".to_string(),
                org: "개발팀".to_string(),
                role: "Lead".to_string(),
                interest: None,
                influence: None,
                email: None,
                memo: None,
            },
        )?;
        svc.put_raci_entries(
            &plan.id,
            &owner.user.id,
            &PutRaciBatchInput {
                entries: vec![PutRaciEntryInput {
                    id: None,
                    stakeholder_id: s1.id.clone(),
                    wbs_task_id: "wt_raci".to_string(),
                    letter: "A".to_string(),
                }],
            },
        )?;
        // 동일 작업에 두 번째 'A' 지정 시도 -> Single-A 검증 차단!
        assert!(svc
            .put_raci_entries(
                &plan.id,
                &owner.user.id,
                &PutRaciBatchInput {
                    entries: vec![PutRaciEntryInput {
                        id: None,
                        stakeholder_id: s2.id,
                        wbs_task_id: "wt_raci".to_string(),
                        letter: "A".to_string(),
                    }],
                },
            )
            .is_err());

        // 4. S4 재무 4테이블 cost.view 격리 + /changes & /history 무누출
        svc.create_cost_actual(
            &plan.id,
            &owner.user.id,
            &CreateCostActualInput {
                id: None,
                wbs_task_id: Some("wt_raci".to_string()),
                period_start: "2026-01-01".to_string(),
                period_end: "2026-01-31".to_string(),
                amount: 15_000_000,
                note: Some("1월 정산".to_string()),
            },
        )?;
        svc.upsert_task_cost(
            &plan.id,
            &owner.user.id,
            &UpsertTaskCostInput {
                wbs_task_id: "wt_raci".to_string(),
                actual_cost: 9_000_000,
            },
        )?;
        svc.create_solution(
            &plan.id,
            &owner.user.id,
            &CreateSolutionInput {
                id: None,
                name: "Cloud DB".to_string(),
                category: Some("cloud".to_string()),
                vendor: "AWS".to_string(),
                billing_cycle: Some("monthly".to_string()),
                unit_cost: 1_000_000,
                quantity: Some(6.0),
                total_cost: None,
                start_date: None,
                end_date: None,
                assigned_resource_id: None,
                status: None,
                notes: None,
            },
        )?;

        // non-cost.view editor는 모든 S4 테이블 조회/쓰기 403 차단!
        assert!(matches!(
            svc.list_cost_actuals(&plan.id, &editor.user.id),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.list_task_costs(&plan.id, &editor.user.id),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.list_solutions(&plan.id, &editor.user.id),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.list_assignment_rates(&plan.id, &editor.user.id),
            Err(ServiceError::Forbidden(_))
        ));

        // /changes & /history에서 non-cost.view editor에게 S4 OpLog 완전 격리 + 일반 도메인 변경 정상 수신
        let editor_changes = svc.get_plan_changes(&plan.id, &editor.user.id, 0)?;
        assert!(editor_changes
            .op_logs
            .iter()
            .all(|op| op.sensitivity != Sensitivity::S4Financial));
        assert!(!editor_changes.execution_tasks.is_empty());
        assert!(!editor_changes.records.is_empty());
        assert!(!editor_changes.intakes.is_empty());

        let editor_hist =
            svc.get_plan_history(&plan.id, &editor.user.id, &PlanHistoryQuery::default())?;
        assert!(editor_hist
            .items
            .iter()
            .all(|op| op.sensitivity != Sensitivity::S4Financial));

        // 5. Weekly Draft -> Close (v1 불변 스냅샷 생성 + 초안 정리)
        svc.put_weekly_draft(
            &plan.id,
            &owner.user.id,
            &PutWeeklyDraftInput {
                status_date: "2026-01-09".to_string(),
                draft: json!({ "summary": "1주차 정상", "totalBudget": 999_999_999 }),
            },
        )?;
        let closed = svc.close_weekly_draft(
            &plan.id,
            &owner.user.id,
            &CloseWeeklyInput {
                status_date: "2026-01-09".to_string(),
                note: Some("1차 마감".to_string()),
                payload: None,
            },
        )?;
        assert_eq!(closed.kind, "weekly_closed");
        assert_eq!(closed.version, 1);
        assert!(svc
            .get_weekly_draft(&plan.id, Some("2026-01-09"), &owner.user.id)?
            .is_none());
        // non-cost.view editor가 마감 주간보고 열람 시 S4 키 자동 제거됨
        let closed_for_editor = svc.list_weekly_closed(&plan.id, &editor.user.id)?;
        assert_eq!(closed_for_editor.len(), 1);
        assert!(!serde_json::to_string(&closed_for_editor[0].payload)?.contains("999999999"));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "comprehensive security regression test covering verifier-rust #43 findings #4, #6, #7"
    )]
    fn verifier_rust_audit_s4_private_doc_t3_raid_intake_and_assignee_invariants(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "보안 검증".to_string(),
                visibility: Some("private".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;
        assert_eq!(plan.visibility, "private");

        // cost.view=true이지만 admin이 아닌 editor 초대
        let cost_editor = svc.signup(SignupInput {
            email: "cost-ed@corp.kr".to_string(),
            password: "editor-password-123".to_string(),
            display_name: "원가열람편집자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let plain_editor = svc.signup(SignupInput {
            email: "plain-ed@corp.kr".to_string(),
            password: "editor-password-123".to_string(),
            display_name: "일반편집자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs1 = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "cost-ed@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "editor".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: true,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&cost_editor.user.id, &invs1[0].token, None)?;
        let invs2 = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "plain-ed@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "editor".to_string(),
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
        svc.accept_invite_token(&plain_editor.user.id, &invs2[0].token, None)?;

        // Finding #4a: cost.view=true editor는 S4 읽기 가능, 그러나 admin+ 전용 쓰기 차단!
        assert!(svc
            .list_cost_actuals(&plan.id, &cost_editor.user.id)
            .is_ok());
        assert!(matches!(
            svc.create_cost_actual(
                &plan.id,
                &cost_editor.user.id,
                &CreateCostActualInput {
                    id: None,
                    wbs_task_id: None,
                    period_start: "2026-01-01".to_string(),
                    period_end: "2026-01-31".to_string(),
                    amount: 100_000,
                    note: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.put_solutions_batch(
                &plan.id,
                &cost_editor.user.id,
                &PutSolutionsBatchInput { items: vec![] },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // Finding #4b: non-cost.view editor가 close_weekly_draft 호출 시 반환 스냅샷에서 S4 키 제거
        svc.put_weekly_draft(
            &plan.id,
            &owner.user.id,
            &PutWeeklyDraftInput {
                status_date: "2026-01-16".to_string(),
                draft: json!({ "summary": "2주차", "totalBudget": 888_000_000, "solutions": [{"unitCost": 1}] }),
            },
        )?;
        let closed_by_plain = svc.close_weekly_draft(
            &plan.id,
            &plain_editor.user.id,
            &CloseWeeklyInput {
                status_date: "2026-01-16".to_string(),
                note: None,
                payload: None,
            },
        )?;
        let closed_str = serde_json::to_string(&closed_by_plain.payload)?;
        assert!(!closed_str.contains("888000000") && !closed_str.contains("solutions"));

        // Finding #6: 타인 비공개 문서 첨부/댓글/복원/영구삭제/작업파생 전면 차단 + /changes 은닉
        let priv_doc = svc.create_document(
            &plan.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "대표 비밀 메모".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("private".to_string()),
                held_at: None,
                blocks: Some(json!([])),
                plain_text: Some("비밀 내용".to_string()),
            },
        )?;
        let att = svc.upload_plan_attachment(
            &owner.user.id,
            crate::UploadAttachmentInput {
                plan_id: plan.id.clone(),
                entity_type: AttachmentEntityType::Document,
                entity_id: priv_doc.summary.id.clone(),
                original_name: "secret.txt".to_string(),
                mime_type: "text/plain".to_string(),
                uploaded_by: Some(owner.user.id.clone()),
                updated_seq: 0,
            },
            b"top secret",
        )?;
        let priv_cmt = svc.create_comment(
            &plan.id,
            "document",
            &priv_doc.summary.id,
            &owner.user.id,
            &CreateCommentInput {
                parent_comment_id: None,
                body: "비밀 댓글".to_string(),
            },
        )?;

        assert!(svc
            .list_plan_attachments(&plan.id, &plain_editor.user.id)?
            .is_empty());
        assert!(svc
            .get_plan_attachment_meta(&plan.id, &att.id, &plain_editor.user.id)
            .is_err());
        assert!(svc
            .delete_plan_attachment(&plan.id, &att.id, &plain_editor.user.id)
            .is_err());
        let ed_changes = svc.get_plan_changes(&plan.id, &plain_editor.user.id, 0)?;
        assert!(ed_changes.attachments.is_empty());
        assert!(ed_changes.comments.is_empty());
        assert!(matches!(
            svc.create_work_from_document(
                &plan.id,
                &priv_doc.summary.id,
                &plain_editor.user.id,
                &CreateWorkFromDocumentInput {
                    work_type: Some("execution_task".to_string()),
                    title: "탈취 시도".to_string(),
                    kind: None,
                    priority: None,
                    due_date: None,
                },
            ),
            Err(ServiceError::Storage(StorageError::Domain(
                DomainError::Forbidden(_)
            )))
        ));
        assert!(matches!(
            svc.delete_comment(&plan.id, &priv_cmt.id, &plain_editor.user.id),
            Err(ServiceError::Forbidden(_)
                | ServiceError::Storage(StorageError::Domain(DomainError::Forbidden(_))))
        ));
        // Soft-delete 후 타인 복원/영구삭제 시도 차단
        svc.delete_document(&plan.id, &priv_doc.summary.id, &owner.user.id)?;
        assert!(matches!(
            svc.restore_document(&plan.id, &priv_doc.summary.id, &plain_editor.user.id),
            Err(ServiceError::Storage(StorageError::Domain(
                DomainError::Forbidden(_)
            )))
        ));

        // Finding #7a: RAID supersede RBAC (editor는 decision -> accepted 직접 대체 불가)
        let dec = svc.create_record(
            &plan.id,
            &owner.user.id,
            &CreateRecordInput {
                kind: "decision".to_string(),
                title: "기존 결정".to_string(),
                status: "accepted".to_string(),
                severity: None,
                probability: None,
                impact_score: None,
                due_date: None,
                sections: None,
            },
        )?;
        assert!(matches!(
            svc.supersede_record(
                &plan.id,
                &dec.id,
                &plain_editor.user.id,
                &SupersedeRecordInput {
                    title: "편집자 무단 확정 대체".to_string(),
                    due_date: None,
                    sections: None,
                },
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // Finding #7b: Intake A3.2 — rejected 상태 요구사항은 작업 전환 불가
        let rejected_intake = svc.create_intake(
            &plan.id,
            &owner.user.id,
            &CreateIntakeInput {
                title: "거절될 요청".to_string(),
                description: None,
                source: Some("client".to_string()),
                intake_type: Some("newScope".to_string()),
                priority: Some("medium".to_string()),
                requester: None,
                target_wbs_task_id: None,
                gate_tag_type: None,
                acceptance_criteria: None,
            },
        )?;
        svc.patch_intake(
            &plan.id,
            &rejected_intake.id,
            &owner.user.id,
            &PatchIntakeInput {
                status: Some("rejected".to_string()),
                ..Default::default()
            },
        )?;
        assert!(matches!(
            svc.accept_intake_to_task(&plan.id, &rejected_intake.id, &owner.user.id),
            Err(ServiceError::Storage(StorageError::Conflict(_)))
        ));

        // Finding #7c: Global /tasks assignee 필터 검증
        let res_a = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &CreateResourceInput {
                id: None,
                display_name: "김담당".to_string(),
                team_id: None,
                linked_user_id: None,
                email: None,
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        let t_a = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "김담당 작업".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        let _t_b = svc.create_execution_task(
            &plan.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "미배정 작업".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a1".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        svc.put_entity_assignees(
            &plan.id,
            &owner.user.id,
            &PutEntityAssigneesInput {
                entity_type: "execution_task".to_string(),
                entity_id: t_a.id,
                assignees: vec![res_a.id.clone()],
            },
        )?;
        let filtered = svc.get_global_tasks(
            &owner.user.id,
            &ws_id,
            &GlobalQueryParams {
                assignee: Some(res_a.id),
                ..Default::default()
            },
        )?;
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.items[0]["title"], "김담당 작업");

        // Finding #7d: T3 Re-auth 강제 (PATCH lifecycle="trashed" 차단, reauthToken 없는 trash 차단, 유효 토큰 허용)
        assert!(matches!(
            svc.patch_workspace(
                &owner.user.id,
                &ws_id,
                &PatchWorkspaceInput {
                    lifecycle: Some("trashed".to_string()),
                    ..Default::default()
                },
                None,
            ),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.transition_workspace_lifecycle(&owner.user.id, &ws_id, "trash", None, None),
            Err(ServiceError::UnauthorizedCode {
                code: "reauth_required",
                ..
            })
        ));
        let reauth = svc.create_reauth_token(
            &owner.user.id,
            &ReauthInput {
                password: "owner-password-123".to_string(),
            },
            None,
        )?;
        let trashed_ws = svc.transition_workspace_lifecycle(
            &owner.user.id,
            &ws_id,
            "trash",
            Some(&reauth.reauth_token),
            None,
        )?;
        assert!(trashed_ws.trashed_at.is_some());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "regression suite locking all 6 e2e-runner-api #49 findings (deadlocks, guest signup, refresh race, date/calendar, selfRateVisible list, duplicate weekly close)"
    )]
    fn e2e_run1_deadlock_guest_refresh_race_dates_self_rate_and_weekly_close(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("본부".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;
        let ws_plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "공개 플랜".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;
        let guest_plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "게스트 초대 플랜".to_string(),
                visibility: Some("private".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;

        // 1. Mutex Deadlock Regression: put_task_costs_batch & put_assignment_rates_batch
        svc.apply_plan_mutations(
            &ws_plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-tc-1".to_string()),
                tx_id: "tx-tc-1".to_string(),
                base_seq: 0,
                commands: vec![DomainCommand::WbsTaskCreate {
                    task_id: "wt_cost".to_string(),
                    parent_id: None,
                    rank: "a0".to_string(),
                    name: "원가 대상".to_string(),
                    duration: 3,
                    custom_code: None,
                }],
            },
        )?;
        let mut tc_map = std::collections::HashMap::new();
        tc_map.insert("wt_cost".to_string(), 420_000);
        let tc_res = svc.put_task_costs_batch(
            &ws_plan.id,
            &owner.user.id,
            &PutTaskCostsInput {
                task_actual_costs: tc_map,
            },
        )?;
        assert_eq!(tc_res.len(), 1);
        assert_eq!(tc_res[0].actual_cost, 420_000);

        let res_owner = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &CreateResourceInput {
                id: None,
                display_name: "대표 리소스".to_string(),
                team_id: None,
                linked_user_id: Some(owner.user.id.clone()),
                email: None,
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        let asg = svc.create_resource_assignment(
            &ws_plan.id,
            &owner.user.id,
            &CreateResourceAssignmentInput {
                id: None,
                resource_id: res_owner.id.clone(),
                project_role: "PM".to_string(),
                access_role: None,
                start_date: "2026-01-01".to_string(),
                end_date: "2026-03-31".to_string(),
                allocation_ratio: Some(1.0),
                planned_mm: Some(3.0),
                monthly_overrides: None,
            },
        )?;
        let mut ar_map = std::collections::HashMap::new();
        ar_map.insert(
            asg.id.clone(),
            UpsertAssignmentRateInput {
                assignment_id: Some(asg.id.clone()),
                monthly_rate: Some(12_000_000),
                daily_rate: Some(600_000),
                billing_rate: None,
            },
        );
        let ar_res = svc.put_assignment_rates_batch(
            &ws_plan.id,
            &owner.user.id,
            &PutAssignmentRatesInput {
                assignment_rates: ar_map,
            },
        )?;
        assert_eq!(ar_res.len(), 1);
        assert_eq!(ar_res[0].monthly_rate, Some(12_000_000));

        // 2. Guest Signup via Invite Token MUST NOT escalate to workspace 'member'/'viewer'
        let guest_invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "newguest@external.io".to_string(),
                    plan_id: Some(guest_plan.id.clone()),
                    role: "viewer".to_string(),
                    member_type: Some("guest".to_string()),
                    cap_cost_view: false,
                    cap_share_create: false,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        let guest = svc.signup(SignupInput {
            email: "newguest@external.io".to_string(),
            password: "guest-password-123".to_string(),
            display_name: "외부게스트".to_string(),
            invite_token: Some(guest_invs[0].token.clone()),
            device_label: None,
            ip_address: None,
        })?;
        let guest_boot = svc.get_workspace_bootstrap(&ws_id, &guest.user.id)?;
        assert_eq!(guest_boot.role, "guest");
        assert!(guest_boot.resources.is_empty());
        assert!(guest_boot.teams.is_empty());
        assert_eq!(guest_boot.plans.len(), 1);
        assert_eq!(guest_boot.plans[0].id, guest_plan.id);
        assert!(
            svc.get_plan_core(&ws_plan.id, &guest.user.id).is_err(),
            "guest signed up via invite MUST NOT read non-invited workspace-visible plan"
        );

        // 3. Concurrent Refresh Token Race: strictly 1 of 5 succeeds
        let refresh_tok = owner.tokens.refresh_token.clone();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
        let mut handles = Vec::new();
        for _ in 0..5 {
            let svc_c = svc.clone();
            let tok_c = refresh_tok.clone();
            let bar_c = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar_c.wait();
                svc_c.refresh_session(&tok_c, None, None).is_ok()
            }));
        }
        let mut successes = 0usize;
        for h in handles {
            if h.join().map_err(|_| "thread panicked")? {
                successes += 1;
            }
        }
        assert_eq!(
            successes, 1,
            "exactly 1 concurrent refresh with the same token may succeed"
        );

        // 4. Date & Calendar WorkingDays Validation
        assert!(matches!(
            svc.patch_plan_meta(
                &owner.user.id,
                &ws_plan.id,
                &xplanner_domain::PatchPlanInput {
                    start_date: Some("2026-02-29".to_string()),
                    ..Default::default()
                },
                None,
            ),
            Err(ServiceError::ValidationWithDetails { .. })
        ));
        assert!(matches!(
            svc.patch_plan_meta(
                &owner.user.id,
                &ws_plan.id,
                &xplanner_domain::PatchPlanInput {
                    calendar: Some(
                        json!({ "workingDays": [false, false, false, false, false, false, false] })
                    ),
                    ..Default::default()
                },
                None,
            ),
            Err(ServiceError::ValidationWithDetails { .. })
        ));

        // 5. list_workspace_resource_rates honors policy.selfRateVisible == true for own linked resource ONLY
        let member = svc.signup(SignupInput {
            email: "dev@corp.kr".to_string(),
            password: "dev-password-123".to_string(),
            display_name: "개발자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let mem_inv = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "dev@corp.kr".to_string(),
                    plan_id: None,
                    role: "editor".to_string(),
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
        svc.accept_invite_token(&member.user.id, &mem_inv[0].token, None)?;
        let res_dev = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &CreateResourceInput {
                id: None,
                display_name: "개발자 리소스".to_string(),
                team_id: None,
                linked_user_id: Some(member.user.id.clone()),
                email: None,
                role_title: None,
                employment_type: None,
                grade: None,
                skills: None,
                notes: None,
                is_active: None,
            },
        )?;
        svc.upsert_resource_rate(
            &owner.user.id,
            &ws_id,
            &res_owner.id,
            &xplanner_domain::UpsertResourceRateInput {
                default_monthly_rate: Some(15_000_000),
                default_daily_rate: None,
                currency: Some("KRW".to_string()),
            },
            None,
        )?;
        svc.upsert_resource_rate(
            &owner.user.id,
            &ws_id,
            &res_dev.id,
            &xplanner_domain::UpsertResourceRateInput {
                default_monthly_rate: Some(9_000_000),
                default_daily_rate: None,
                currency: Some("KRW".to_string()),
            },
            None,
        )?;
        // selfRateVisible=false -> 403
        assert!(matches!(
            svc.list_workspace_resource_rates(&member.user.id, &ws_id),
            Err(ServiceError::Forbidden(_))
        ));
        // selfRateVisible=true -> returns ONLY res_dev rate, never res_owner rate!
        svc.patch_workspace(
            &owner.user.id,
            &ws_id,
            &PatchWorkspaceInput {
                policy: Some(json!({ "selfRateVisible": true })),
                ..Default::default()
            },
            None,
        )?;
        let own_rates = svc.list_workspace_resource_rates(&member.user.id, &ws_id)?;
        assert_eq!(own_rates.len(), 1);
        assert_eq!(own_rates[0].resource_id, res_dev.id);
        assert_eq!(own_rates[0].default_monthly_rate, Some(9_000_000));

        // 6. Duplicate Weekly Close without draft or payload MUST fail with Conflict
        assert!(matches!(
            svc.close_weekly_draft(
                &ws_plan.id,
                &owner.user.id,
                &CloseWeeklyInput {
                    status_date: "2026-02-06".to_string(),
                    note: None,
                    payload: None,
                },
            ),
            Err(ServiceError::Storage(StorageError::Conflict(_)))
        ));
        Ok(())
    }
}
