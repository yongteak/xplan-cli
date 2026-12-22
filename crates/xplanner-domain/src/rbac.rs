//! RBAC 역할 격자, PRD2 §6 매트릭스 권한 판정 및 S4 민감 재무 격리 가드 (공리 A5.1, A6.2, A7.1).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{DomainError, Sensitivity};

/// 워크스페이스 역할 격자 (`guest < viewer < editor < admin < owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRole {
    Guest,
    Viewer,
    Editor,
    Admin,
    Owner,
}

impl WorkspaceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guest => "guest",
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "guest" => Ok(Self::Guest),
            "viewer" => Ok(Self::Viewer),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            "owner" => Ok(Self::Owner),
            other => Err(DomainError::Validation(format!(
                "알 수 없는 워크스페이스 역할: {other}"
            ))),
        }
    }
}

/// 플랜 역할 격자 (`viewer < contributor < editor < admin < owner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanRole {
    Viewer,
    Contributor,
    Editor,
    Admin,
    Owner,
}

impl PlanRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Contributor => "contributor",
            Self::Editor => "editor",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "viewer" => Ok(Self::Viewer),
            "contributor" => Ok(Self::Contributor),
            "editor" => Ok(Self::Editor),
            "admin" => Ok(Self::Admin),
            "owner" => Ok(Self::Owner),
            other => Err(DomainError::Validation(format!(
                "알 수 없는 플랜 역할: {other}"
            ))),
        }
    }
}

/// 플랜 수명 주기 상태 (`src/features/access/can.ts` `PlanLifecycle` 정합).
///
/// `Done`은 완료된 플랜이며 쓰기 규칙은 `Active`와 동일하다.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanLifecycle {
    Active,
    Done,
    Archived,
    Trashed,
}

impl PlanLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Done => "done",
            Self::Archived => "archived",
            Self::Trashed => "trashed",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "active" => Ok(Self::Active),
            "done" => Ok(Self::Done),
            "archived" => Ok(Self::Archived),
            "trashed" => Ok(Self::Trashed),
            other => Err(DomainError::Validation(format!(
                "알 수 없는 플랜 수명 상태: {other}"
            ))),
        }
    }
}

/// 특정 사용자의 플랜 접근·권한 평가 컨텍스트.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "maps 1:1 to plan_members capability columns and plan-level access flags"
)]
pub struct PlanAccessContext {
    pub workspace_id: String,
    pub plan_id: String,
    pub lifecycle: PlanLifecycle,
    pub workspace_archived: bool,
    pub workspace_role: WorkspaceRole,
    pub plan_role: PlanRole,
    /// Break-glass(`admin_grant_until`) 만료 시 복귀할 기본 플랜 역할.
    /// Break-glass 전용 접근(예: `private` 플랜 비멤버 WS 관리자)은 `None`이며 만료 시 접근이 완전 차단된다.
    #[serde(default)]
    pub base_plan_role: Option<PlanRole>,
    pub cap_cost_view: bool,
    pub cap_baseline_approve: bool,
    pub cap_export: bool,
    pub cap_share_create: bool,
    /// 플랜 전역 설정 `plans.viewer_can_comment` (PRD2 §6.2 각주 10).
    pub viewer_can_comment: bool,
    /// 플랜 설정 `recordConfirmByEditor` (PRD2 §6.2 각주 9, 기본 false).
    #[serde(default)]
    pub record_confirm_by_editor: bool,
    pub admin_grant_until: Option<String>,
}

/// RAID 기록 수정 시 소유·상태 변경 문맥.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordEditContext<'a> {
    pub kind: &'a str,
    pub is_author: bool,
    pub status_changed: bool,
    pub next_status: &'a str,
}

/// 문서 수정 시 가시성·소유·연결 작업 문맥 (`src/features/docs/doc-visibility.ts` 정합).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentEditContext<'a> {
    pub visibility: &'a str,
    pub is_author: bool,
    pub linked_to_own_execution_task: bool,
}

impl PlanAccessContext {
    /// `admin_grant_until` 임시 Break-Glass 권한이 만료되었는지 판정한다.
    pub fn is_break_glass_expired(&self, now_rfc3339: &str) -> bool {
        self.admin_grant_until
            .as_deref()
            .is_some_and(|until| until <= now_rfc3339)
    }

    /// `admin_grant_until` 만료를 반영한 실효 플랜 역할을 계산한다(A6.2, X19).
    ///
    /// 만료된 Break-Glass 행은 절대 `PlanRole::Editor`로 임의 강등하지 않고
    /// 기본 역할(`base_plan_role`)로 복귀하며, 기본 역할이 없으면 `None`(접근 거부)을 반환한다.
    pub fn effective_role(&self, now_rfc3339: &str) -> Option<PlanRole> {
        if self.is_break_glass_expired(now_rfc3339) {
            return self.base_plan_role;
        }
        Some(self.plan_role)
    }

    /// 현재 시점에서 플랜 읽기 권한 여부 (`trashed` 플랜 및 만료된 Break-Glass 단독 접근 차단).
    pub fn can_read(&self, now_rfc3339: &str) -> bool {
        self.lifecycle != PlanLifecycle::Trashed && self.effective_role(now_rfc3339).is_some()
    }

    /// 쓰기 가능한 플랜·워크스페이스 수명 상태 여부 (`active` 또는 `done` + 비아카이브 워크스페이스).
    pub fn is_writable_lifecycle(&self) -> bool {
        !self.workspace_archived
            && matches!(self.lifecycle, PlanLifecycle::Active | PlanLifecycle::Done)
    }

    /// WBS 일정·의존성 수정 권한 (`plan.wbs.edit` / `plan.schedule.edit`: `editor` 이상).
    pub fn can_write_schedule(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Editor)
    }

    /// 실행 작업 생성 권한 (`plan.task.edit`: `contributor` 이상).
    pub fn can_create_execution_task(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Contributor)
    }

    /// 실행 작업 및 부착 QA 게이트 수정 권한 (`plan.task.edit`, PRD2 §6.2 각주 8).
    ///
    /// - `editor+`: 플랜 내 모든 실행 작업·게이트 편집 가능.
    /// - `contributor`: 본인이 생성했거나 배정받은 실행 작업만 편집 가능.
    /// - `viewer`: 불가.
    pub fn can_edit_execution_task(&self, is_own_or_assigned: bool, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        match self.effective_role(now_rfc3339) {
            Some(role) if role >= PlanRole::Editor => true,
            Some(PlanRole::Contributor) => is_own_or_assigned,
            _ => false,
        }
    }

    /// RAID 기록 생성 권한 (`plan.issue.edit` vs `plan.record.draft` / `plan.record.confirm`).
    ///
    /// - `decision` / `policy`: 작성(초안)은 `editor+`, 확정(`accepted`)은 `admin+` (또는 `record_confirm_by_editor` 활성 시 `editor`).
    /// - `issue` / `risk` / `change` / `assumption`: `contributor+` 등록 가능.
    pub fn can_create_record(&self, kind: &str, status: &str, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        let Some(role) = self.effective_role(now_rfc3339) else {
            return false;
        };
        if matches!(kind, "decision" | "policy") {
            if role < PlanRole::Editor {
                return false;
            }
            if status == "accepted" {
                return role >= PlanRole::Admin
                    || (role == PlanRole::Editor && self.record_confirm_by_editor);
            }
            return true;
        }
        role >= PlanRole::Contributor
    }

    /// RAID 기록 수정 권한 (`matrix.ts` + PRD2 §6.2 각주 8·9).
    ///
    /// - `decision` / `policy`: `editor+` 필수, `accepted` 확정은 `admin+` (또는 `record_confirm_by_editor` 시 `editor`).
    /// - `issue` / `risk` / `change` / `assumption`:
    ///   - `editor+`: 자유 편집.
    ///   - `contributor`: 본인 작성 기록의 내용 편집만 허용(타인 기록 편집 및 상태 전환 불가).
    pub fn can_edit_record(&self, target: RecordEditContext<'_>, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        let Some(role) = self.effective_role(now_rfc3339) else {
            return false;
        };
        if matches!(target.kind, "decision" | "policy") {
            if role < PlanRole::Editor {
                return false;
            }
            if target.status_changed && target.next_status == "accepted" {
                return role >= PlanRole::Admin
                    || (role == PlanRole::Editor && self.record_confirm_by_editor);
            }
            return true;
        }
        match role {
            r if r >= PlanRole::Editor => true,
            PlanRole::Contributor => target.is_author && !target.status_changed,
            _ => false,
        }
    }

    /// 요구사항(Intake) 등록 권한 (`contributor` 이상).
    pub fn can_create_intake(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Contributor)
    }

    /// 문서 생성 권한 (`plan.doc.edit`: `contributor` 이상).
    pub fn can_create_document(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Contributor)
    }

    /// 문서 수정 권한 (`src/features/docs/doc-visibility.ts` `canEditDocument` 정합).
    pub fn can_edit_document(&self, target: DocumentEditContext<'_>, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        if target.visibility == "private" && !target.is_author {
            return false;
        }
        match self.effective_role(now_rfc3339) {
            Some(role) if role >= PlanRole::Editor => true,
            Some(PlanRole::Contributor) => target.is_author || target.linked_to_own_execution_task,
            _ => false,
        }
    }

    /// 문서를 `private`으로 전환(`plan -> private`)할 수 있는 권한 (`doc-visibility.ts` `canMakePrivate`).
    ///
    /// 오직 문서 작성자 본인만 비공개로 좁힐 수 있다(편집자·관리자라도 타인 글을 비공개 탈취 불가).
    pub fn can_make_document_private(&self, is_author: bool, now_rfc3339: &str) -> bool {
        is_author
            && self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Contributor)
    }

    /// 첨부파일 업로드 권한 (`plan.attachment.upload`: `contributor` 이상 + 쓰기 가능 상태).
    pub fn can_upload_attachment(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Contributor)
    }

    /// 첨부파일 삭제 권한 (`editor+` 전체 삭제, `contributor`는 본인 업로드 건만 삭제).
    pub fn can_delete_attachment(&self, is_uploader: bool, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        match self.effective_role(now_rfc3339) {
            Some(role) if role >= PlanRole::Editor => true,
            Some(PlanRole::Contributor) => is_uploader,
            _ => false,
        }
    }

    /// 댓글 작성 권한 (`plan.comment.write`: `contributor+`, 또는 `viewer`이면서 `plans.viewer_can_comment == true`).
    pub fn can_comment(&self, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        match self.effective_role(now_rfc3339) {
            Some(role) if role >= PlanRole::Contributor => true,
            Some(PlanRole::Viewer) => self.viewer_can_comment,
            _ => false,
        }
    }

    /// 플랜 멤버·권한 관리 권한 (`owner` 또는 `admin`).
    pub fn can_manage_members(&self, now_rfc3339: &str) -> bool {
        self.effective_role(now_rfc3339)
            .is_some_and(|r| r >= PlanRole::Admin)
    }

    /// S4 민감 재무(`finance_*`) 조회 권한 (A5.1, A6.2, PRD2 §6.2).
    ///
    /// Break-glass가 만료된 경우 만료 전의 `cap_cost_view` 플래그는 즉시 무효화된다.
    pub fn can_view_s4_financials(&self, now_rfc3339: &str) -> bool {
        if !self.can_read(now_rfc3339) {
            return false;
        }
        let Some(role) = self.effective_role(now_rfc3339) else {
            return false;
        };
        if self.is_break_glass_expired(now_rfc3339) {
            return role >= PlanRole::Admin;
        }
        self.cap_cost_view || role >= PlanRole::Admin
    }

    /// S4 민감 재무(`finance_*`) 수정 권한 (`plan.cost.edit`: `admin` 이상 + 쓰기 가능 상태).
    pub fn can_write_s4_financials(&self, now_rfc3339: &str) -> bool {
        self.is_writable_lifecycle()
            && self
                .effective_role(now_rfc3339)
                .is_some_and(|r| r >= PlanRole::Admin)
    }

    /// 기준선(Baseline) 승인·교체·삭제 권한 (`plan.baseline.approve`: `admin+` 또는 `editor` + `cap_baseline_approve`).
    pub fn can_approve_baseline(&self, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        let Some(role) = self.effective_role(now_rfc3339) else {
            return false;
        };
        if role >= PlanRole::Admin {
            return true;
        }
        !self.is_break_glass_expired(now_rfc3339)
            && role == PlanRole::Editor
            && self.cap_baseline_approve
    }

    /// 외부 읽기 전용 공유 링크 생성 권한 (`plan.share.create`: `admin+` 또는 `cap_share_create`).
    pub fn can_create_share(&self, now_rfc3339: &str) -> bool {
        if !self.is_writable_lifecycle() {
            return false;
        }
        let Some(role) = self.effective_role(now_rfc3339) else {
            return false;
        };
        if role >= PlanRole::Admin {
            return true;
        }
        !self.is_break_glass_expired(now_rfc3339) && self.cap_share_create
    }

    /// `plan_op_logs` 항목의 노출 보안 등급 필터링.
    pub fn can_see_op_log(
        &self,
        sensitivity: Sensitivity,
        is_private_doc_author: bool,
        now_rfc3339: &str,
    ) -> bool {
        match sensitivity {
            Sensitivity::Normal => self.can_read(now_rfc3339),
            Sensitivity::S4Financial => self.can_view_s4_financials(now_rfc3339),
            Sensitivity::PrivateDoc => self.can_read(now_rfc3339) && is_private_doc_author,
        }
    }
}

/// JSON 키가 S4 민감 재무 항목에 해당하는지 판정한다 (`src/store/storage-adapter.ts` `splitProjectFinancials` / `sanitizeChromeForSave` 및 PRD2 §6.4 #2 정합).
fn is_s4_financial_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("finance") {
        return true;
    }
    matches!(
        lower.as_str(),
        "budget"
            | "financial"
            | "financials"
            | "costactuals"
            | "cost_actuals"
            | "taskcosts"
            | "task_costs"
            | "taskactualcosts"
            | "task_actual_costs"
            | "actualcost"
            | "actual_cost"
            | "solutions"
            | "assignmentrates"
            | "assignment_rates"
            | "resourcerates"
            | "resource_rates"
            | "rateoverride"
            | "rate_override"
            | "defaultmonthlyrate"
            | "default_monthly_rate"
            | "defaultdailyrate"
            | "default_daily_rate"
            | "monthlyrate"
            | "monthly_rate"
            | "dailyrate"
            | "daily_rate"
            | "billingrate"
            | "billing_rate"
            | "totalbudget"
            | "total_budget"
            | "targetlaborcost"
            | "target_labor_cost"
            | "targetsolutioncost"
            | "target_solution_cost"
            | "targetexpensecost"
            | "target_expense_cost"
            | "contingencycost"
            | "contingency_cost"
            | "costoptions"
            | "cost_options"
            | "costtotal"
            | "cost_total"
            | "unitcost"
            | "unit_cost"
            | "totalcost"
            | "total_cost"
            | "burn"
            | "burnrate"
            | "burn_rate"
    )
}

/// `!can_view_s4_financials` 사용자에게 반환하기 전에 스냅샷/리포트 JSON에서 모든 S4 재무 키를 재귀적으로 완전 제거한다 (PRD2 §6.4 #2: `null`이 아니라 키 자체 삭제).
pub fn redact_s4_financial_json(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|k, _| !is_s4_financial_key(k));
            for child in map.values_mut() {
                redact_s4_financial_json(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_s4_financial_json(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_ctx(role: PlanRole) -> PlanAccessContext {
        PlanAccessContext {
            workspace_id: "ws_1".to_string(),
            plan_id: "plan_1".to_string(),
            lifecycle: PlanLifecycle::Active,
            workspace_archived: false,
            workspace_role: WorkspaceRole::Editor,
            plan_role: role,
            base_plan_role: None,
            cap_cost_view: false,
            cap_baseline_approve: false,
            cap_export: false,
            cap_share_create: false,
            viewer_can_comment: false,
            record_confirm_by_editor: false,
            admin_grant_until: None,
        }
    }

    #[test]
    fn enforces_s4_financial_and_attachment_boundaries() {
        let now = "2026-12-17T06:00:00.000Z";
        let viewer = sample_ctx(PlanRole::Viewer);
        assert!(viewer.can_read(now));
        assert!(!viewer.can_write_schedule(now));
        assert!(!viewer.can_upload_attachment(now));
        assert!(!viewer.can_view_s4_financials(now));
        assert!(!viewer.can_see_op_log(Sensitivity::S4Financial, false, now));
        assert!(!viewer.can_comment(now));

        let mut viewer_comment = sample_ctx(PlanRole::Viewer);
        viewer_comment.viewer_can_comment = true;
        assert!(viewer_comment.can_comment(now));
        assert!(!viewer_comment.can_create_execution_task(now));

        let mut editor_with_cost = sample_ctx(PlanRole::Editor);
        editor_with_cost.cap_cost_view = true;
        assert!(editor_with_cost.can_write_schedule(now));
        assert!(editor_with_cost.can_view_s4_financials(now));
        assert!(!editor_with_cost.can_write_s4_financials(now));

        let mut done_plan = sample_ctx(PlanRole::Editor);
        done_plan.lifecycle = PlanLifecycle::Done;
        assert!(done_plan.is_writable_lifecycle());
        assert!(done_plan.can_write_schedule(now));

        let mut archived = sample_ctx(PlanRole::Owner);
        archived.lifecycle = PlanLifecycle::Archived;
        assert!(archived.can_read(now));
        assert!(!archived.can_write_schedule(now));
        assert!(!archived.can_upload_attachment(now));
    }

    #[test]
    fn expired_break_glass_revokes_access_instead_of_demoting_to_editor() {
        let now = "2026-12-17T06:00:00.000Z";

        // Break-glass 전용 사용자(base_plan_role = None)는 만료 시 완전 차단(None)
        let mut expired_break_glass = sample_ctx(PlanRole::Admin);
        expired_break_glass.cap_cost_view = true;
        expired_break_glass.cap_baseline_approve = true;
        expired_break_glass.admin_grant_until = Some("2026-12-17T05:00:00.000Z".to_string());
        assert_eq!(expired_break_glass.effective_role(now), None);
        assert!(!expired_break_glass.can_read(now));
        assert!(!expired_break_glass.can_write_schedule(now));
        assert!(!expired_break_glass.can_view_s4_financials(now));
        assert!(!expired_break_glass.can_approve_baseline(now));

        // 아직 유효한 Break-glass는 허용
        let mut active_break_glass = expired_break_glass.clone();
        active_break_glass.admin_grant_until = Some("2026-12-18T00:00:00.000Z".to_string());
        assert_eq!(
            active_break_glass.effective_role(now),
            Some(PlanRole::Admin)
        );
        assert!(active_break_glass.can_read(now));

        // 기본 역할(Viewer)이 있는 상태에서 Break-glass 만료 시 기본 역할(Viewer)로만 복귀, S4 차단
        let mut expired_with_base = expired_break_glass;
        expired_with_base.base_plan_role = Some(PlanRole::Viewer);
        assert_eq!(
            expired_with_base.effective_role(now),
            Some(PlanRole::Viewer)
        );
        assert!(expired_with_base.can_read(now));
        assert!(!expired_with_base.can_write_schedule(now));
        assert!(!expired_with_base.can_view_s4_financials(now));
    }

    #[test]
    fn enforces_matrix_record_and_document_permissions() {
        let now = "2026-12-17T06:00:00.000Z";
        let contributor = sample_ctx(PlanRole::Contributor);
        let editor = sample_ctx(PlanRole::Editor);
        let admin = sample_ctx(PlanRole::Admin);

        // decision/policy는 editor+ 필요, contributor 차단
        assert!(!contributor.can_create_record("decision", "proposed", now));
        assert!(!contributor.can_create_record("policy", "proposed", now));
        assert!(contributor.can_create_record("issue", "open", now));
        assert!(editor.can_create_record("decision", "proposed", now));
        // decision/policy 확정(accepted)은 기본 admin+ 필요
        assert!(!editor.can_create_record("decision", "accepted", now));
        assert!(admin.can_create_record("decision", "accepted", now));

        // contributor는 본인 이슈 내용 수정만 가능, 상태 변경 및 타인 이슈 수정 불가
        assert!(contributor.can_edit_record(
            RecordEditContext {
                kind: "issue",
                is_author: true,
                status_changed: false,
                next_status: "open",
            },
            now
        ));
        assert!(!contributor.can_edit_record(
            RecordEditContext {
                kind: "issue",
                is_author: true,
                status_changed: true,
                next_status: "resolved",
            },
            now
        ));
        assert!(!contributor.can_edit_record(
            RecordEditContext {
                kind: "issue",
                is_author: false,
                status_changed: false,
                next_status: "open",
            },
            now
        ));

        // canMakePrivate: 작성자 본인만 가능
        assert!(!editor.can_make_document_private(false, now));
        assert!(editor.can_make_document_private(true, now));

        // contributor 문서 편집: 본인 작성 또는 본인 배정 작업 연결 문서만 가능
        assert!(!contributor.can_edit_document(
            DocumentEditContext {
                visibility: "plan",
                is_author: false,
                linked_to_own_execution_task: false,
            },
            now
        ));
        assert!(contributor.can_edit_document(
            DocumentEditContext {
                visibility: "plan",
                is_author: false,
                linked_to_own_execution_task: true,
            },
            now
        ));
    }

    #[test]
    fn redacts_all_nested_s4_financial_keys_from_snapshot_json() {
        let mut payload = json!({
            "projectFinish": "2026-06-30",
            "budget": { "totalBudget": 500_000_000 },
            "costActuals": [{ "id": "ca1", "amount": 10_000_000 }],
            "taskCosts": { "t1": 3_000_000 },
            "solutions": [{ "name": "AWS", "totalCost": 6_000_000 }],
            "assignmentRates": { "a1": { "monthlyRate": 12_000_000 } },
            "resourceRates": { "r1": { "defaultMonthlyRate": 10_000_000 } },
            "financeCustomMetric": 999,
            "tasks": [
                { "id": "t1", "name": "설계", "duration": 5, "actualCost": 2_500_000 }
            ],
            "resourceAssignments": [
                { "id": "a1", "resourceId": "r1", "rateOverride": { "dailyRate": 500_000 } }
            ],
            "metrics": { "spi": 0.96, "progress": 60, "costTotal": 40_000_000, "budget": 500_000_000, "burn": 0.08 }
        });

        redact_s4_financial_json(&mut payload);

        let Some(obj) = payload.as_object() else {
            panic!("root payload must remain a JSON object");
        };
        assert_eq!(obj.get("projectFinish"), Some(&json!("2026-06-30")));
        for forbidden in [
            "budget",
            "costActuals",
            "taskCosts",
            "solutions",
            "assignmentRates",
            "resourceRates",
            "financeCustomMetric",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "S4 key {forbidden} must be completely removed"
            );
        }
        assert!(obj["tasks"][0].get("actualCost").is_none());
        assert_eq!(obj["tasks"][0]["name"], json!("설계"));
        assert!(obj["resourceAssignments"][0].get("rateOverride").is_none());
        assert_eq!(obj["metrics"]["spi"], json!(0.96));
        assert!(obj["metrics"].get("costTotal").is_none());
        assert!(obj["metrics"].get("budget").is_none());
        assert!(obj["metrics"].get("burn").is_none());
    }
}
