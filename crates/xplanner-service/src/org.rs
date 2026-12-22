//! Wave 2 Group 03 서비스 계층:
//! 워크스페이스 생성/수정/수명주기 · 팀/리소스/S4 단가 · 플랜 수정/복제/가져오기 ·
//! 크로스플랜 전역 뷰 7종(D4/S4/비공개문서 격리) · 개인 Chrome(`current_seq` 무간섭).

use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;
use xplanner_domain::{
    AuditLogEntry, BulkUpsertResourcesInput, ClonePlanInput, CreateResourceInput, CreateTeamInput,
    CreateWorkspaceInput, GlobalHomeResponse, GlobalListResponse, GlobalPortfolioResponse,
    GlobalQueryParams, ImportPlanInput, ImportPlanResult, MemberProfileResponse, PatchPlanInput,
    PatchResourceInput, PatchTeamInput, PatchWorkspaceInput, PlanChromePayload, PlanChromeRecord,
    PlanRole, PlanSummary, ResourceRateRecord, ResourceRecord, SetTeamMembersInput, TeamRecord,
    UpsertResourceRateInput, WorkspaceChromePayload, WorkspaceRole, WorkspaceSummary,
};
use xplanner_storage::StorageError;

use crate::{AppService, ServiceError};

impl AppService {
    fn write_org_audit(
        &self,
        workspace_id: Option<String>,
        plan_id: Option<String>,
        actor_user_id: &str,
        action: &str,
        detail: &Value,
        ip_address: Option<String>,
    ) -> Result<(), ServiceError> {
        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id,
            plan_id,
            actor_user_id: Some(actor_user_id.to_string()),
            action: action.to_string(),
            detail_json: detail.to_string(),
            ip_address,
            created_at: Utc::now().to_rfc3339(),
        })?;
        Ok(())
    }

    fn require_ws_member(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<(WorkspaceRole, String), ServiceError> {
        let Some((role_raw, member_type)) = self
            .storage
            .get_workspace_member_role_and_type(workspace_id, user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "워크스페이스 멤버가 아닙니다".to_string(),
            ));
        };
        let role = WorkspaceRole::parse(&role_raw)
            .map_err(|e| ServiceError::Internal(format!("잘못된 워크스페이스 역할: {e}")))?;
        Ok((role, member_type))
    }

    fn require_ws_admin_role(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<WorkspaceRole, ServiceError> {
        let (role, _) = self.require_ws_member(workspace_id, user_id)?;
        if !matches!(role, WorkspaceRole::Owner | WorkspaceRole::Admin) {
            return Err(ServiceError::Forbidden(
                "워크스페이스 관리자(admin/owner) 권한이 필요합니다".to_string(),
            ));
        }
        Ok(role)
    }

    // =========================================================================
    // Workspace CRUD & Lifecycle
    // =========================================================================

    pub fn create_workspace(
        &self,
        actor_user_id: &str,
        input: &CreateWorkspaceInput,
        ip_address: Option<String>,
    ) -> Result<WorkspaceSummary, ServiceError> {
        if input.name.trim().is_empty() {
            return Err(ServiceError::Validation(
                "워크스페이스 이름을 입력해 주세요".to_string(),
            ));
        }
        if let Some(ref tpl) = input.template {
            if !matches!(tpl.as_str(), "empty" | "erp" | "robot" | "marketing") {
                return Err(ServiceError::invalid_enum(
                    "template",
                    tpl,
                    &["empty", "erp", "robot", "marketing"],
                ));
            }
        }
        let ws_id = Uuid::now_v7().to_string();
        let member_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let ws = self
            .storage
            .create_workspace(&ws_id, &member_id, actor_user_id, input, &now)?;
        self.write_org_audit(
            Some(ws.id.clone()),
            None,
            actor_user_id,
            "workspace.created",
            &json!({ "name": ws.name }),
            ip_address,
        )?;
        Ok(ws)
    }

    pub fn patch_workspace(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &PatchWorkspaceInput,
        ip_address: Option<String>,
    ) -> Result<WorkspaceSummary, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        if let Some(ref tpl) = input.template {
            if !matches!(tpl.as_str(), "empty" | "erp" | "robot" | "marketing") {
                return Err(ServiceError::invalid_enum(
                    "template",
                    tpl,
                    &["empty", "erp", "robot", "marketing"],
                ));
            }
        }
        if input
            .lifecycle
            .as_deref()
            .is_some_and(|lc| lc == "trash" || lc == "trashed")
        {
            return Err(ServiceError::Forbidden(
                "워크스페이스 휴지통 이동은 T3 재인증이 필요한 POST /trash 엔드포인트를 사용해 주세요"
                    .to_string(),
            ));
        }
        let now = Utc::now().to_rfc3339();
        let Some(ws) = self
            .storage
            .patch_workspace(workspace_id, actor_user_id, input, &now)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "workspace={workspace_id}"
            ))));
        };
        self.write_org_audit(
            Some(workspace_id.to_string()),
            None,
            actor_user_id,
            "workspace.updated",
            &json!({ "name": ws.name }),
            ip_address,
        )?;
        Ok(ws)
    }

    pub fn transition_workspace_lifecycle(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        action: &str,
        reauth_token: Option<&str>,
        ip_address: Option<String>,
    ) -> Result<WorkspaceSummary, ServiceError> {
        if !matches!(action, "archive" | "restore" | "trash" | "restore-trash") {
            return Err(ServiceError::invalid_enum(
                "action",
                action,
                &["archive", "restore", "trash", "restore-trash"],
            ));
        }
        if action == "restore-trash" {
            // 휴지통 복원은 trashed_at IS NOT NULL 상태이므로 workspace_members 직접 확인
            let members = self.storage.list_workspace_members(workspace_id)?;
            let is_admin = members.iter().any(|m| {
                m.user_id == actor_user_id
                    && m.status == "active"
                    && matches!(m.role.as_str(), "owner" | "admin")
            });
            if !is_admin {
                return Err(ServiceError::Forbidden(
                    "워크스페이스 관리자(admin/owner) 권한이 필요합니다".to_string(),
                ));
            }
        } else {
            self.require_ws_admin_role(workspace_id, actor_user_id)?;
        }
        if action == "trash" {
            let token = reauth_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ServiceError::UnauthorizedCode {
                    code: "reauth_required",
                    message: "워크스페이스 휴지통 이동을 위해 T3 재인증(reauthToken)이 필요합니다"
                        .to_string(),
                })?;
            self.verify_t3_reauth(actor_user_id, token)?;
        }

        let now = Utc::now().to_rfc3339();
        let Some(ws) = self.storage.transition_workspace_lifecycle(
            workspace_id,
            actor_user_id,
            action,
            &now,
        )?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "workspace={workspace_id}"
            ))));
        };
        self.write_org_audit(
            Some(workspace_id.to_string()),
            None,
            actor_user_id,
            &format!("workspace.{action}"),
            &json!({ "action": action }),
            ip_address,
        )?;
        Ok(ws)
    }

    // =========================================================================
    // Teams, Resources (Guest -> [] & A3.4 Cascade) & S4 Resource Rates
    // =========================================================================

    pub fn list_workspace_teams(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<TeamRecord>, ServiceError> {
        let (role, member_type) = self.require_ws_member(workspace_id, actor_user_id)?;
        if member_type == "guest" || role == WorkspaceRole::Guest {
            return Ok(Vec::new());
        }
        Ok(self.storage.list_workspace_teams(workspace_id)?)
    }

    pub fn create_team(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &CreateTeamInput,
    ) -> Result<TeamRecord, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        if input.name.trim().is_empty() {
            return Err(ServiceError::Validation(
                "팀 이름을 입력해 주세요".to_string(),
            ));
        }
        let id = input
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let now = Utc::now().to_rfc3339();
        Ok(self.storage.create_team(workspace_id, &id, input, &now)?)
    }

    pub fn patch_team(
        &self,
        actor_user_id: &str,
        team_id: &str,
        input: &PatchTeamInput,
    ) -> Result<TeamRecord, ServiceError> {
        let Some(ws_id) = self.storage.get_team_workspace_id(team_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "team={team_id}"
            ))));
        };
        self.require_ws_admin_role(&ws_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        self.storage
            .patch_team(team_id, input, &now)?
            .ok_or_else(|| ServiceError::Storage(StorageError::NotFound(format!("team={team_id}"))))
    }

    pub fn delete_team(&self, actor_user_id: &str, team_id: &str) -> Result<bool, ServiceError> {
        let Some(ws_id) = self.storage.get_team_workspace_id(team_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "team={team_id}"
            ))));
        };
        self.require_ws_admin_role(&ws_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        Ok(self.storage.delete_team(team_id, &now)?)
    }

    pub fn set_team_members(
        &self,
        actor_user_id: &str,
        team_id: &str,
        input: &SetTeamMembersInput,
    ) -> Result<usize, ServiceError> {
        let Some(ws_id) = self.storage.get_team_workspace_id(team_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "team={team_id}"
            ))));
        };
        self.require_ws_admin_role(&ws_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .set_team_members(&ws_id, team_id, &input.resource_ids, &now)?)
    }

    /// 워크스페이스 리소스 목록 — **Guest는 빈 배열 `[]` 반환!**
    pub fn list_workspace_resources(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRecord>, ServiceError> {
        let (role, member_type) = self.require_ws_member(workspace_id, actor_user_id)?;
        if member_type == "guest" || role == WorkspaceRole::Guest {
            return Ok(Vec::new());
        }
        Ok(self.storage.list_workspace_resources(workspace_id)?)
    }

    fn normalize_resource_grade(raw: Option<&str>) -> Result<Option<String>, ServiceError> {
        let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let lower = val.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "principal" | "senior" | "mid" | "junior" | "specialist"
        ) {
            Ok(Some(lower))
        } else {
            Err(ServiceError::invalid_enum(
                "grade",
                val,
                &["principal", "senior", "mid", "junior", "specialist"],
            ))
        }
    }

    pub fn create_resource(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &CreateResourceInput,
    ) -> Result<ResourceRecord, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        if input.display_name.trim().is_empty() {
            return Err(ServiceError::Validation(
                "리소스 이름을 입력해 주세요".to_string(),
            ));
        }
        let mut normalized = input.clone();
        if let Some(ref emp) = input.employment_type {
            let lower = emp.trim().to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "permanent" | "freelance" | "contract" | "partner"
            ) {
                return Err(ServiceError::invalid_enum(
                    "employmentType",
                    emp,
                    &["permanent", "freelance", "contract", "partner"],
                ));
            }
            normalized.employment_type = Some(lower);
        }
        if input.grade.is_some() {
            normalized.grade = Self::normalize_resource_grade(input.grade.as_deref())?;
        }
        let id = normalized
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .create_resource(workspace_id, &id, &normalized, &now)?)
    }

    pub fn bulk_upsert_resources(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &BulkUpsertResourcesInput,
    ) -> Result<Vec<ResourceRecord>, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        let mut normalized = input.clone();
        for item in &mut normalized.resources {
            if item.display_name.trim().is_empty() {
                return Err(ServiceError::Validation(
                    "모든 리소스 항목에 이름이 필요합니다".to_string(),
                ));
            }
            if let Some(ref emp) = item.employment_type {
                let lower = emp.trim().to_ascii_lowercase();
                if !matches!(
                    lower.as_str(),
                    "permanent" | "freelance" | "contract" | "partner"
                ) {
                    return Err(ServiceError::invalid_enum(
                        "employmentType",
                        emp,
                        &["permanent", "freelance", "contract", "partner"],
                    ));
                }
                item.employment_type = Some(lower);
            }
            if item.grade.is_some() {
                item.grade = Self::normalize_resource_grade(item.grade.as_deref())?;
            }
        }
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .bulk_upsert_resources(workspace_id, &normalized, &now)?)
    }

    pub fn patch_resource(
        &self,
        actor_user_id: &str,
        resource_id: &str,
        input: &PatchResourceInput,
    ) -> Result<ResourceRecord, ServiceError> {
        let mut normalized = input.clone();
        if let Some(ref emp) = input.employment_type {
            let lower = emp.trim().to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "permanent" | "freelance" | "contract" | "partner"
            ) {
                return Err(ServiceError::invalid_enum(
                    "employmentType",
                    emp,
                    &["permanent", "freelance", "contract", "partner"],
                ));
            }
            normalized.employment_type = Some(lower);
        }
        if let Some(ref grade_opt) = input.grade {
            let norm_grade = Self::normalize_resource_grade(grade_opt.as_deref())?;
            normalized.grade = Some(norm_grade);
        }
        let Some(existing) = self.storage.get_resource_by_id(resource_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "resource={resource_id}"
            ))));
        };
        self.require_ws_admin_role(&existing.workspace_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        self.storage
            .patch_resource(resource_id, &normalized, &now)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("resource={resource_id}")))
            })
    }

    pub fn delete_resource(
        &self,
        actor_user_id: &str,
        resource_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let Some(existing) = self.storage.get_resource_by_id(resource_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "resource={resource_id}"
            ))));
        };
        self.require_ws_admin_role(&existing.workspace_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let deleted = self.storage.delete_resource_cascade(resource_id, &now)?;
        if deleted {
            self.write_org_audit(
                Some(existing.workspace_id),
                None,
                actor_user_id,
                "resource.deleted",
                &json!({ "resourceId": resource_id }),
                ip_address,
            )?;
        }
        Ok(deleted)
    }

    /// `[S4]` 워크스페이스 리소스 단가 목록 — WS `owner`/`admin`은 전체, 일반 멤버는 `selfRateVisible == true` 시 본인 연동 단가만 반환.
    pub fn list_workspace_resource_rates(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRateRecord>, ServiceError> {
        let (role, member_type) = self.require_ws_member(workspace_id, actor_user_id)?;
        if matches!(role, WorkspaceRole::Owner | WorkspaceRole::Admin) {
            return Ok(self.storage.list_workspace_resource_rates(workspace_id)?);
        }
        if member_type != "guest" {
            let policy = self
                .storage
                .get_workspace_policy(workspace_id)?
                .unwrap_or_else(|| json!({}));
            let self_rate_visible = policy
                .get("selfRateVisible")
                .or_else(|| policy.get("self_rate_visible"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if self_rate_visible {
                let resources = self.storage.list_workspace_resources(workspace_id)?;
                let own_ids: std::collections::HashSet<String> = resources
                    .into_iter()
                    .filter(|r| r.linked_user_id.as_deref() == Some(actor_user_id))
                    .map(|r| r.id)
                    .collect();
                let all_rates = self.storage.list_workspace_resource_rates(workspace_id)?;
                return Ok(all_rates
                    .into_iter()
                    .filter(|rate| own_ids.contains(&rate.resource_id))
                    .collect());
            }
        }
        Err(ServiceError::Forbidden(
            "S4 리소스 단가 조회 권한(cost.view)이 필요합니다".to_string(),
        ))
    }

    /// `[S4]` 단건 리소스 단가 조회 — WS `admin/owner` 또는 `selfRateVisible == true` 시 본인 연동 리소스만 허용.
    pub fn get_resource_rate(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<ResourceRateRecord, ServiceError> {
        let (role, _) = self.require_ws_member(workspace_id, actor_user_id)?;
        let is_admin = matches!(role, WorkspaceRole::Owner | WorkspaceRole::Admin);
        if !is_admin {
            let policy = self
                .storage
                .get_workspace_policy(workspace_id)?
                .unwrap_or_else(|| json!({}));
            let self_rate_visible = policy
                .get("selfRateVisible")
                .or_else(|| policy.get("self_rate_visible"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let is_own_resource = self
                .storage
                .get_resource_by_id(resource_id)?
                .is_some_and(|r| {
                    r.workspace_id == workspace_id
                        && r.linked_user_id.as_deref() == Some(actor_user_id)
                });
            if !(self_rate_visible && is_own_resource) {
                return Err(ServiceError::Forbidden(
                    "S4 리소스 단가 조회 권한(cost.view)이 필요합니다".to_string(),
                ));
            }
        }
        self.storage
            .get_resource_rate(workspace_id, resource_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!(
                    "resource_rate={resource_id}"
                )))
            })
    }

    /// `[S4]` 리소스 단가 등록/수정 — 워크스페이스 `owner`/`admin` 전용.
    pub fn upsert_resource_rate(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        resource_id: &str,
        input: &UpsertResourceRateInput,
        ip_address: Option<String>,
    ) -> Result<ResourceRateRecord, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let rec = self
            .storage
            .upsert_resource_rate(workspace_id, resource_id, input, &now)?;
        self.write_org_audit(
            Some(workspace_id.to_string()),
            None,
            actor_user_id,
            "finance.resource_rate.updated",
            &json!({ "resourceId": resource_id }),
            ip_address,
        )?;
        Ok(rec)
    }

    /// `[S4]` 리소스 단가 삭제 — 워크스페이스 `owner`/`admin` 전용.
    pub fn delete_resource_rate(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        resource_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        self.require_ws_admin_role(workspace_id, actor_user_id)?;
        let deleted = self
            .storage
            .delete_resource_rate(workspace_id, resource_id)?;
        if deleted {
            self.write_org_audit(
                Some(workspace_id.to_string()),
                None,
                actor_user_id,
                "finance.resource_rate.deleted",
                &json!({ "resourceId": resource_id }),
                ip_address,
            )?;
        }
        Ok(deleted)
    }

    // =========================================================================
    // Plan Meta, Lifecycle (auto-pause shares), Clone & Import
    // =========================================================================

    pub fn patch_plan_meta(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        input: &PatchPlanInput,
        ip_address: Option<String>,
    ) -> Result<PlanSummary, ServiceError> {
        let ctx = self.require_plan_access(plan_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let Some(role) = ctx.effective_role(&now) else {
            return Err(ServiceError::Forbidden(
                "플랜 수정 권한이 없습니다".to_string(),
            ));
        };
        let touches_admin_meta = input.visibility.is_some()
            || input.lifecycle.is_some()
            || input.viewer_can_comment.is_some();
        if touches_admin_meta {
            if role < PlanRole::Admin {
                return Err(ServiceError::Forbidden(
                    "플랜 공개 범위/수명주기 변경은 admin 이상 권한이 필요합니다".to_string(),
                ));
            }
        } else if role < PlanRole::Editor {
            return Err(ServiceError::Forbidden(
                "플랜 메타 수정은 editor 이상 권한이 필요합니다".to_string(),
            ));
        }

        if let Some(ref lc) = input.lifecycle {
            if !matches!(lc.as_str(), "active" | "done" | "archived" | "trashed") {
                return Err(ServiceError::invalid_enum(
                    "lifecycle",
                    lc,
                    &["active", "done", "archived", "trashed"],
                ));
            }
        }
        if let Some(ref sd) = input.start_date {
            if chrono::NaiveDate::parse_from_str(sd.trim(), "%Y-%m-%d").is_err() {
                return Err(ServiceError::validation_detail(
                    "startDate",
                    "invalid_date_format",
                    None,
                    format!("Invalid startDate '{sd}'. Expected ISO date YYYY-MM-DD"),
                ));
            }
        }
        if let Some(ref st) = input.status_date {
            if chrono::NaiveDate::parse_from_str(st.trim(), "%Y-%m-%d").is_err() {
                return Err(ServiceError::validation_detail(
                    "statusDate",
                    "invalid_date_format",
                    None,
                    format!("Invalid statusDate '{st}'. Expected ISO date YYYY-MM-DD"),
                ));
            }
        }
        if let Some(ref cal) = input.calendar {
            if let Some(days) = cal
                .get("workingDays")
                .or_else(|| cal.get("working_days"))
                .and_then(Value::as_array)
            {
                let has_working = days.iter().any(|v| v.as_bool() == Some(true));
                if !has_working {
                    return Err(ServiceError::validation_detail(
                        "calendar.workingDays",
                        "empty_working_days",
                        None,
                        "At least one working day must be enabled in calendar.workingDays",
                    ));
                }
            }
        }
        if let Some(ref vis) = input.visibility {
            if !matches!(vis.as_str(), "private" | "workspace") {
                return Err(ServiceError::invalid_enum(
                    "visibility",
                    vis,
                    &["workspace", "private"],
                ));
            }
        }

        let Some(updated) = self.storage.patch_plan_meta(
            plan_id,
            actor_user_id,
            role.as_str(),
            ctx.can_view_s4_financials(&now),
            input,
            &now,
        )?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "plan={plan_id}"
            ))));
        };
        self.write_org_audit(
            Some(updated.workspace_id.clone()),
            Some(plan_id.to_string()),
            actor_user_id,
            "plan.meta_updated",
            &json!({ "lifecycle": updated.lifecycle, "visibility": updated.visibility }),
            ip_address,
        )?;
        Ok(updated)
    }

    pub fn clone_plan(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        input: &ClonePlanInput,
        ip_address: Option<String>,
    ) -> Result<PlanSummary, ServiceError> {
        let ctx = self.require_plan_access(plan_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let target_ws = input
            .target_workspace_id
            .as_deref()
            .unwrap_or(&ctx.workspace_id);
        let (ws_role, _) = self.require_ws_member(target_ws, actor_user_id)?;
        if !matches!(
            ws_role,
            WorkspaceRole::Owner | WorkspaceRole::Admin | WorkspaceRole::Editor
        ) {
            return Err(ServiceError::Forbidden(
                "플랜 복제는 대상 워크스페이스 editor 이상 권한이 필요합니다".to_string(),
            ));
        }
        let allow_fin = ctx.can_view_s4_financials(&now);
        let new_plan_id = Uuid::now_v7().to_string();
        let new_member_id = Uuid::now_v7().to_string();
        let Some(cloned) = self.storage.clone_plan(
            plan_id,
            &new_plan_id,
            &new_member_id,
            actor_user_id,
            input,
            allow_fin,
            &now,
        )?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "plan={plan_id}"
            ))));
        };
        self.write_org_audit(
            Some(cloned.workspace_id.clone()),
            Some(cloned.id.clone()),
            actor_user_id,
            "plan.cloned",
            &json!({ "sourcePlanId": plan_id }),
            ip_address,
        )?;
        Ok(cloned)
    }

    pub fn import_plan(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &ImportPlanInput,
        ip_address: Option<String>,
    ) -> Result<ImportPlanResult, ServiceError> {
        let (ws_role, _) = self.require_ws_member(workspace_id, actor_user_id)?;
        if !matches!(
            ws_role,
            WorkspaceRole::Owner | WorkspaceRole::Admin | WorkspaceRole::Editor
        ) {
            return Err(ServiceError::Forbidden(
                "플랜 가져오기는 editor 이상 권한이 필요합니다".to_string(),
            ));
        }
        let plan_id = input
            .plan_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::now_v7().to_string());
        let member_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let res = self.storage.import_plan(
            workspace_id,
            &plan_id,
            &member_id,
            actor_user_id,
            input,
            &now,
        )?;
        self.write_org_audit(
            Some(workspace_id.to_string()),
            Some(res.plan_id.clone()),
            actor_user_id,
            "plan.imported",
            &json!({ "currentSeq": res.current_seq }),
            ip_address,
        )?;
        Ok(res)
    }

    // =========================================================================
    // Cross-Plan Global Views (7 Endpoints)
    // =========================================================================

    pub fn get_global_tasks(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_tasks(workspace_id, actor_user_id, query)?)
    }

    pub fn get_global_home(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalHomeResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_home(workspace_id, actor_user_id, query)?)
    }

    pub fn get_global_portfolio(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<GlobalPortfolioResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_portfolio(workspace_id, actor_user_id)?)
    }

    pub fn get_global_docs(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_docs(workspace_id, actor_user_id, query)?)
    }

    pub fn get_global_files(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_files(workspace_id, actor_user_id, query)?)
    }

    pub fn get_global_activity(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .query_global_activity(workspace_id, actor_user_id, query)?)
    }

    pub fn get_member_profile(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        target_user_id: &str,
    ) -> Result<MemberProfileResponse, ServiceError> {
        let (role, member_type) = self.require_ws_member(workspace_id, actor_user_id)?;
        if (member_type == "guest" || role == WorkspaceRole::Guest)
            && actor_user_id != target_user_id
        {
            return Err(ServiceError::Forbidden(
                "게스트는 본인 프로필만 조회할 수 있습니다".to_string(),
            ));
        }
        self.storage
            .query_member_profile(workspace_id, actor_user_id, target_user_id)?
            .ok_or_else(|| {
                ServiceError::Storage(StorageError::NotFound(format!("member={target_user_id}")))
            })
    }

    // =========================================================================
    // Personal Chrome (STRICT: viewer+ allowed, NEVER bumps plans.current_seq)
    // =========================================================================

    pub fn get_plan_chrome(
        &self,
        actor_user_id: &str,
        plan_id: &str,
    ) -> Result<PlanChromeRecord, ServiceError> {
        let _ctx = self.require_plan_access(plan_id, actor_user_id)?;
        Ok(self.storage.get_plan_chrome(plan_id, actor_user_id)?)
    }

    pub fn put_plan_chrome(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        payload: &PlanChromePayload,
    ) -> Result<PlanChromeRecord, ServiceError> {
        // viewer 이상 읽기 권한 보유자는 본인 개인 Chrome을 저장 가능 (plans.current_seq 무변경!)
        let _ctx = self.require_plan_access(plan_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .put_plan_chrome(plan_id, actor_user_id, payload, &now)?)
    }

    pub fn put_workspace_my_chrome(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        payload: &WorkspaceChromePayload,
    ) -> Result<WorkspaceChromePayload, ServiceError> {
        self.require_ws_member(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .put_workspace_my_chrome(workspace_id, actor_user_id, payload)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppConfig, CreatePlanInput, SetupOwnerInput, SignupInput};
    use xplanner_domain::{
        CreateDocumentInput, CreateExecutionTaskInput, CreateInviteItem, CreateInvitesInput,
        CreatePlanShareInput, CreateResourceAssignmentInput, DomainCommand, MutationBatch,
        PublicShareOpenInput, UpsertFinanceBudgetInput,
    };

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
        reason = "end-to-end Group 03 org, S4 self-rate, A3.4 cascade, and chrome invariant test"
    )]
    fn group03_org_guest_isolation_a34_resource_cascade_s4_self_rate_and_chrome_no_seq_bump(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("플랫폼".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;

        // 일반 정회원 + 외부 게스트 초대 합류
        let member = svc.signup(SignupInput {
            email: "dev@corp.kr".to_string(),
            password: "dev-password-123".to_string(),
            display_name: "개발자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let guest = svc.signup(SignupInput {
            email: "guest@partner.io".to_string(),
            password: "guest-password-123".to_string(),
            display_name: "게스트".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![
                    CreateInviteItem {
                        email: "dev@corp.kr".to_string(),
                        plan_id: None,
                        role: "editor".to_string(),
                        member_type: Some("member".to_string()),
                        cap_cost_view: false,
                        cap_share_create: false,
                        cap_export: false,
                        cap_baseline_manage: false,
                        expires_in_days: Some(7),
                    },
                    CreateInviteItem {
                        email: "guest@partner.io".to_string(),
                        plan_id: None,
                        role: "viewer".to_string(),
                        member_type: Some("guest".to_string()),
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
        svc.accept_invite_token(&member.user.id, &invs[0].token, None)?;
        svc.accept_invite_token(&guest.user.id, &invs[1].token, None)?;

        // 팀 & 리소스 생성 + Guest 빈 목록 격리 검증
        let team = svc.create_team(
            &owner.user.id,
            &ws_id,
            &CreateTeamInput {
                id: None,
                name: "코어팀".to_string(),
                description: None,
                leader_resource_id: None,
                color: Some("#2563EB".to_string()),
                icon: None,
            },
        )?;
        let res_dev = svc.create_resource(
            &owner.user.id,
            &ws_id,
            &CreateResourceInput {
                id: None,
                display_name: "개발자 리소스".to_string(),
                team_id: Some(team.id.clone()),
                linked_user_id: Some(member.user.id.clone()),
                email: Some("dev@corp.kr".to_string()),
                role_title: Some("Backend".to_string()),
                employment_type: Some("permanent".to_string()),
                grade: Some("Senior".to_string()),
                skills: Some(vec!["Rust".to_string()]),
                notes: None,
                is_active: Some(true),
            },
        )?;
        svc.patch_team(
            &owner.user.id,
            &team.id,
            &PatchTeamInput {
                leader_resource_id: Some(Some(res_dev.id.clone())),
                ..Default::default()
            },
        )?;

        assert_eq!(
            svc.list_workspace_resources(&owner.user.id, &ws_id)?.len(),
            1
        );
        assert!(svc
            .list_workspace_resources(&guest.user.id, &ws_id)?
            .is_empty());
        let guest_boot = svc.get_workspace_bootstrap(&ws_id, &guest.user.id)?;
        assert!(guest_boot.resources.is_empty());
        assert!(guest_boot.teams.is_empty());

        // S4 단가: selfRateVisible 정책 기반 본인 단가만 열람 허용
        svc.upsert_resource_rate(
            &owner.user.id,
            &ws_id,
            &res_dev.id,
            &UpsertResourceRateInput {
                default_monthly_rate: Some(12_000_000),
                default_daily_rate: Some(600_000),
                currency: Some("KRW".to_string()),
            },
            None,
        )?;
        // 기본 정책(false)에서는 비관리자 본인 단가도 403 차단
        assert!(matches!(
            svc.get_resource_rate(&member.user.id, &ws_id, &res_dev.id),
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            svc.list_workspace_resource_rates(&member.user.id, &ws_id),
            Err(ServiceError::Forbidden(_))
        ));
        // selfRateVisible = true 설정 시 본인 연동 리소스 단가만 GET 허용
        svc.patch_workspace(
            &owner.user.id,
            &ws_id,
            &PatchWorkspaceInput {
                policy: Some(json!({ "selfRateVisible": true })),
                ..Default::default()
            },
            None,
        )?;
        let self_rate = svc.get_resource_rate(&member.user.id, &ws_id, &res_dev.id)?;
        assert_eq!(self_rate.default_monthly_rate, Some(12_000_000));

        // 플랜 생성 + WBS 배정 + 인력 배정 후 리소스 삭제 -> A3.4 연쇄 정리 검증
        let plan = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "일정 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-01".to_string(),
            },
        )?;
        svc.apply_plan_mutations(
            &plan.id,
            &owner.user.id,
            &MutationBatch {
                client_op_id: Some("op-wbs-res".to_string()),
                tx_id: "tx-wbs-res".to_string(),
                base_seq: 0,
                commands: vec![
                    DomainCommand::WbsTaskCreate {
                        task_id: "wt1".to_string(),
                        parent_id: None,
                        rank: "a0".to_string(),
                        name: "API 구현".to_string(),
                        duration: 5,
                        custom_code: None,
                    },
                    DomainCommand::WbsTaskPatch {
                        task_id: "wt1".to_string(),
                        base_row_version: 1,
                        fields: json!({ "assignedResourceId": res_dev.id }),
                    },
                ],
            },
        )?;
        svc.create_resource_assignment(
            &plan.id,
            &owner.user.id,
            &CreateResourceAssignmentInput {
                id: None,
                resource_id: res_dev.id.clone(),
                project_role: "Lead".to_string(),
                access_role: None,
                start_date: "2026-01-01".to_string(),
                end_date: "2026-03-01".to_string(),
                allocation_ratio: Some(1.0),
                planned_mm: Some(2.0),
                monthly_overrides: None,
            },
        )?;

        // 개인 Chrome 저장: plans.current_seq 절대 증가 금지!
        let seq_before_chrome = svc.get_plan_core(&plan.id, &member.user.id)?.current_seq;
        svc.put_plan_chrome(
            &member.user.id,
            &plan.id,
            &PlanChromePayload {
                collapsed: Some(vec!["wt1".to_string()]),
                last_tab: Some("board".to_string()),
                ui: Some(json!({ "zoom": "week" })),
            },
        )?;
        let seq_after_chrome = svc.get_plan_core(&plan.id, &member.user.id)?.current_seq;
        assert_eq!(seq_before_chrome, seq_after_chrome);
        let loaded_chrome = svc.get_plan_chrome(&member.user.id, &plan.id)?;
        assert_eq!(loaded_chrome.last_tab.as_deref(), Some("board"));

        // A3.4 리소스 삭제 연쇄 검증
        assert!(svc.delete_resource(&owner.user.id, &res_dev.id, None)?);
        let teams_after = svc.list_workspace_teams(&owner.user.id, &ws_id)?;
        assert!(teams_after[0].leader_resource_id.is_none());
        let core_after = svc.get_plan_core(&plan.id, &owner.user.id)?;
        assert!(core_after.tasks[0].assigned_resource_id.is_none());
        assert!(svc
            .list_resource_assignments(&plan.id, &owner.user.id)?
            .is_empty());
        assert!(svc
            .list_workspace_resource_rates(&owner.user.id, &ws_id)?
            .is_empty());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end Group 03 global views D4/S4/private-doc isolation and plan lifecycle test"
    )]
    fn group03_global_views_d4_private_plan_private_doc_and_s4_portfolio_isolation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service()?;
        let owner = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표".to_string(),
            workspace_name: Some("전사".to_string()),
            device_label: None,
            ip_address: None,
        })?;
        let ws_id = owner.default_workspace_id.ok_or("ws missing")?;

        let member = svc.signup(SignupInput {
            email: "member@corp.kr".to_string(),
            password: "member-password-123".to_string(),
            display_name: "정회원".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner.user.id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "member@corp.kr".to_string(),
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
        svc.accept_invite_token(&member.user.id, &invs[0].token, None)?;

        // Plan A (workspace 공개) & Plan B (private 비공개)
        let plan_a = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "공개 플랜 A".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-01".to_string(),
            },
        )?;
        let plan_b = svc.create_plan(
            &owner.user.id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "비공개 플랜 B".to_string(),
                visibility: Some("private".to_string()),
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-01".to_string(),
            },
        )?;
        svc.patch_plan_meta(
            &owner.user.id,
            &plan_b.id,
            &PatchPlanInput {
                visibility: Some("private".to_string()),
                ..Default::default()
            },
            None,
        )?;

        // 양쪽 플랜에 작업, S4 예산, 문서(plan + private) 생성
        svc.create_execution_task(
            &plan_a.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "공개 작업 A".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        svc.create_execution_task(
            &plan_b.id,
            &owner.user.id,
            &CreateExecutionTaskInput {
                title: "극비 작업 B".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
        )?;
        svc.upsert_finance_budget(
            &plan_a.id,
            &owner.user.id,
            &UpsertFinanceBudgetInput {
                currency: Some("KRW".to_string()),
                total_budget: 777_000_000,
                target_labor_cost: 500_000_000,
                target_solution_cost: 100_000_000,
                target_expense_cost: 100_000_000,
                contingency_cost: 77_000_000,
                cost_options: None,
            },
        )?;
        svc.create_document(
            &plan_a.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "공개 회의록".to_string(),
                kind: Some("meeting".to_string()),
                visibility: Some("plan".to_string()),
                blocks: None,
                plain_text: None,
                held_at: None,
            },
        )?;
        svc.create_document(
            &plan_a.id,
            &owner.user.id,
            &CreateDocumentInput {
                title: "대표 비공개 메모".to_string(),
                kind: Some("memo".to_string()),
                visibility: Some("private".to_string()),
                blocks: None,
                plain_text: None,
                held_at: None,
            },
        )?;

        // 1. D4 비공개 플랜 격리: member 전역 tasks에 Plan B 작업 절대 미노출
        let m_tasks =
            svc.get_global_tasks(&member.user.id, &ws_id, &GlobalQueryParams::default())?;
        assert_eq!(m_tasks.total, 1);
        assert_eq!(m_tasks.items[0]["title"], json!("공개 작업 A"));

        // 2. 비공개 문서 격리: member 전역 docs에 대표 비공개 메모 절대 미노출
        let m_docs = svc.get_global_docs(&member.user.id, &ws_id, &GlobalQueryParams::default())?;
        assert_eq!(m_docs.total, 1);
        assert_eq!(m_docs.items[0]["title"], json!("공개 회의록"));

        // 3. S4 포트폴리오 격리: non-cost.view member에게 totalBudget/777000000 절대 미노출
        let m_port = svc.get_global_portfolio(&member.user.id, &ws_id)?;
        assert_eq!(m_port.plans.len(), 1);
        let m_port_json = serde_json::to_string(&m_port)?;
        assert!(!m_port_json.contains("777000000"));
        assert!(!m_port_json.contains("totalBudget"));

        // Owner는 2개 플랜 + S4 예산 정상 조회
        let o_port = svc.get_global_portfolio(&owner.user.id, &ws_id)?;
        assert_eq!(o_port.plans.len(), 2);
        assert!(serde_json::to_string(&o_port)?.contains("777000000"));

        // 4. 플랜 아카이브 전환 시 활성 외부 공유 자동 일시중지 검증
        let share = svc.create_plan_share(
            &owner.user.id,
            &plan_a.id,
            &CreatePlanShareInput {
                label: "공개 링크".to_string(),
                mode: Some("live".to_string()),
                access_mode: Some("link".to_string()),
                password: None,
                permissions: None,
                screens: None,
                expires_at: None,
                max_views: None,
                include_ws_shortcut: false,
            },
            None,
        )?;
        svc.patch_plan_meta(
            &owner.user.id,
            &plan_a.id,
            &PatchPlanInput {
                lifecycle: Some("archived".to_string()),
                ..Default::default()
            },
            None,
        )?;
        assert!(matches!(
            svc.open_public_share(
                &share.share_token,
                &PublicShareOpenInput::default(),
                None,
                None
            ),
            Err(ServiceError::Gone {
                code: "share_unavailable",
                ..
            })
        ));
        Ok(())
    }
}
