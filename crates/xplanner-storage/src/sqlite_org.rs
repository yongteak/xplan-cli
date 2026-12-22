//! Wave 2 Group 03 SQLite 저장소 구현:
//! 워크스페이스 생성/수정/수명주기 · 팀/리소스(A3.4 연쇄 삭제)/S4 단가 · 플랜 수정/복제/가져오기 ·
//! 크로스플랜 전역 뷰 7종(D4/S4/비공개문서 격리) · 개인 Chrome(`current_seq` 무간섭).

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use uuid::Uuid;
use xplanner_domain::{
    redact_s4_financial_json, BulkUpsertResourcesInput, ClonePlanInput, CreateResourceInput,
    CreateTeamInput, CreateWorkspaceInput, GlobalHomeResponse, GlobalListResponse,
    GlobalPortfolioResponse, GlobalQueryParams, ImportPlanInput, ImportPlanResult,
    MemberProfileResponse, PatchPlanInput, PatchResourceInput, PatchTeamInput, PatchWorkspaceInput,
    PlanChromePayload, PlanChromeRecord, PlanSummary, ResourceRateRecord, ResourceRecord,
    TeamRecord, UpsertResourceRateInput, WorkspaceChromePayload, WorkspaceSummary,
};

use crate::sqlite::{map_sqlite_err, SqliteStorage};
use crate::StorageError;

/// 사용자의 접근 가능한 플랜 `(plan_id, plan_name, can_view_s4)` 목록을 D4 규칙으로 계산한다.
pub(crate) fn accessible_plans_for_user(
    conn: &Connection,
    workspace_id: &str,
    user_id: &str,
    now: &str,
) -> Result<Vec<(String, String, bool)>, StorageError> {
    let member_info: Option<(String, String)> = conn
        .query_row(
            "SELECT wm.role, wm.member_type
             FROM workspace_members wm
             JOIN workspaces w ON w.id = wm.workspace_id
             WHERE wm.workspace_id = ?1 AND wm.user_id = ?2
               AND wm.status = 'active' AND w.trashed_at IS NULL",
            params![workspace_id, user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let Some((_ws_role, member_type)) = member_info else {
        return Ok(Vec::new());
    };

    // PRD2 D4: private 플랜은 오직 명시적 미만료 plan_members 행이 있어야 콘텐츠 접근 가능.
    // workspace 공개 플랜은 정회원(member) 또는 명시적 plan_members에게 열람 허용.
    // S4(cost.view)는 오직 명시적 미만료 plan_members의 owner/admin 또는 cap_cost_view=1일 때만 true.
    let mut stmt = conn
        .prepare(
            "SELECT p.id, p.name,
                    CASE
                      WHEN pm.id IS NOT NULL
                           AND (pm.admin_grant_until IS NULL OR pm.admin_grant_until > ?4)
                           AND (pm.role IN ('owner','admin') OR pm.cap_cost_view = 1)
                        THEN 1
                      ELSE 0
                    END AS can_view_s4
             FROM plans p
             LEFT JOIN plan_members pm ON pm.plan_id = p.id AND pm.user_id = ?2
             WHERE p.workspace_id = ?1
               AND p.lifecycle <> 'trashed'
               AND (
                 (pm.id IS NOT NULL AND (pm.admin_grant_until IS NULL OR pm.admin_grant_until > ?4))
                 OR (p.visibility = 'workspace' AND ?3 = 'member')
               )
             ORDER BY p.updated_at DESC",
        )
        .map_err(map_sqlite_err)?;

    let rows = stmt
        .query_map(params![workspace_id, user_id, member_type, now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })
        .map_err(map_sqlite_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
}

pub(crate) fn query_workspace_teams(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<TeamRecord>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, name, description, leader_resource_id,
                    color, icon, created_at, updated_at
             FROM teams
             WHERE workspace_id = ?1 AND deleted_at IS NULL
             ORDER BY name ASC, created_at ASC",
        )
        .map_err(map_sqlite_err)?;
    let mut teams = stmt
        .query_map(params![workspace_id], |r| {
            Ok(TeamRecord {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                name: r.get(2)?,
                description: r.get(3)?,
                leader_resource_id: r.get(4)?,
                color: r.get(5)?,
                icon: r.get(6)?,
                member_resource_ids: Vec::new(),
                created_at: r.get(7)?,
                updated_at: r.get(8)?,
            })
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut mem_stmt = conn
        .prepare(
            "SELECT id, team_id FROM resources
             WHERE workspace_id = ?1 AND team_id IS NOT NULL AND deleted_at IS NULL
             ORDER BY display_name ASC",
        )
        .map_err(map_sqlite_err)?;
    let mut by_team: HashMap<String, Vec<String>> = HashMap::new();
    let pairs = mem_stmt
        .query_map(params![workspace_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(map_sqlite_err)?;
    for item in pairs {
        let (res_id, team_id) = item.map_err(map_sqlite_err)?;
        by_team.entry(team_id).or_default().push(res_id);
    }
    for team in &mut teams {
        if let Some(ids) = by_team.remove(&team.id) {
            team.member_resource_ids = ids;
        }
    }
    Ok(teams)
}

pub(crate) fn query_workspace_resources(
    conn: &Connection,
    workspace_id: &str,
) -> Result<Vec<ResourceRecord>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                    role_title, employment_type, grade, skills_json, notes,
                    is_active, account_deleted, created_at, updated_at
             FROM resources
             WHERE workspace_id = ?1 AND deleted_at IS NULL
             ORDER BY display_name ASC, created_at ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![workspace_id], row_to_resource)
        .map_err(map_sqlite_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
}

fn row_to_resource(r: &rusqlite::Row<'_>) -> rusqlite::Result<ResourceRecord> {
    let skills_raw: String = r.get(9)?;
    let skills: Vec<String> = serde_json::from_str(&skills_raw).unwrap_or_default();
    Ok(ResourceRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        team_id: r.get(2)?,
        linked_user_id: r.get(3)?,
        display_name: r.get(4)?,
        email: r.get(5)?,
        role_title: r.get(6)?,
        employment_type: r.get(7)?,
        grade: r.get(8)?,
        skills,
        notes: r.get(10)?,
        is_active: r.get::<_, i64>(11)? != 0,
        account_deleted: r.get::<_, i64>(12)? != 0,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn query_workspace_summary_for_user(
    conn: &Connection,
    workspace_id: &str,
    user_id: &str,
) -> Result<Option<WorkspaceSummary>, StorageError> {
    conn.query_row(
        "SELECT w.id, w.name, w.description, w.icon, w.color, w.image_url, w.template,
                wm.role, w.archived_at, w.trashed_at
         FROM workspaces w
         JOIN workspace_members wm ON wm.workspace_id = w.id
         WHERE w.id = ?1 AND wm.user_id = ?2 AND wm.status = 'active'",
        params![workspace_id, user_id],
        |r| {
            Ok(WorkspaceSummary {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                icon: r.get(3)?,
                color: r.get(4)?,
                image_url: r.get(5)?,
                template: r.get(6)?,
                role: r.get(7)?,
                archived_at: r.get(8)?,
                trashed_at: r.get(9)?,
            })
        },
    )
    .optional()
    .map_err(map_sqlite_err)
}

impl SqliteStorage {
    // =========================================================================
    // Workspace CRUD & Lifecycle
    // =========================================================================

    pub(crate) fn create_workspace_inner(
        &self,
        workspace_id: &str,
        member_id: &str,
        owner_user_id: &str,
        input: &CreateWorkspaceInput,
        now: &str,
    ) -> Result<WorkspaceSummary, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let template = input.template.as_deref().unwrap_or("empty");

        tx.execute(
            "INSERT INTO workspaces (
                id, name, description, icon, color, image_url, template, owner_user_id,
                policy_json, doc_templates_json, archived_at, trashed_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '{}', '[]', NULL, NULL, ?9, ?9)",
            params![
                workspace_id,
                input.name.trim(),
                input.description,
                input.icon,
                input.color,
                input.image_url,
                template,
                owner_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO workspace_members (
                id, workspace_id, user_id, role, member_type, status,
                open_plan_ids_json, active_plan_id, joined_at
             ) VALUES (?1, ?2, ?3, 'owner', 'member', 'active', '[]', NULL, ?4)",
            params![member_id, workspace_id, owner_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(WorkspaceSummary {
            id: workspace_id.to_string(),
            name: input.name.trim().to_string(),
            description: input.description.clone(),
            icon: input.icon.clone(),
            color: input.color.clone(),
            image_url: input.image_url.clone(),
            template: Some(template.to_string()),
            role: "owner".to_string(),
            archived_at: None,
            trashed_at: None,
        })
    }

    pub(crate) fn get_workspace_policy_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Value>, StorageError> {
        let conn = self.lock_conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT policy_json FROM workspaces WHERE id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        Ok(raw.map(|s| serde_json::from_str(&s).unwrap_or_else(|_| json!({}))))
    }

    pub(crate) fn patch_workspace_inner(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        input: &PatchWorkspaceInput,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError> {
        type WsCurRow = (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            String,
        );
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let cur: Option<WsCurRow> = tx
            .query_row(
                "SELECT name, description, icon, color, image_url, template,
                        policy_json, doc_templates_json
                 FROM workspaces WHERE id = ?1",
                params![workspace_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = cur else {
            return Ok(None);
        };

        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.0);
        let desc = input.description.as_ref().map_or(&cur.1, |v| v);
        let icon = input.icon.as_ref().map_or(&cur.2, |v| v);
        let color = input.color.as_ref().map_or(&cur.3, |v| v);
        let image_url = input.image_url.as_ref().map_or(&cur.4, |v| v);
        let template = input.template.as_deref().unwrap_or(&cur.5);
        let policy_json = input
            .policy
            .as_ref()
            .map_or_else(|| cur.6.clone(), Value::to_string);
        let doc_templates_json = input
            .doc_templates
            .as_ref()
            .map_or_else(|| cur.7.clone(), Value::to_string);

        tx.execute(
            "UPDATE workspaces
             SET name = ?2, description = ?3, icon = ?4, color = ?5, image_url = ?6,
                 template = ?7, policy_json = ?8, doc_templates_json = ?9, updated_at = ?10
             WHERE id = ?1",
            params![
                workspace_id,
                name,
                desc,
                icon,
                color,
                image_url,
                template,
                policy_json,
                doc_templates_json,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        if let Some(ref lc) = input.lifecycle {
            apply_workspace_lifecycle_sql(&tx, workspace_id, lc, now)?;
        }

        let summary = query_workspace_summary_for_user(&tx, workspace_id, actor_user_id)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(summary)
    }

    pub(crate) fn transition_workspace_lifecycle_inner(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        action: &str,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM workspaces WHERE id = ?1",
                params![workspace_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if exists == 0 {
            return Ok(None);
        }
        apply_workspace_lifecycle_sql(&tx, workspace_id, action, now)?;
        let summary = query_workspace_summary_for_user(&tx, workspace_id, actor_user_id)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(summary)
    }

    // =========================================================================
    // Teams CRUD & Members
    // =========================================================================

    pub(crate) fn list_workspace_teams_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<TeamRecord>, StorageError> {
        let conn = self.lock_conn();
        query_workspace_teams(&conn, workspace_id)
    }

    pub(crate) fn get_team_workspace_id_inner(
        &self,
        team_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT workspace_id FROM teams WHERE id = ?1 AND deleted_at IS NULL",
            params![team_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn create_team_inner(
        &self,
        workspace_id: &str,
        team_id: &str,
        input: &CreateTeamInput,
        now: &str,
    ) -> Result<TeamRecord, StorageError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO teams (
                id, workspace_id, name, description, leader_resource_id,
                color, icon, deleted_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?8)",
            params![
                team_id,
                workspace_id,
                input.name.trim(),
                input.description,
                input.leader_resource_id,
                input.color,
                input.icon,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        Ok(TeamRecord {
            id: team_id.to_string(),
            workspace_id: workspace_id.to_string(),
            name: input.name.trim().to_string(),
            description: input.description.clone(),
            leader_resource_id: input.leader_resource_id.clone(),
            color: input.color.clone(),
            icon: input.icon.clone(),
            member_resource_ids: Vec::new(),
            created_at: now.to_string(),
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn patch_team_inner(
        &self,
        team_id: &str,
        input: &PatchTeamInput,
        now: &str,
    ) -> Result<Option<TeamRecord>, StorageError> {
        let conn = self.lock_conn();
        let cur: Option<TeamRecord> = conn
            .query_row(
                "SELECT id, workspace_id, name, description, leader_resource_id,
                        color, icon, created_at, updated_at
                 FROM teams WHERE id = ?1 AND deleted_at IS NULL",
                params![team_id],
                |r| {
                    Ok(TeamRecord {
                        id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        name: r.get(2)?,
                        description: r.get(3)?,
                        leader_resource_id: r.get(4)?,
                        color: r.get(5)?,
                        icon: r.get(6)?,
                        member_resource_ids: Vec::new(),
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };
        if let Some(ref name) = input.name {
            if !name.trim().is_empty() {
                rec.name = name.trim().to_string();
            }
        }
        if let Some(ref desc) = input.description {
            rec.description.clone_from(desc);
        }
        if let Some(ref leader) = input.leader_resource_id {
            rec.leader_resource_id.clone_from(leader);
        }
        if let Some(ref color) = input.color {
            rec.color.clone_from(color);
        }
        if let Some(ref icon) = input.icon {
            rec.icon.clone_from(icon);
        }
        rec.updated_at = now.to_string();

        conn.execute(
            "UPDATE teams
             SET name = ?2, description = ?3, leader_resource_id = ?4,
                 color = ?5, icon = ?6, updated_at = ?7
             WHERE id = ?1",
            params![
                team_id,
                rec.name,
                rec.description,
                rec.leader_resource_id,
                rec.color,
                rec.icon,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let mut stmt = conn
            .prepare(
                "SELECT id FROM resources WHERE team_id = ?1 AND deleted_at IS NULL ORDER BY display_name ASC",
            )
            .map_err(map_sqlite_err)?;
        rec.member_resource_ids = stmt
            .query_map(params![team_id], |r| r.get(0))
            .map_err(map_sqlite_err)?
            .collect::<Result<Vec<String>, _>>()
            .map_err(map_sqlite_err)?;
        Ok(Some(rec))
    }

    pub(crate) fn delete_team_inner(&self, team_id: &str, now: &str) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE resources SET team_id = NULL, updated_at = ?2
             WHERE team_id = ?1 AND deleted_at IS NULL",
            params![team_id, now],
        )
        .map_err(map_sqlite_err)?;
        let changed = tx
            .execute(
                "UPDATE teams SET deleted_at = ?2, updated_at = ?2
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![team_id, now],
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn set_team_members_inner(
        &self,
        workspace_id: &str,
        team_id: &str,
        resource_ids: &[String],
        now: &str,
    ) -> Result<usize, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE resources SET team_id = NULL, updated_at = ?3
             WHERE workspace_id = ?1 AND team_id = ?2 AND deleted_at IS NULL",
            params![workspace_id, team_id, now],
        )
        .map_err(map_sqlite_err)?;

        let mut updated = 0usize;
        for rid in resource_ids {
            updated += tx
                .execute(
                    "UPDATE resources SET team_id = ?3, updated_at = ?4
                     WHERE id = ?1 AND workspace_id = ?2 AND deleted_at IS NULL",
                    params![rid, workspace_id, team_id, now],
                )
                .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(updated)
    }

    // =========================================================================
    // Resources CRUD, Bulk Upsert, A3.4 Cascade Delete & S4 Resource Rates
    // =========================================================================

    pub(crate) fn list_workspace_resources_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError> {
        let conn = self.lock_conn();
        query_workspace_resources(&conn, workspace_id)
    }

    pub(crate) fn get_resource_by_id_inner(
        &self,
        resource_id: &str,
    ) -> Result<Option<ResourceRecord>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                    role_title, employment_type, grade, skills_json, notes,
                    is_active, account_deleted, created_at, updated_at
             FROM resources WHERE id = ?1 AND deleted_at IS NULL",
            params![resource_id],
            row_to_resource,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn create_resource_inner(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &CreateResourceInput,
        now: &str,
    ) -> Result<ResourceRecord, StorageError> {
        let conn = self.lock_conn();
        let emp = input.employment_type.as_deref().unwrap_or("permanent");
        let skills = input.skills.clone().unwrap_or_default();
        let skills_json = serde_json::to_string(&skills).unwrap_or_else(|_| "[]".to_string());
        let active = input.is_active.unwrap_or(true);

        conn.execute(
            "INSERT INTO resources (
                id, workspace_id, team_id, linked_user_id, display_name, email,
                role_title, employment_type, grade, skills_json, notes,
                is_active, account_deleted, deleted_at, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, NULL, ?13, ?13)",
            params![
                resource_id,
                workspace_id,
                input.team_id,
                input.linked_user_id,
                input.display_name.trim(),
                input
                    .email
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase()),
                input.role_title,
                emp,
                input.grade,
                skills_json,
                input.notes,
                i64::from(active),
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        conn.query_row(
            "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                    role_title, employment_type, grade, skills_json, notes,
                    is_active, account_deleted, created_at, updated_at
             FROM resources WHERE id = ?1",
            params![resource_id],
            row_to_resource,
        )
        .map_err(map_sqlite_err)
    }

    pub(crate) fn bulk_upsert_resources_inner(
        &self,
        workspace_id: &str,
        input: &BulkUpsertResourcesInput,
        now: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let mut results = Vec::with_capacity(input.resources.len());

        for item in &input.resources {
            let rid = item
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| Uuid::now_v7().to_string());
            let emp = item.employment_type.as_deref().unwrap_or("permanent");
            let skills_json = serde_json::to_string(&item.skills.clone().unwrap_or_default())
                .unwrap_or_else(|_| "[]".to_string());
            let active = item.is_active.unwrap_or(true);
            let email = item.email.as_deref().map(|s| s.trim().to_ascii_lowercase());

            tx.execute(
                "INSERT INTO resources (
                    id, workspace_id, team_id, linked_user_id, display_name, email,
                    role_title, employment_type, grade, skills_json, notes,
                    is_active, account_deleted, deleted_at, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, NULL, ?13, ?13)
                 ON CONFLICT (id) DO UPDATE SET
                    team_id = COALESCE(excluded.team_id, resources.team_id),
                    linked_user_id = COALESCE(excluded.linked_user_id, resources.linked_user_id),
                    display_name = excluded.display_name,
                    email = COALESCE(excluded.email, resources.email),
                    role_title = COALESCE(excluded.role_title, resources.role_title),
                    employment_type = excluded.employment_type,
                    grade = COALESCE(excluded.grade, resources.grade),
                    skills_json = excluded.skills_json,
                    notes = COALESCE(excluded.notes, resources.notes),
                    is_active = excluded.is_active,
                    deleted_at = NULL,
                    updated_at = excluded.updated_at
                 WHERE resources.workspace_id = excluded.workspace_id",
                params![
                    rid,
                    workspace_id,
                    item.team_id,
                    item.linked_user_id,
                    item.display_name.trim(),
                    email,
                    item.role_title,
                    emp,
                    item.grade,
                    skills_json,
                    item.notes,
                    i64::from(active),
                    now
                ],
            )
            .map_err(map_sqlite_err)?;

            let rec = tx
                .query_row(
                    "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                            role_title, employment_type, grade, skills_json, notes,
                            is_active, account_deleted, created_at, updated_at
                     FROM resources WHERE id = ?1 AND workspace_id = ?2",
                    params![rid, workspace_id],
                    row_to_resource,
                )
                .optional()
                .map_err(map_sqlite_err)?
                .ok_or_else(|| {
                    StorageError::Conflict(format!(
                        "resource {rid}는 다른 워크스페이스에 속해 있어 갱신할 수 없습니다"
                    ))
                })?;
            results.push(rec);
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(results)
    }

    pub(crate) fn patch_resource_inner(
        &self,
        resource_id: &str,
        input: &PatchResourceInput,
        now: &str,
    ) -> Result<Option<ResourceRecord>, StorageError> {
        let conn = self.lock_conn();
        let cur = conn
            .query_row(
                "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                        role_title, employment_type, grade, skills_json, notes,
                        is_active, account_deleted, created_at, updated_at
                 FROM resources WHERE id = ?1 AND deleted_at IS NULL",
                params![resource_id],
                row_to_resource,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut rec) = cur else {
            return Ok(None);
        };

        if let Some(ref name) = input.display_name {
            if !name.trim().is_empty() {
                rec.display_name = name.trim().to_string();
            }
        }
        if let Some(ref tid) = input.team_id {
            rec.team_id.clone_from(tid);
        }
        if let Some(ref uid) = input.linked_user_id {
            rec.linked_user_id.clone_from(uid);
        }
        if let Some(ref em) = input.email {
            rec.email = em.as_deref().map(|s| s.trim().to_ascii_lowercase());
        }
        if let Some(ref rt) = input.role_title {
            rec.role_title.clone_from(rt);
        }
        if let Some(ref et) = input.employment_type {
            rec.employment_type.clone_from(et);
        }
        if let Some(ref gr) = input.grade {
            rec.grade.clone_from(gr);
        }
        if let Some(ref sk) = input.skills {
            rec.skills.clone_from(sk);
        }
        if let Some(ref nt) = input.notes {
            rec.notes.clone_from(nt);
        }
        if let Some(act) = input.is_active {
            rec.is_active = act;
        }
        rec.updated_at = now.to_string();

        let skills_json = serde_json::to_string(&rec.skills).unwrap_or_else(|_| "[]".to_string());
        conn.execute(
            "UPDATE resources
             SET team_id = ?2, linked_user_id = ?3, display_name = ?4, email = ?5,
                 role_title = ?6, employment_type = ?7, grade = ?8, skills_json = ?9,
                 notes = ?10, is_active = ?11, updated_at = ?12
             WHERE id = ?1",
            params![
                resource_id,
                rec.team_id,
                rec.linked_user_id,
                rec.display_name,
                rec.email,
                rec.role_title,
                rec.employment_type,
                rec.grade,
                skills_json,
                rec.notes,
                i64::from(rec.is_active),
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        Ok(Some(rec))
    }

    /// 리소스 삭제 + A3.4 연쇄 정리:
    /// `teams.leader_resource_id`, `wbs_tasks.assigned_resource_id`, `finance_solutions.assigned_resource_id`,
    /// `resource_assignments`, `finance_resource_rates`를 단일 ACID 트랜잭션으로 정리한다.
    pub(crate) fn delete_resource_cascade_inner(
        &self,
        resource_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let changed = tx
            .execute(
                "UPDATE resources SET deleted_at = ?2, is_active = 0, updated_at = ?2
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![resource_id, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Ok(false);
        }

        tx.execute(
            "UPDATE teams SET leader_resource_id = NULL, updated_at = ?2
             WHERE leader_resource_id = ?1",
            params![resource_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE wbs_tasks SET assigned_resource_id = NULL, updated_at = ?2
             WHERE assigned_resource_id = ?1 AND deleted_seq IS NULL",
            params![resource_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE finance_solutions SET assigned_resource_id = NULL, updated_at = ?2
             WHERE assigned_resource_id = ?1 AND deleted_seq IS NULL",
            params![resource_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "DELETE FROM finance_assignment_rates
             WHERE assignment_id IN (SELECT id FROM resource_assignments WHERE resource_id = ?1)",
            params![resource_id],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "DELETE FROM resource_assignments WHERE resource_id = ?1",
            params![resource_id],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "DELETE FROM finance_resource_rates WHERE resource_id = ?1",
            params![resource_id],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(true)
    }

    pub(crate) fn list_workspace_resource_rates_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRateRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT resource_id, workspace_id, default_monthly_rate, default_daily_rate,
                        currency, updated_at
                 FROM finance_resource_rates
                 WHERE workspace_id = ?1
                 ORDER BY resource_id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![workspace_id], |r| {
                Ok(ResourceRateRecord {
                    resource_id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    default_monthly_rate: r.get(2)?,
                    default_daily_rate: r.get(3)?,
                    currency: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn get_resource_rate_inner(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<Option<ResourceRateRecord>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT resource_id, workspace_id, default_monthly_rate, default_daily_rate,
                    currency, updated_at
             FROM finance_resource_rates
             WHERE workspace_id = ?1 AND resource_id = ?2",
            params![workspace_id, resource_id],
            |r| {
                Ok(ResourceRateRecord {
                    resource_id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    default_monthly_rate: r.get(2)?,
                    default_daily_rate: r.get(3)?,
                    currency: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn upsert_resource_rate_inner(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &UpsertResourceRateInput,
        now: &str,
    ) -> Result<ResourceRateRecord, StorageError> {
        let conn = self.lock_conn();
        let currency = input.currency.as_deref().unwrap_or("KRW");
        let owned: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM resources WHERE id = ?1 AND workspace_id = ?2",
                params![resource_id, workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if owned.is_none() {
            return Err(StorageError::NotFound(format!("resource {resource_id}")));
        }
        let changed = conn.execute(
            "INSERT INTO finance_resource_rates (
                resource_id, workspace_id, default_monthly_rate, default_daily_rate, currency, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (resource_id) DO UPDATE SET
                default_monthly_rate = excluded.default_monthly_rate,
                default_daily_rate = excluded.default_daily_rate,
                currency = excluded.currency,
                updated_at = excluded.updated_at
             WHERE finance_resource_rates.workspace_id = excluded.workspace_id",
            params![
                resource_id,
                workspace_id,
                input.default_monthly_rate,
                input.default_daily_rate,
                currency,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StorageError::Conflict(format!(
                "resource rate {resource_id}는 다른 워크스페이스에 속해 있어 갱신할 수 없습니다"
            )));
        }
        Ok(ResourceRateRecord {
            resource_id: resource_id.to_string(),
            workspace_id: workspace_id.to_string(),
            default_monthly_rate: input.default_monthly_rate,
            default_daily_rate: input.default_daily_rate,
            currency: currency.to_string(),
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn delete_resource_rate_inner(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "DELETE FROM finance_resource_rates WHERE workspace_id = ?1 AND resource_id = ?2",
                params![workspace_id, resource_id],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    // =========================================================================
    // Plan Meta, Lifecycle (auto-pause shares), Clone & Import
    // =========================================================================

    #[expect(
        clippy::too_many_lines,
        reason = "single ACID transaction updating plan metadata and pausing shares on archive/trash"
    )]
    pub(crate) fn patch_plan_meta_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        my_role: &str,
        cap_cost_view: bool,
        input: &PatchPlanInput,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError> {
        type PlanCurRow = (
            String,
            String,
            String,
            String,
            Option<String>,
            i64,
            String,
            String,
            String,
            String,
            Option<String>,
            i64,
        );
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let cur: Option<PlanCurRow> = tx
            .query_row(
                "SELECT workspace_id, name, lifecycle, visibility, status_override,
                        viewer_can_comment, start_date, status_date, calendar_json,
                        settings_json, active_baseline_snapshot_id, current_seq
                 FROM plans WHERE id = ?1",
                params![plan_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = cur else {
            return Ok(None);
        };

        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cur.1)
            .to_string();
        let lifecycle = input.lifecycle.clone().unwrap_or_else(|| cur.2.clone());
        let visibility = input.visibility.clone().unwrap_or_else(|| cur.3.clone());
        let status_override = input
            .status_override
            .as_ref()
            .map_or_else(|| cur.4.clone(), Clone::clone);
        let viewer_can_comment = input.viewer_can_comment.unwrap_or(cur.5 != 0);
        let start_date = input.start_date.clone().unwrap_or_else(|| cur.6.clone());
        let status_date = input.status_date.clone().unwrap_or_else(|| cur.7.clone());
        let calendar_json = input
            .calendar
            .as_ref()
            .map_or_else(|| cur.8.clone(), Value::to_string);
        let mut settings_val: Value = input.settings.clone().unwrap_or_else(|| {
            serde_json::from_str(&cur.9).unwrap_or_else(|_| serde_json::json!({}))
        });
        let baseline_id = match input.active_baseline_id.as_ref() {
            Some(explicit) => explicit
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            None => {
                if let Some(ref settings_in) = input.settings {
                    if let Some(val) = settings_in.get("activeBaselineId") {
                        val.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                    } else {
                        cur.10.clone()
                    }
                } else {
                    cur.10.clone()
                }
            }
        };
        if let Some(obj) = settings_val.as_object_mut() {
            match &baseline_id {
                Some(bid) => {
                    obj.insert("activeBaselineId".to_string(), Value::String(bid.clone()));
                }
                None => {
                    obj.insert("activeBaselineId".to_string(), Value::Null);
                }
            }
        }
        let settings_json = settings_val.to_string();

        let archived_at: Option<&str> = if lifecycle == "archived" {
            Some(now)
        } else {
            None
        };
        let trashed_at: Option<&str> = if lifecycle == "trashed" {
            Some(now)
        } else {
            None
        };

        tx.execute(
            "UPDATE plans
             SET name = ?2, lifecycle = ?3, visibility = ?4, status_override = ?5,
                 viewer_can_comment = ?6, start_date = ?7, status_date = ?8,
                 calendar_json = ?9, settings_json = ?10, active_baseline_snapshot_id = ?11,
                 archived_at = COALESCE(?12, CASE WHEN ?3 = 'active' THEN NULL ELSE archived_at END),
                 trashed_at = COALESCE(?13, CASE WHEN ?3 <> 'trashed' THEN NULL ELSE trashed_at END),
                 updated_by = ?14, updated_at = ?15
             WHERE id = ?1",
            params![
                plan_id,
                name,
                lifecycle,
                visibility,
                status_override,
                i64::from(viewer_can_comment),
                start_date,
                status_date,
                calendar_json,
                settings_json,
                baseline_id,
                archived_at,
                trashed_at,
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        // 아카이브/휴지통 전환 시 활성 외부 공유 링크 자동 일시중지
        if matches!(lifecycle.as_str(), "archived" | "trashed") {
            tx.execute(
                "UPDATE plan_shares SET paused_at = ?2, updated_at = ?2
                 WHERE plan_id = ?1 AND paused_at IS NULL AND revoked_at IS NULL",
                params![plan_id, now],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(PlanSummary {
            id: plan_id.to_string(),
            workspace_id: cur.0,
            name,
            lifecycle,
            visibility,
            status_override,
            viewer_can_comment,
            active_baseline_id: baseline_id,
            start_date,
            status_date,
            current_seq: cur.11,
            my_role: my_role.to_string(),
            cap_cost_view,
            updated_at: now.to_string(),
        }))
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "atomic deep clone of plan, WBS tasks/deps, and optional S4 budget"
    )]
    pub(crate) fn clone_plan_inner(
        &self,
        source_plan_id: &str,
        new_plan_id: &str,
        new_member_id: &str,
        actor_user_id: &str,
        input: &ClonePlanInput,
        allow_financials: bool,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError> {
        type SrcPlanRow = (String, String, String, String, String, String, String, i64);
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let src: Option<SrcPlanRow> = tx
            .query_row(
                "SELECT workspace_id, name, visibility, start_date, status_date,
                        calendar_json, settings_json, viewer_can_comment
                 FROM plans WHERE id = ?1 AND lifecycle <> 'trashed'",
                params![source_plan_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(src) = src else {
            return Ok(None);
        };

        let target_ws = input
            .target_workspace_id
            .as_deref()
            .unwrap_or(&src.0)
            .to_string();
        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("{} (복사본)", src.1), ToString::to_string);

        tx.execute(
            "INSERT INTO plans (
                id, workspace_id, name, lifecycle, visibility, viewer_can_comment,
                start_date, status_date, calendar_json, settings_json, current_seq,
                created_by, updated_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?10, ?11, ?11)",
            params![
                new_plan_id,
                target_ws,
                name,
                src.2,
                src.7,
                src.3,
                src.4,
                src.5,
                src.6,
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO plan_members (
                id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                cap_export, cap_share_create, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'owner', 1, 1, 1, 1, ?4, ?4)",
            params![new_member_id, new_plan_id, actor_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        // WBS 작업 복제 (ID 재매핑)
        let mut task_rows = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, parent_id, rank, name, duration, constraint_type, constraint_date,
                            constraint_auto, deadline, percent_complete, progress_method, weight,
                            assigned_resource_id, assignee_label, planned_mm, deliverable,
                            acceptance, note, external_ref, custom_code
                     FROM wbs_tasks WHERE plan_id = ?1 AND deleted_seq IS NULL",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![source_plan_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, f64>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, Option<f64>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, Option<f64>>(14)?,
                        r.get::<_, Option<String>>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                        r.get::<_, Option<String>>(18)?,
                        r.get::<_, Option<String>>(19)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                task_rows.push(item.map_err(map_sqlite_err)?);
            }
        }

        let mut id_map: HashMap<String, String> = HashMap::new();
        for row in &task_rows {
            id_map.insert(row.0.clone(), Uuid::now_v7().to_string());
        }
        // 1차 INSERT (parent_id = NULL) 후 2차 UPDATE로 FK 순서 보장
        for row in &task_rows {
            let new_tid = id_map.get(&row.0).cloned().unwrap_or_default();
            tx.execute(
                "INSERT INTO wbs_tasks (
                    id, plan_id, parent_id, rank, name, duration, constraint_type, constraint_date,
                    constraint_auto, deadline, percent_complete, progress_method, weight,
                    assigned_resource_id, assignee_label, planned_mm, deliverable,
                    acceptance, note, external_ref, custom_code, row_version, updated_seq, deleted_seq,
                    created_at, updated_at
                 ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, 1, 0, NULL, ?21, ?21)",
                params![
                    new_tid, new_plan_id, row.2, row.3, row.4, row.5, row.6, row.7, row.8,
                    row.9, row.10, row.11, row.12, row.13, row.14, row.15, row.16, row.17, row.18, row.19, now
                ],
            )
            .map_err(map_sqlite_err)?;
        }
        for row in &task_rows {
            if let Some(ref old_pid) = row.1 {
                if let (Some(new_tid), Some(new_pid)) = (id_map.get(&row.0), id_map.get(old_pid)) {
                    tx.execute(
                        "UPDATE wbs_tasks SET parent_id = ?2 WHERE id = ?1",
                        params![new_tid, new_pid],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }
        }

        // WBS 의존성 복제
        let mut dep_rows = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT predecessor_id, successor_id, dep_type, lag
                     FROM wbs_dependencies WHERE plan_id = ?1 AND deleted_seq IS NULL",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![source_plan_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                dep_rows.push(item.map_err(map_sqlite_err)?);
            }
        }
        for (pred, succ, dep_type, lag) in dep_rows {
            if let (Some(np), Some(ns)) = (id_map.get(&pred), id_map.get(&succ)) {
                tx.execute(
                    "INSERT INTO wbs_dependencies (
                        id, plan_id, predecessor_id, successor_id, dep_type, lag,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 0, NULL, ?7, ?7)",
                    params![
                        Uuid::now_v7().to_string(),
                        new_plan_id,
                        np,
                        ns,
                        dep_type,
                        lag,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
            }
        }

        if allow_financials && input.include_financials {
            tx.execute(
                "INSERT INTO finance_budgets (
                    plan_id, total_budget, target_labor_cost, target_solution_cost,
                    target_expense_cost, contingency_cost, currency, cost_options_json,
                    row_version, updated_seq, updated_at
                 )
                 SELECT ?2, total_budget, target_labor_cost, target_solution_cost,
                        target_expense_cost, contingency_cost, currency, cost_options_json,
                        1, 0, ?3
                 FROM finance_budgets WHERE plan_id = ?1",
                params![source_plan_id, new_plan_id, now],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(PlanSummary {
            id: new_plan_id.to_string(),
            workspace_id: target_ws,
            name,
            lifecycle: "active".to_string(),
            visibility: src.2,
            status_override: None,
            viewer_can_comment: src.7 != 0,
            active_baseline_id: None,
            start_date: src.3,
            status_date: src.4,
            current_seq: 0,
            my_role: "owner".to_string(),
            cap_cost_view: true,
            updated_at: now.to_string(),
        }))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single ACID transaction importing plan metadata and WBS tasks"
    )]
    pub(crate) fn import_plan_inner(
        &self,
        workspace_id: &str,
        plan_id: &str,
        member_id: &str,
        actor_user_id: &str,
        input: &ImportPlanInput,
        now: &str,
    ) -> Result<ImportPlanResult, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let name = input
            .meta
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("가져온 플랜");
        let start_date = input
            .meta
            .get("startDate")
            .and_then(Value::as_str)
            .unwrap_or("2026-01-01");
        let status_date = input
            .meta
            .get("statusDate")
            .and_then(Value::as_str)
            .unwrap_or(start_date);
        let visibility = input
            .meta
            .get("visibility")
            .and_then(Value::as_str)
            .filter(|v| matches!(*v, "private" | "workspace"))
            .unwrap_or("workspace");
        let calendar_json = input.body.get("calendar").map_or_else(
            || {
                r#"{"workingDays":[false,true,true,true,true,true,false],"holidays":[]}"#
                    .to_string()
            },
            Value::to_string,
        );
        let settings_json = input
            .body
            .get("settings")
            .map_or_else(|| "{}".to_string(), Value::to_string);

        tx.execute(
            "INSERT INTO plans (
                id, workspace_id, name, lifecycle, visibility, start_date, status_date,
                calendar_json, settings_json, current_seq, created_by, updated_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, 0, ?9, ?9, ?10, ?10)",
            params![
                plan_id,
                workspace_id,
                name,
                visibility,
                start_date,
                status_date,
                calendar_json,
                settings_json,
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO plan_members (
                id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                cap_export, cap_share_create, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'owner', 1, 1, 1, 1, ?4, ?4)",
            params![member_id, plan_id, actor_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        let mut seq = 0i64;
        if let Some(tasks) = input.body.get("tasks").and_then(Value::as_array) {
            for (idx, t) in tasks.iter().enumerate() {
                seq += 1;
                let tid = t
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| Uuid::now_v7().to_string(), ToString::to_string);
                let tname = t.get("name").and_then(Value::as_str).unwrap_or("작업");
                let dur = t
                    .get("duration")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
                    .max(0);
                let pct = t
                    .get("percentComplete")
                    .or_else(|| t.get("progress"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0)
                    .clamp(0.0, 100.0);
                let rank = format!("a{idx:04}");
                tx.execute(
                    "INSERT INTO wbs_tasks (
                        id, plan_id, parent_id, rank, name, duration, percent_complete,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                     ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, 1, ?7, NULL, ?8, ?8)",
                    params![tid, plan_id, rank, tname, dur, pct, seq, now],
                )
                .map_err(map_sqlite_err)?;
            }
        }
        tx.execute(
            "UPDATE plans SET current_seq = ?2 WHERE id = ?1",
            params![plan_id, seq],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(ImportPlanResult {
            plan_id: plan_id.to_string(),
            current_seq: seq,
            updated_at: now.to_string(),
        })
    }

    // =========================================================================
    // Cross-Plan Global Views (Strict D4 / Private Doc / S4 Enforcement)
    // =========================================================================

    pub(crate) fn query_global_tasks_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        let conn = self.lock_conn();
        let now = Utc::now().to_rfc3339();
        let accessible = accessible_plans_for_user(&conn, workspace_id, user_id, &now)?;
        let allowed_map: HashMap<String, String> = accessible
            .into_iter()
            .filter(|(pid, _, _)| query.plan_id.as_deref().is_none_or(|f| f == pid))
            .map(|(pid, pname, _)| (pid, pname))
            .collect();
        if allowed_map.is_empty() {
            return Ok(GlobalListResponse {
                items: Vec::new(),
                total: 0,
            });
        }

        let mut items = Vec::new();
        for (pid, pname) in &allowed_map {
            let mut stmt = conn
                .prepare(
                    "SELECT t.id, t.title, t.status, t.priority, t.due_date, t.updated_at, t.created_by, t.seq
                     FROM execution_tasks t
                     WHERE t.plan_id = ?1 AND t.deleted_seq IS NULL
                     ORDER BY t.updated_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![pid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<i64>>(7)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            let raw_tasks: Vec<_> = rows
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?;
            let plan_assignees = PlanAssignees::load(&conn, pid)?;
            for (tid, title, status, priority, due_date, updated_at, created_by, seq) in raw_tasks {
                let assignees = plan_assignees.tokens_for(&tid, seq);
                let val = json!({
                    "kind": "execution_task",
                    "id": tid,
                    "planId": pid,
                    "planName": pname,
                    "title": title,
                    "status": status,
                    "priority": priority,
                    "dueDate": due_date,
                    "createdBy": created_by,
                    "assignees": assignees,
                    "updatedAt": updated_at,
                });
                if matches_global_filter(&val, query) {
                    items.push(val);
                }
            }
        }

        // allowed_map은 HashMap이라 플랜 순회 순서가 호출마다 달라진다. 페이지 경계가 흔들리지 않게 정렬한다.
        items.sort_by(|a, b| {
            let key =
                |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            key(b, "updatedAt")
                .cmp(&key(a, "updatedAt"))
                .then_with(|| key(a, "id").cmp(&key(b, "id")))
        });
        Ok(paginate_global(items, query))
    }

    pub(crate) fn query_global_home_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalHomeResponse, StorageError> {
        let bootstrap = self.get_workspace_bootstrap_inner(workspace_id, user_id)?;
        let plans = bootstrap.map(|b| b.plans).unwrap_or_default();
        let activity = self.query_global_activity_inner(workspace_id, user_id, query)?;
        let active_plans = plans.iter().filter(|p| p.lifecycle == "active").count();
        Ok(GlobalHomeResponse {
            workspace_id: workspace_id.to_string(),
            plans,
            summary: json!({
                "activePlans": active_plans,
                "recentActivityCount": activity.total
            }),
            recent_activity: activity.items,
        })
    }

    pub(crate) fn query_global_portfolio_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<GlobalPortfolioResponse, StorageError> {
        let conn = self.lock_conn();
        let now = Utc::now().to_rfc3339();
        let accessible = accessible_plans_for_user(&conn, workspace_id, user_id, &now)?;
        let mut plans = Vec::with_capacity(accessible.len());
        let mut total_tasks = 0i64;
        let mut open_issues = 0i64;
        let mut any_s4 = false;
        let mut total_budget_sum = 0i64;

        for (pid, pname, can_view_s4) in accessible {
            let task_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM wbs_tasks WHERE plan_id = ?1 AND deleted_seq IS NULL",
                    params![pid],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            let avg_progress: f64 = conn
                .query_row(
                    "SELECT COALESCE(AVG(percent_complete), 0.0) FROM wbs_tasks
                     WHERE plan_id = ?1 AND deleted_seq IS NULL",
                    params![pid],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            let issue_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM records
                     WHERE plan_id = ?1 AND kind = 'issue' AND status IN ('open','inProgress')
                       AND deleted_seq IS NULL",
                    params![pid],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            total_tasks += task_count;
            open_issues += issue_count;

            let mut entry = json!({
                "planId": pid,
                "planName": pname,
                "taskCount": task_count,
                "progress": avg_progress.round(),
                "openIssueCount": issue_count,
                "canViewCost": can_view_s4,
            });
            // S4 격리: cost.view 보유 시에만 예산·실집행액 포함, 미보유 시 키 자체 미포함!
            if can_view_s4 {
                any_s4 = true;
                let budget: Option<i64> = conn
                    .query_row(
                        "SELECT total_budget FROM finance_budgets WHERE plan_id = ?1",
                        params![pid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(map_sqlite_err)?;
                let actual: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(amount), 0) FROM finance_cost_actuals
                         WHERE plan_id = ?1 AND deleted_seq IS NULL",
                        params![pid],
                        |r| r.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                total_budget_sum += budget.unwrap_or(0);
                if let Some(obj) = entry.as_object_mut() {
                    obj.insert("totalBudget".to_string(), json!(budget));
                    obj.insert("actualCost".to_string(), json!(actual));
                }
            }
            plans.push(entry);
        }

        let mut summary = json!({
            "planCount": plans.len(),
            "totalTasks": total_tasks,
            "openIssues": open_issues,
        });
        if any_s4 {
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("totalBudget".to_string(), json!(total_budget_sum));
            }
        }

        Ok(GlobalPortfolioResponse {
            workspace_id: workspace_id.to_string(),
            plans,
            summary,
        })
    }

    pub(crate) fn query_global_docs_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        let conn = self.lock_conn();
        let now = Utc::now().to_rfc3339();
        let accessible = accessible_plans_for_user(&conn, workspace_id, user_id, &now)?;
        let mut items = Vec::new();
        for (pid, pname, _) in accessible {
            if query.plan_id.as_deref().is_some_and(|f| f != pid) {
                continue;
            }
            let mut stmt = conn
                .prepare(
                    "SELECT id, seq, title, kind, visibility, author_user_id, held_at, updated_at
                     FROM documents
                     WHERE plan_id = ?1
                       AND deleted_seq IS NULL
                       AND (visibility = 'plan' OR author_user_id = ?2)
                     ORDER BY updated_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![pid, user_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "planId": pid,
                        "planName": pname,
                        "seq": r.get::<_, i64>(1)?,
                        "title": r.get::<_, String>(2)?,
                        "kind": r.get::<_, String>(3)?,
                        "visibility": r.get::<_, String>(4)?,
                        "authorUserId": r.get::<_, Option<String>>(5)?,
                        "heldAt": r.get::<_, Option<String>>(6)?,
                        "updatedAt": r.get::<_, String>(7)?,
                    }))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let val = item.map_err(map_sqlite_err)?;
                if matches_global_filter(&val, query) {
                    items.push(val);
                }
            }
        }
        Ok(paginate_global(items, query))
    }

    pub(crate) fn query_global_files_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        let conn = self.lock_conn();
        let now = Utc::now().to_rfc3339();
        let accessible = accessible_plans_for_user(&conn, workspace_id, user_id, &now)?;
        let mut items = Vec::new();
        for (pid, pname, _) in accessible {
            if query.plan_id.as_deref().is_some_and(|f| f != pid) {
                continue;
            }
            let mut stmt = conn
                .prepare(
                    "SELECT a.id, a.entity_type, a.entity_id, a.original_name,
                            a.mime_type, a.byte_size, a.uploaded_by, a.created_at
                     FROM attachments a
                     LEFT JOIN documents d ON a.entity_type = 'document' AND d.id = a.entity_id
                     WHERE a.plan_id = ?1
                       AND a.deleted_seq IS NULL
                       AND (a.entity_type <> 'document' OR d.visibility = 'plan' OR d.author_user_id = ?2)
                     ORDER BY a.created_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![pid, user_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "planId": pid,
                        "planName": pname,
                        "entityType": r.get::<_, String>(1)?,
                        "entityId": r.get::<_, String>(2)?,
                        "originalName": r.get::<_, String>(3)?,
                        "mimeType": r.get::<_, String>(4)?,
                        "byteSize": r.get::<_, i64>(5)?,
                        "uploadedBy": r.get::<_, Option<String>>(6)?,
                        "createdAt": r.get::<_, String>(7)?,
                    }))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let val = item.map_err(map_sqlite_err)?;
                if matches_global_filter(&val, query) {
                    items.push(val);
                }
            }
        }
        Ok(paginate_global(items, query))
    }

    pub(crate) fn query_global_activity_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        let conn = self.lock_conn();
        let now = Utc::now().to_rfc3339();
        let accessible = accessible_plans_for_user(&conn, workspace_id, user_id, &now)?;
        let mut items = Vec::new();
        for (pid, pname, can_view_s4) in accessible {
            if query.plan_id.as_deref().is_some_and(|f| f != pid) {
                continue;
            }
            let mut stmt = conn
                .prepare(
                    "SELECT seq, tx_id, actor_user_id, op_type, entity_type, entity_id,
                            sensitivity, created_at
                     FROM plan_op_logs
                     WHERE plan_id = ?1
                     ORDER BY seq DESC
                     LIMIT 100",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![pid], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let (seq, tx_id, actor, op_type, etype, eid, sens, created_at) =
                    item.map_err(map_sqlite_err)?;
                if sens == "s4_financial" && !can_view_s4 {
                    continue;
                }
                if sens == "private_doc" && actor.as_deref() != Some(user_id) {
                    continue;
                }
                items.push(json!({
                    "planId": pid,
                    "planName": pname,
                    "seq": seq,
                    "txId": tx_id,
                    "actorUserId": actor,
                    "opType": op_type,
                    "entityType": etype,
                    "entityId": eid,
                    "createdAt": created_at,
                }));
            }
        }
        items.sort_by(|a, b| {
            let ta = a.get("createdAt").and_then(Value::as_str).unwrap_or("");
            let tb = b.get("createdAt").and_then(Value::as_str).unwrap_or("");
            tb.cmp(ta)
        });
        Ok(paginate_global(items, query))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "aggregates member profile, linked resource, accessible assignments, and tasks"
    )]
    pub(crate) fn query_member_profile_inner(
        &self,
        workspace_id: &str,
        viewer_user_id: &str,
        target_user_id: &str,
    ) -> Result<Option<MemberProfileResponse>, StorageError> {
        let conn = self.lock_conn();
        let member: Option<(String, String, String)> = conn
            .query_row(
                "SELECT u.email, u.display_name, wm.role
                 FROM workspace_members wm
                 JOIN users u ON u.id = wm.user_id
                 WHERE wm.workspace_id = ?1 AND wm.user_id = ?2
                   AND wm.status IN ('active','suspended')",
                params![workspace_id, target_user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((email, display_name, role)) = member else {
            return Ok(None);
        };

        let resource = conn
            .query_row(
                "SELECT id, workspace_id, team_id, linked_user_id, display_name, email,
                        role_title, employment_type, grade, skills_json, notes,
                        is_active, account_deleted, created_at, updated_at
                 FROM resources
                 WHERE workspace_id = ?1 AND linked_user_id = ?2 AND deleted_at IS NULL
                 LIMIT 1",
                params![workspace_id, target_user_id],
                row_to_resource,
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let now = Utc::now().to_rfc3339();
        let accessible: HashSet<String> =
            accessible_plans_for_user(&conn, workspace_id, viewer_user_id, &now)?
                .into_iter()
                .map(|(pid, _, _)| pid)
                .collect();

        let mut assignments = Vec::new();
        if let Some(ref res) = resource {
            let mut stmt = conn
                .prepare(
                    "SELECT id, plan_id, project_role, start_date, end_date, allocation_ratio, planned_mm
                     FROM resource_assignments
                     WHERE resource_id = ?1 AND deleted_seq IS NULL",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![res.id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, f64>(5)?,
                        r.get::<_, f64>(6)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                let (id, pid, prole, sd, ed, ratio, mm) = item.map_err(map_sqlite_err)?;
                if accessible.contains(&pid) {
                    assignments.push(json!({
                        "id": id,
                        "planId": pid,
                        "projectRole": prole,
                        "startDate": sd,
                        "endDate": ed,
                        "allocationRatio": ratio,
                        "plannedMm": mm,
                    }));
                }
            }
        }

        let mut tasks = Vec::new();
        for pid in &accessible {
            let mut stmt = conn
                .prepare(
                    "SELECT et.id, et.title, et.status, et.due_date
                     FROM execution_tasks et
                     WHERE et.plan_id = ?1
                       AND et.deleted_seq IS NULL
                       AND EXISTS (
                         SELECT 1 FROM entity_assignees ea
                         WHERE ea.plan_id = et.plan_id
                           AND ea.entity_type = 'execution_task'
                           AND ea.entity_id = et.id
                           AND ea.deleted_seq IS NULL
                           AND (
                             ea.assignee_ref = ?2
                             OR ea.assignee_ref IN (
                               SELECT r.id FROM resources r
                               WHERE r.workspace_id = ?3
                                 AND r.linked_user_id = ?2
                                 AND r.deleted_at IS NULL
                             )
                           )
                       )",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![pid, target_user_id, workspace_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "planId": pid,
                        "title": r.get::<_, String>(1)?,
                        "status": r.get::<_, String>(2)?,
                        "dueDate": r.get::<_, Option<String>>(3)?,
                    }))
                })
                .map_err(map_sqlite_err)?;
            for item in rows {
                tasks.push(item.map_err(map_sqlite_err)?);
            }
        }

        Ok(Some(MemberProfileResponse {
            user_id: target_user_id.to_string(),
            email: Some(email),
            display_name,
            role,
            resource,
            assignments,
            tasks,
            activity: Vec::new(),
        }))
    }

    // =========================================================================
    // Personal Chrome (STRICT INVARIANT: MUST NOT BUMP plans.current_seq!)
    // =========================================================================

    pub(crate) fn get_plan_chrome_inner(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanChromeRecord, StorageError> {
        let conn = self.lock_conn();
        let row: Option<(String, Option<String>, String, String)> = conn
            .query_row(
                "SELECT collapsed_json, last_tab, ui_json, updated_at
                 FROM plan_user_chrome WHERE plan_id = ?1 AND user_id = ?2",
                params![plan_id, user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if let Some((collapsed_raw, last_tab, ui_raw, updated_at)) = row {
            Ok(PlanChromeRecord {
                plan_id: plan_id.to_string(),
                collapsed: serde_json::from_str(&collapsed_raw).unwrap_or_default(),
                last_tab,
                ui: serde_json::from_str(&ui_raw).unwrap_or_else(|_| json!({})),
                updated_at,
            })
        } else {
            Ok(PlanChromeRecord {
                plan_id: plan_id.to_string(),
                collapsed: Vec::new(),
                last_tab: None,
                ui: json!({}),
                updated_at: String::new(),
            })
        }
    }

    pub(crate) fn put_plan_chrome_inner(
        &self,
        plan_id: &str,
        user_id: &str,
        payload: &PlanChromePayload,
        now: &str,
    ) -> Result<PlanChromeRecord, StorageError> {
        let cur = self.get_plan_chrome_inner(plan_id, user_id)?;
        let conn = self.lock_conn();
        let collapsed = payload.collapsed.clone().unwrap_or(cur.collapsed);
        let last_tab = payload.last_tab.clone().or(cur.last_tab);
        let mut ui = payload.ui.clone().unwrap_or(cur.ui);
        redact_s4_financial_json(&mut ui);

        let collapsed_json = serde_json::to_string(&collapsed).unwrap_or_else(|_| "[]".to_string());
        let ui_json = ui.to_string();

        // 개인 Chrome만 갱신 — plans.current_seq 절대 건드리지 않음!
        conn.execute(
            "INSERT INTO plan_user_chrome (plan_id, user_id, collapsed_json, last_tab, ui_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (plan_id, user_id) DO UPDATE SET
               collapsed_json = excluded.collapsed_json,
               last_tab = excluded.last_tab,
               ui_json = excluded.ui_json,
               updated_at = excluded.updated_at",
            params![plan_id, user_id, collapsed_json, last_tab, ui_json, now],
        )
        .map_err(map_sqlite_err)?;

        Ok(PlanChromeRecord {
            plan_id: plan_id.to_string(),
            collapsed,
            last_tab,
            ui,
            updated_at: now.to_string(),
        })
    }

    pub(crate) fn put_workspace_my_chrome_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        payload: &WorkspaceChromePayload,
    ) -> Result<WorkspaceChromePayload, StorageError> {
        let conn = self.lock_conn();
        let open_json =
            serde_json::to_string(&payload.open_plan_ids).unwrap_or_else(|_| "[]".to_string());
        conn.execute(
            "UPDATE workspace_members
             SET open_plan_ids_json = ?3, active_plan_id = ?4
             WHERE workspace_id = ?1 AND user_id = ?2 AND status = 'active'",
            params![workspace_id, user_id, open_json, payload.active_plan_id],
        )
        .map_err(map_sqlite_err)?;
        Ok(payload.clone())
    }
}

fn apply_workspace_lifecycle_sql(
    tx: &rusqlite::Transaction<'_>,
    workspace_id: &str,
    action: &str,
    now: &str,
) -> Result<(), StorageError> {
    match action {
        "archive" | "archived" => {
            tx.execute(
                "UPDATE workspaces SET archived_at = ?2, updated_at = ?2 WHERE id = ?1",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
        }
        "restore" | "active" => {
            tx.execute(
                "UPDATE workspaces SET archived_at = NULL, updated_at = ?2 WHERE id = ?1",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
        }
        "trash" | "trashed" => {
            tx.execute(
                "UPDATE workspaces SET trashed_at = ?2, updated_at = ?2 WHERE id = ?1",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "UPDATE plan_shares SET paused_at = ?2, updated_at = ?2
                 WHERE workspace_id = ?1 AND paused_at IS NULL AND revoked_at IS NULL",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
        }
        "restore-trash" => {
            tx.execute(
                "UPDATE workspaces SET trashed_at = NULL, updated_at = ?2 WHERE id = ?1",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
        }
        _ => {}
    }
    Ok(())
}

/// 플랜 하나의 실행 작업 담당자 행을 한 번에 읽어 작업별로 조회한다.
/// 담당자 `entity_id`는 작업 ULID이거나 `TASK-{seq}` 휴먼 키(대소문자 무관)일 수 있다.
struct PlanAssignees {
    rows: Vec<[Option<String>; 4]>,
    by_entity_id: HashMap<String, Vec<usize>>,
    by_upper_entity_id: HashMap<String, Vec<usize>>,
}

impl PlanAssignees {
    fn load(conn: &rusqlite::Connection, plan_id: &str) -> Result<Self, StorageError> {
        let mut stmt = conn
            .prepare(
                "SELECT ea.entity_id, ea.assignee_ref, r.display_name, r.linked_user_id, u.display_name
                 FROM entity_assignees ea
                 LEFT JOIN resources r
                   ON r.id = ea.assignee_ref
                  AND r.workspace_id = (SELECT p.workspace_id FROM plans p WHERE p.id = ?1)
                  AND r.deleted_at IS NULL
                 LEFT JOIN users u ON u.id = ea.assignee_ref
                 WHERE ea.plan_id = ?1
                   AND ea.entity_type = 'execution_task'
                   AND ea.deleted_seq IS NULL",
            )
            .map_err(map_sqlite_err)?;
        let fetched = stmt
            .query_map(params![plan_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    [
                        Some(r.get::<_, String>(1)?),
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ],
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Self {
            rows: Vec::new(),
            by_entity_id: HashMap::new(),
            by_upper_entity_id: HashMap::new(),
        };
        for row in fetched {
            let (entity_id, tokens) = row.map_err(map_sqlite_err)?;
            let idx = out.rows.len();
            out.rows.push(tokens);
            out.by_upper_entity_id
                .entry(entity_id.to_ascii_uppercase())
                .or_default()
                .push(idx);
            out.by_entity_id.entry(entity_id).or_default().push(idx);
        }
        Ok(out)
    }

    fn tokens_for(&self, task_id: &str, task_seq: Option<i64>) -> Vec<String> {
        let by_key = task_seq.and_then(|s| self.by_upper_entity_id.get(&format!("TASK-{s}")));
        let mut tokens: Vec<String> = Vec::new();
        for idx in self
            .by_entity_id
            .get(task_id)
            .into_iter()
            .chain(by_key)
            .flatten()
        {
            let Some(row) = self.rows.get(*idx) else {
                continue;
            };
            for s in row.iter().flatten() {
                if !s.is_empty() && !tokens.contains(s) {
                    tokens.push(s.clone());
                }
            }
        }
        tokens
    }
}

fn matches_global_filter(val: &Value, query: &GlobalQueryParams) -> bool {
    if let Some(ref st) = query.status {
        if val.get("status").and_then(Value::as_str) != Some(st.as_str()) {
            return false;
        }
    }
    if let Some(ref assignee) = query.assignee {
        let needle = assignee.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            let matched = val
                .get("assignees")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.to_ascii_lowercase() == needle))
                })
                || val
                    .get("createdBy")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.to_ascii_lowercase() == needle);
            if !matched {
                return false;
            }
        }
    }
    if let Some(ref q) = query.q {
        let needle = q.trim().to_ascii_lowercase();
        if !needle.is_empty() {
            let hay = val
                .get("title")
                .or_else(|| val.get("originalName"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if !hay.contains(&needle) {
                return false;
            }
        }
    }
    true
}

fn paginate_global(items: Vec<Value>, query: &GlobalQueryParams) -> GlobalListResponse {
    let total = items.len();
    let offset = usize::try_from(query.offset.unwrap_or(0)).unwrap_or(0);
    let limit = usize::try_from(query.limit.unwrap_or(100).clamp(1, 500)).unwrap_or(100);
    let page = items.into_iter().skip(offset).take(limit).collect();
    GlobalListResponse { items: page, total }
}
