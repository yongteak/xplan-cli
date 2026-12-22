use std::collections::HashMap;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use xplanner_domain::invariants::{
    collect_subtree_ids, is_ancestor_or_descendant, validate_new_dependency, validate_wbs_reparent,
};
use xplanner_domain::{
    compute_wbs_outline_keys, format_document_key, format_execution_task_key, format_intake_key,
    format_record_key, parse_human_key, validate_custom_code, AttachmentEntityType, AttachmentMeta,
    CapabilityWorkspaceInfo, CommentRecord, ConflictPolicy, DocumentSummary, DomainCommand,
    ExecutionTaskRecord, IntakeItem, MutationApplyResult, MutationBatch, MutationDryRunResult,
    OpLogEntry, ParsedHumanKey, PlanAccessContext, PlanChangesResponse, PlanCoreResponse,
    PlanLifecycle, PlanRole, PlanSummary, RecordItem, ResolveKeyResponse, Sensitivity,
    StorageProvider, WbsDependencyRecord, WbsTaskRecord, WorkspaceBootstrapResponse,
    WorkspaceChromePayload, WorkspaceRole, WorkspaceSummary,
};

use crate::sqlite::{map_sqlite_err, SqliteStorage};
use crate::sqlite_org::{query_workspace_resources, query_workspace_teams};
use crate::StorageError;

impl SqliteStorage {
    pub(crate) fn list_user_workspaces_inner(
        &self,
        user_id: &str,
    ) -> Result<Vec<WorkspaceSummary>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT w.id, w.name, w.description, w.icon, w.color, w.image_url, w.template,
                        wm.role, w.archived_at, w.trashed_at
                 FROM workspaces w
                 JOIN workspace_members wm ON wm.workspace_id = w.id
                 WHERE wm.user_id = ?1
                   AND wm.status = 'active'
                   AND w.trashed_at IS NULL
                 ORDER BY w.created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![user_id], |r| {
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
            })
            .map_err(map_sqlite_err)?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sqlite_err)?);
        }
        Ok(out)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "aggregates workspace bootstrap metadata, policy, teams, resources, plans, and personal chrome"
    )]
    pub(crate) fn get_workspace_bootstrap_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<WorkspaceBootstrapResponse>, StorageError> {
        let conn = self.lock_conn();
        let ws = conn
            .query_row(
                "SELECT w.id, w.name, w.description, w.icon, w.color, w.image_url, w.template,
                        wm.role, w.archived_at, w.trashed_at, wm.member_type,
                        w.policy_json, w.doc_templates_json, wm.open_plan_ids_json, wm.active_plan_id
                 FROM workspaces w
                 JOIN workspace_members wm ON wm.workspace_id = w.id
                 WHERE w.id = ?1
                   AND wm.user_id = ?2
                   AND wm.status = 'active'
                   AND w.trashed_at IS NULL",
                params![workspace_id, user_id],
                |r| {
                    Ok((
                        WorkspaceSummary {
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
                        },
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                        r.get::<_, Option<String>>(14)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((workspace, member_type, policy_raw, tpl_raw, open_raw, active_plan_id)) = ws
        else {
            return Ok(None);
        };

        let now = Utc::now().to_rfc3339();
        // PRD2 D4: 비멤버 워크스페이스 owner/admin은 private 플랜에서 PlanRole::Owner/Admin이나
        // cap_cost_view=true를 절대 자동 획득하지 않는다. 메타 목록에서만 workspaceAdmin으로 표시한다.
        let mut stmt = conn
            .prepare(
                "SELECT p.id, p.workspace_id, p.name, p.lifecycle, p.visibility,
                        p.status_override, p.viewer_can_comment, p.active_baseline_snapshot_id,
                        p.start_date, p.status_date, p.current_seq,
                        CASE
                          WHEN pm.id IS NOT NULL AND (pm.admin_grant_until IS NULL OR pm.admin_grant_until > ?5)
                            THEN pm.role
                          WHEN p.visibility = 'workspace' AND ?4 = 'member'
                            THEN 'viewer'
                          ELSE 'workspaceAdmin'
                        END AS my_role,
                        CASE
                          WHEN pm.id IS NOT NULL AND (pm.admin_grant_until IS NULL OR pm.admin_grant_until > ?5)
                            THEN pm.cap_cost_view
                          ELSE 0
                        END AS cap_cost_view,
                        p.updated_at
                 FROM plans p
                 LEFT JOIN plan_members pm ON pm.plan_id = p.id AND pm.user_id = ?2
                 WHERE p.workspace_id = ?1
                   AND p.lifecycle <> 'trashed'
                   AND (
                     (pm.id IS NOT NULL AND (pm.admin_grant_until IS NULL OR pm.admin_grant_until > ?5))
                     OR (p.visibility = 'workspace' AND ?4 = 'member')
                     OR ?3 IN ('owner','admin')
                   )
                 ORDER BY p.updated_at DESC",
            )
            .map_err(map_sqlite_err)?;

        let rows = stmt
            .query_map(
                params![workspace_id, user_id, workspace.role, member_type, now],
                |r| {
                    Ok(PlanSummary {
                        id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        name: r.get(2)?,
                        lifecycle: r.get(3)?,
                        visibility: r.get(4)?,
                        status_override: r.get(5)?,
                        viewer_can_comment: r.get::<_, i64>(6)? != 0,
                        active_baseline_id: r.get(7)?,
                        start_date: r.get(8)?,
                        status_date: r.get(9)?,
                        current_seq: r.get(10)?,
                        my_role: r.get(11)?,
                        cap_cost_view: r.get::<_, i64>(12)? != 0,
                        updated_at: r.get(13)?,
                    })
                },
            )
            .map_err(map_sqlite_err)?;

        let mut plans = Vec::new();
        for item in rows {
            plans.push(item.map_err(map_sqlite_err)?);
        }

        let is_guest = member_type == "guest" || workspace.role == "guest";
        let teams = if is_guest {
            Vec::new()
        } else {
            query_workspace_teams(&conn, workspace_id)?
        };
        let resources = if is_guest {
            Vec::new()
        } else {
            query_workspace_resources(&conn, workspace_id)?
        };
        let open_plan_ids: Vec<String> = serde_json::from_str(&open_raw).unwrap_or_default();
        let role = workspace.role.clone();

        Ok(Some(WorkspaceBootstrapResponse {
            workspace,
            plans,
            policy: serde_json::from_str(&policy_raw).unwrap_or_else(|_| json!({})),
            doc_templates: serde_json::from_str(&tpl_raw).unwrap_or_else(|_| json!([])),
            teams,
            resources,
            role,
            chrome: Some(WorkspaceChromePayload {
                open_plan_ids,
                active_plan_id,
            }),
        }))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit domain fields for plan creation"
    )]
    pub(crate) fn create_plan_inner(
        &self,
        plan_id: &str,
        workspace_id: &str,
        owner_user_id: &str,
        plan_member_id: &str,
        name: &str,
        visibility: &str,
        start_date: &str,
        status_date: &str,
        now: &str,
    ) -> Result<PlanSummary, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO plans (
                id, workspace_id, name, lifecycle, visibility, start_date, status_date,
                current_seq, created_by, updated_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, 0, ?7, ?7, ?8, ?8)",
            params![
                plan_id,
                workspace_id,
                name,
                visibility,
                start_date,
                status_date,
                owner_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO plan_members (
                id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                cap_export, cap_share_create, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'owner', 1, 1, 1, 1, ?4, ?4)",
            params![plan_member_id, plan_id, owner_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;

        Ok(PlanSummary {
            id: plan_id.to_string(),
            workspace_id: workspace_id.to_string(),
            name: name.to_string(),
            lifecycle: "active".to_string(),
            visibility: visibility.to_string(),
            status_override: None,
            viewer_can_comment: false,
            active_baseline_id: None,
            start_date: start_date.to_string(),
            status_date: status_date.to_string(),
            current_seq: 0,
            my_role: "owner".to_string(),
            cap_cost_view: true,
            updated_at: now.to_string(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates workspace, visibility, plan membership, and break-glass expiration cleanly"
    )]
    pub(crate) fn get_plan_access_context_inner(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Option<PlanAccessContext>, StorageError> {
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT p.workspace_id, p.id, p.lifecycle, p.visibility, p.viewer_can_comment,
                        p.settings_json, w.archived_at, w.trashed_at,
                        wm.role, wm.member_type, wm.status,
                        pm.role, pm.cap_cost_view, pm.cap_baseline_approve,
                        pm.cap_export, pm.cap_share_create, pm.admin_grant_until
                 FROM plans p
                 JOIN workspaces w ON w.id = p.workspace_id
                 LEFT JOIN workspace_members wm ON wm.workspace_id = p.workspace_id AND wm.user_id = ?2
                 LEFT JOIN plan_members pm ON pm.plan_id = p.id AND pm.user_id = ?2
                 WHERE p.id = ?1",
                params![plan_id, user_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, Option<String>>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<i64>>(12)?,
                        r.get::<_, Option<i64>>(13)?,
                        r.get::<_, Option<i64>>(14)?,
                        r.get::<_, Option<i64>>(15)?,
                        r.get::<_, Option<String>>(16)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some(tuple) = row else {
            return Ok(None);
        };

        // 휴지통에 들어간 워크스페이스 차단
        if tuple.7.is_some() {
            return Ok(None);
        }

        // 활성 워크스페이스 멤버십 필수 (suspended/left/removed 차단)
        let Some(ws_role_raw) = tuple.8 else {
            return Ok(None);
        };
        if tuple.10.as_deref() != Some("active") {
            return Ok(None);
        }

        let ws_role = WorkspaceRole::parse(&ws_role_raw)?;
        let member_type = tuple.9.as_deref().unwrap_or("guest");
        let visibility = tuple.3.as_str();
        let viewer_can_comment = tuple.4 != 0;
        let record_confirm_by_editor = serde_json::from_str::<Value>(&tuple.5)
            .ok()
            .and_then(|v| v.get("recordConfirmByEditor").and_then(Value::as_bool))
            .unwrap_or(false);

        let now = Utc::now().to_rfc3339();
        let workspace_default_role = if visibility == "workspace" && member_type == "member" {
            Some(PlanRole::Viewer)
        } else {
            None
        };

        // PRD2 D4 & X19:
        // - private 플랜은 명시적 plan_members 행(또는 미만료 break-glass 행)이 없으면
        //   워크스페이스 owner/admin이라도 콘텐츠 접근과 cap_cost_view가 절대 자동 부여되지 않는다.
        // - admin_grant_until이 만료된 break-glass 행은 즉시 회수된다(기본 역할 없으면 None).
        // - workspace 공개 플랜의 비멤버 정회원은 최대 Viewer(모든 능력 플래그 false)만 허용된다.
        let (
            plan_role,
            base_plan_role,
            cap_cost_view,
            cap_baseline,
            cap_export,
            cap_share,
            grant_until,
        ) = if let Some(pm_role_raw) = tuple.11 {
            let grant_until = tuple.16;
            let is_expired = grant_until
                .as_deref()
                .is_some_and(|until| until <= now.as_str());
            if is_expired {
                if let Some(ws_default) = workspace_default_role {
                    (ws_default, None, false, false, false, false, None)
                } else {
                    return Ok(None);
                }
            } else {
                (
                    PlanRole::parse(&pm_role_raw)?,
                    workspace_default_role,
                    tuple.12.unwrap_or(0) != 0,
                    tuple.13.unwrap_or(0) != 0,
                    tuple.14.unwrap_or(0) != 0,
                    tuple.15.unwrap_or(0) != 0,
                    grant_until,
                )
            }
        } else if let Some(ws_default) = workspace_default_role {
            (ws_default, None, false, false, false, false, None)
        } else {
            return Ok(None);
        };

        Ok(Some(PlanAccessContext {
            workspace_id: tuple.0,
            plan_id: tuple.1,
            lifecycle: PlanLifecycle::parse(&tuple.2)?,
            workspace_archived: tuple.6.is_some(),
            workspace_role: ws_role,
            plan_role,
            base_plan_role,
            cap_cost_view,
            cap_baseline_approve: cap_baseline,
            cap_export,
            cap_share_create: cap_share,
            viewer_can_comment,
            record_confirm_by_editor,
            admin_grant_until: grant_until,
        }))
    }

    pub(crate) fn list_plan_attachments_inner(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<AttachmentMeta>, StorageError> {
        let conn = self.lock_conn();
        query_attachments(
            &conn,
            "SELECT a.id, a.plan_id, a.entity_type, a.entity_id,
                    a.storage_provider, a.storage_bucket, a.storage_key,
                    a.original_name, a.mime_type, a.byte_size, a.sha256,
                    a.uploaded_by, a.updated_seq, a.deleted_seq, a.purged_at, a.created_at
             FROM attachments a
             WHERE a.plan_id = ?1 AND a.deleted_seq IS NULL
               AND NOT (
                   a.entity_type = 'document'
                   AND EXISTS (
                       SELECT 1 FROM documents d
                       WHERE d.id = a.entity_id AND d.plan_id = a.plan_id
                         AND d.visibility = 'private'
                         AND (d.author_user_id IS NULL OR d.author_user_id <> ?2)
                   )
               )
             ORDER BY a.created_at DESC",
            params![plan_id, viewer_user_id],
        )
    }

    pub(crate) fn insert_attachment_with_op_log_inner(
        &self,
        meta: &AttachmentMeta,
        tx_id: &str,
        actor_user_id: &str,
    ) -> Result<i64, StorageError> {
        let byte_size = i64::try_from(meta.byte_size)
            .map_err(|_| StorageError::Database("파일 크기가 i64 범위를 초과합니다".to_string()))?;

        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let next_seq = bump_plan_seq(&tx, &meta.plan_id, actor_user_id, &meta.created_at)?;
        tx.execute(
            "INSERT INTO attachments (
                id, plan_id, entity_type, entity_id,
                storage_provider, storage_bucket, storage_key,
                original_name, mime_type, byte_size, sha256,
                uploaded_by, updated_seq, deleted_seq, purged_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, NULL, ?14)",
            params![
                meta.id,
                meta.plan_id,
                meta.entity_type.as_str(),
                meta.entity_id,
                meta.storage_provider.as_str(),
                meta.storage_bucket,
                meta.storage_key,
                meta.original_name,
                meta.mime_type,
                byte_size,
                meta.sha256,
                meta.uploaded_by,
                next_seq,
                meta.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;

        let after_json = json!({
            "id": meta.id,
            "originalName": meta.original_name,
            "mimeType": meta.mime_type,
            "byteSize": meta.byte_size,
            "storageProvider": meta.storage_provider.as_str()
        })
        .to_string();

        let sensitivity = if meta.entity_type == AttachmentEntityType::Document
            && is_private_doc_tx(&tx, &meta.plan_id, &meta.entity_id)?
        {
            "private_doc"
        } else {
            "normal"
        };

        insert_op_log(
            &tx,
            &meta.plan_id,
            next_seq,
            tx_id,
            None,
            actor_user_id,
            "attachment.upload",
            "attachment",
            &meta.id,
            &["originalName", "byteSize"],
            None,
            Some(&after_json),
            sensitivity,
            &meta.created_at,
        )?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(next_seq)
    }

    pub(crate) fn soft_delete_attachment_with_op_log_inner(
        &self,
        plan_id: &str,
        attachment_id: &str,
        tx_id: &str,
        actor_user_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT original_name, entity_type, entity_id
                 FROM attachments WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![attachment_id, plan_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((original_name, entity_type, entity_id)) = existing else {
            return Ok(None);
        };

        let next_seq = bump_plan_seq(&tx, plan_id, actor_user_id, now)?;
        tx.execute(
            "UPDATE attachments SET deleted_seq = ?3, updated_seq = ?3 WHERE id = ?1 AND plan_id = ?2",
            params![attachment_id, plan_id, next_seq],
        )
        .map_err(map_sqlite_err)?;

        let sensitivity =
            if entity_type == "document" && is_private_doc_tx(&tx, plan_id, &entity_id)? {
                "private_doc"
            } else {
                "normal"
            };
        let before = json!({ "originalName": original_name }).to_string();
        let after = json!({ "deletedSeq": next_seq }).to_string();
        insert_op_log(
            &tx,
            plan_id,
            next_seq,
            tx_id,
            None,
            actor_user_id,
            "attachment.delete",
            "attachment",
            attachment_id,
            &["deletedSeq"],
            Some(&before),
            Some(&after),
            sensitivity,
            now,
        )?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(next_seq))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "loads plan metadata, WBS tasks with outline human keys, dependencies, and user chrome in one read"
    )]
    pub(crate) fn get_plan_core_inner(
        &self,
        plan_id: &str,
        user_id: &str,
        access: PlanAccessContext,
    ) -> Result<Option<PlanCoreResponse>, StorageError> {
        let conn = self.lock_conn();
        let plan_row = conn
            .query_row(
                "SELECT id, workspace_id, name, lifecycle, visibility, start_date, status_date,
                        calendar_json, settings_json, current_seq, updated_at,
                        status_override, active_baseline_snapshot_id
                 FROM plans WHERE id = ?1",
                params![plan_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, Option<String>>(11)?,
                        r.get::<_, Option<String>>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some(p) = plan_row else {
            return Ok(None);
        };

        let calendar: Value = serde_json::from_str(&p.7)
            .map_err(|e| StorageError::Database(format!("calendar_json 파싱 실패: {e}")))?;
        let mut settings: Value = serde_json::from_str(&p.8)
            .map_err(|e| StorageError::Database(format!("settings_json 파싱 실패: {e}")))?;
        let resolved_baseline_id = p.12.clone().or_else(|| {
            settings
                .get("activeBaselineId")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        });
        if let Some(obj) = settings.as_object_mut() {
            match &resolved_baseline_id {
                Some(bid) => {
                    obj.insert("activeBaselineId".to_string(), Value::String(bid.clone()));
                }
                None => {
                    obj.entry("activeBaselineId".to_string())
                        .or_insert(Value::Null);
                }
            }
        }

        let mut tasks = query_wbs_tasks(
            &conn,
            "SELECT id, plan_id, parent_id, rank, name, duration,
                    constraint_type, constraint_date, constraint_auto, deadline,
                    percent_complete, progress_method, weight, assigned_resource_id,
                    assignee_label, planned_mm, deliverable, acceptance, note, external_ref,
                    custom_code,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM wbs_tasks
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY COALESCE(parent_id, ''), rank ASC, id ASC",
            params![plan_id],
        )?;
        attach_wbs_human_keys(&mut tasks);

        let dependencies = query_wbs_dependencies(
            &conn,
            "SELECT id, plan_id, predecessor_id, successor_id, dep_type, lag,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM wbs_dependencies
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY id ASC",
            params![plan_id],
        )?;

        let user_chrome = conn
            .query_row(
                "SELECT collapsed_json, last_tab, ui_json FROM plan_user_chrome
                 WHERE plan_id = ?1 AND user_id = ?2",
                params![plan_id, user_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?
            .map(|(collapsed, last_tab, ui)| {
                json!({
                    "collapsed": serde_json::from_str::<Value>(&collapsed).unwrap_or_else(|_| json!([])),
                    "lastTab": last_tab,
                    "ui": serde_json::from_str::<Value>(&ui).unwrap_or_else(|_| json!({})),
                })
            });

        let summary = PlanSummary {
            id: p.0,
            workspace_id: p.1,
            name: p.2,
            lifecycle: p.3,
            visibility: p.4,
            status_override: p.11,
            viewer_can_comment: access.viewer_can_comment,
            active_baseline_id: resolved_baseline_id,
            start_date: p.5,
            status_date: p.6,
            current_seq: p.9,
            my_role: access.plan_role.as_str().to_string(),
            cap_cost_view: access.cap_cost_view,
            updated_at: p.10,
        };

        Ok(Some(PlanCoreResponse {
            plan: summary,
            calendar,
            settings,
            current_seq: p.9,
            access,
            tasks,
            dependencies,
            user_chrome,
        }))
    }

    pub(crate) fn apply_mutation_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationApplyResult, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let outcome =
            execute_mutation_batch_tx(&tx, plan_id, actor_user_id, batch, conflict_policy, now)?;
        if outcome.deduplicated {
            tx.rollback().map_err(map_sqlite_err)?;
        } else {
            tx.commit().map_err(map_sqlite_err)?;
        }

        Ok(MutationApplyResult {
            plan_id: plan_id.to_string(),
            tx_id: outcome.tx_id,
            applied_seq: outcome.final_seq,
            deduplicated: outcome.deduplicated,
            applied_ops: outcome.applied_ops,
            pruned_dependency_ids: outcome.pruned_dependency_ids,
        })
    }

    pub(crate) fn dry_run_mutation_batch_inner(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationDryRunResult, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let outcome =
            execute_mutation_batch_tx(&tx, plan_id, actor_user_id, batch, conflict_policy, now)?;
        // INV-CLI-03 & ASM-06: dryRun=true 트랜잭션은 항상 명시적 롤백하여 DB 상태를 0-바이트 불변으로 유지한다.
        tx.rollback().map_err(map_sqlite_err)?;

        Ok(MutationDryRunResult {
            dry_run: true,
            plan_id: plan_id.to_string(),
            tx_id: outcome.tx_id,
            current_seq: outcome.initial_seq,
            expected_next_seq: outcome.final_seq,
            deduplicated: outcome.deduplicated,
            would_create: outcome.would_create,
            would_update: outcome.would_update,
            would_delete: outcome.would_delete,
            would_create_deps: outcome.would_create_deps,
            would_update_deps: outcome.would_update_deps,
            would_delete_deps: outcome.would_delete_deps,
            pruned_dependency_ids: outcome.pruned_dependency_ids,
            warnings: outcome.warnings,
            violations: Vec::new(),
        })
    }

    pub(crate) fn get_workspace_capability_info_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<CapabilityWorkspaceInfo>, StorageError> {
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT w.id, wm.role, wm.member_type, w.policy_json
                 FROM workspaces w
                 JOIN workspace_members wm ON wm.workspace_id = w.id
                 WHERE w.id = ?1
                   AND wm.user_id = ?2
                   AND wm.status = 'active'
                   AND w.trashed_at IS NULL",
                params![workspace_id, user_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some((id, role, member_type, policy_raw)) = row else {
            return Ok(None);
        };
        let policy: Value = serde_json::from_str(&policy_raw).unwrap_or_else(|_| json!({}));
        let self_rate_visible = policy
            .get("selfRateVisible")
            .or_else(|| policy.get("self_rate_visible"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Some(CapabilityWorkspaceInfo {
            id,
            role,
            member_type,
            self_rate_visible,
        }))
    }

    pub(crate) fn get_plan_visibility_inner(
        &self,
        plan_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT visibility FROM plans WHERE id = ?1",
            params![plan_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "resolves all 5 entity families cleanly with deterministic WBS outline and private doc isolation"
    )]
    pub(crate) fn resolve_human_key_inner(
        &self,
        plan_id: &str,
        key: &ParsedHumanKey,
        raw_key: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<ResolveKeyResponse>, StorageError> {
        let conn = self.lock_conn();
        match key {
            ParsedHumanKey::WbsOutline(segments) => {
                let target_outline = format!(
                    "WBS-{}",
                    segments
                        .iter()
                        .map(usize::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                );
                let wbs_rows = load_active_wbs_for_resolve(&conn, plan_id)?;
                let tuples: Vec<(String, Option<String>, String)> = wbs_rows
                    .iter()
                    .map(|r| (r.id.clone(), r.parent_id.clone(), r.rank.clone()))
                    .collect();
                let outline_map = compute_wbs_outline_keys(&tuples);

                // 정확 raw id 우선 매칭
                if let Some(exact) = wbs_rows.iter().find(|r| r.id == raw_key) {
                    let outline = outline_map.get(&exact.id).cloned().unwrap_or_default();
                    let human_key = exact.custom_code.clone().unwrap_or(outline);
                    return Ok(vec![ResolveKeyResponse {
                        plan_id: plan_id.to_string(),
                        key: raw_key.to_string(),
                        entity_type: "wbs_task".to_string(),
                        entity_id: exact.id.clone(),
                        human_key,
                        title: exact.name.clone(),
                        kind: None,
                        custom_code: exact.custom_code.clone(),
                        row_version: Some(exact.row_version),
                    }]);
                }

                let mut matches = Vec::new();
                for row in wbs_rows {
                    let outline = outline_map.get(&row.id).cloned().unwrap_or_default();
                    let matches_outline = outline == target_outline;
                    let matches_custom = row
                        .custom_code
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(&target_outline));
                    if matches_outline || matches_custom {
                        let human_key = row.custom_code.clone().unwrap_or(outline);
                        matches.push(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "wbs_task".to_string(),
                            entity_id: row.id,
                            human_key,
                            title: row.name,
                            kind: None,
                            custom_code: row.custom_code,
                            row_version: Some(row.row_version),
                        });
                    }
                }
                Ok(matches)
            }
            ParsedHumanKey::WbsCustomCode(code) => {
                let wbs_rows = load_active_wbs_for_resolve(&conn, plan_id)?;
                let tuples: Vec<(String, Option<String>, String)> = wbs_rows
                    .iter()
                    .map(|r| (r.id.clone(), r.parent_id.clone(), r.rank.clone()))
                    .collect();
                let outline_map = compute_wbs_outline_keys(&tuples);

                // 정확 raw id 우선 매칭 (예: wbs-ms-05, t1)
                if let Some(exact) = wbs_rows.iter().find(|r| r.id == raw_key) {
                    let human_key = exact
                        .custom_code
                        .clone()
                        .or_else(|| outline_map.get(&exact.id).cloned())
                        .unwrap_or_else(|| exact.id.clone());
                    return Ok(vec![ResolveKeyResponse {
                        plan_id: plan_id.to_string(),
                        key: raw_key.to_string(),
                        entity_type: "wbs_task".to_string(),
                        entity_id: exact.id.clone(),
                        human_key,
                        title: exact.name.clone(),
                        kind: None,
                        custom_code: exact.custom_code.clone(),
                        row_version: Some(exact.row_version),
                    }]);
                }

                let mut matches = Vec::new();
                for row in wbs_rows {
                    if row
                        .custom_code
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(code))
                    {
                        let human_key = row
                            .custom_code
                            .clone()
                            .or_else(|| outline_map.get(&row.id).cloned())
                            .unwrap_or_else(|| code.clone());
                        matches.push(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "wbs_task".to_string(),
                            entity_id: row.id,
                            human_key,
                            title: row.name,
                            kind: None,
                            custom_code: row.custom_code,
                            row_version: Some(row.row_version),
                        });
                    }
                }
                Ok(matches)
            }
            ParsedHumanKey::WbsRawId(raw_id) => {
                let wbs_rows = load_active_wbs_for_resolve(&conn, plan_id)?;
                let tuples: Vec<(String, Option<String>, String)> = wbs_rows
                    .iter()
                    .map(|r| (r.id.clone(), r.parent_id.clone(), r.rank.clone()))
                    .collect();
                let outline_map = compute_wbs_outline_keys(&tuples);

                let mut matches = Vec::new();
                for row in wbs_rows {
                    if row.id == *raw_id {
                        let human_key = row
                            .custom_code
                            .clone()
                            .or_else(|| outline_map.get(&row.id).cloned())
                            .unwrap_or_else(|| row.id.clone());
                        matches.push(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "wbs_task".to_string(),
                            entity_id: row.id,
                            human_key,
                            title: row.name,
                            kind: None,
                            custom_code: row.custom_code,
                            row_version: Some(row.row_version),
                        });
                    }
                }
                Ok(matches)
            }
            ParsedHumanKey::ExecutionTask(seq) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, title, row_version
                         FROM execution_tasks
                         WHERE plan_id = ?1 AND seq = ?2 AND deleted_seq IS NULL
                         ORDER BY id ASC",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![plan_id, seq], |r| {
                        Ok(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "execution_task".to_string(),
                            entity_id: r.get(0)?,
                            human_key: format_execution_task_key(*seq),
                            title: r.get(1)?,
                            kind: None,
                            custom_code: None,
                            row_version: Some(r.get(2)?),
                        })
                    })
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
            }
            ParsedHumanKey::Record { kind, seq } => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, title, row_version
                         FROM records
                         WHERE plan_id = ?1 AND kind = ?2 AND seq = ?3 AND deleted_seq IS NULL
                         ORDER BY id ASC",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![plan_id, kind, seq], |r| {
                        Ok(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "record".to_string(),
                            entity_id: r.get(0)?,
                            human_key: format_record_key(kind, *seq),
                            title: r.get(1)?,
                            kind: Some((*kind).to_string()),
                            custom_code: None,
                            row_version: Some(r.get(2)?),
                        })
                    })
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
            }
            ParsedHumanKey::Intake(seq) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, title, row_version
                         FROM intakes
                         WHERE plan_id = ?1 AND seq = ?2 AND deleted_seq IS NULL
                         ORDER BY id ASC",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![plan_id, seq], |r| {
                        Ok(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "intake".to_string(),
                            entity_id: r.get(0)?,
                            human_key: format_intake_key(*seq),
                            title: r.get(1)?,
                            kind: None,
                            custom_code: None,
                            row_version: Some(r.get(2)?),
                        })
                    })
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
            }
            ParsedHumanKey::Document(seq) => {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, title, kind, row_version
                         FROM documents
                         WHERE plan_id = ?1 AND seq = ?2
                           AND deleted_seq IS NULL
                           AND (visibility = 'plan' OR author_user_id = ?3)
                         ORDER BY id ASC",
                    )
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map(params![plan_id, seq, viewer_user_id], |r| {
                        Ok(ResolveKeyResponse {
                            plan_id: plan_id.to_string(),
                            key: raw_key.to_string(),
                            entity_type: "document".to_string(),
                            entity_id: r.get(0)?,
                            human_key: format_document_key(*seq),
                            title: r.get(1)?,
                            kind: Some(r.get(2)?),
                            custom_code: None,
                            row_version: Some(r.get(3)?),
                        })
                    })
                    .map_err(map_sqlite_err)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "aggregates incremental delta queries and sensitivity filtering"
    )]
    pub(crate) fn get_plan_changes_inner(
        &self,
        plan_id: &str,
        since_seq: i64,
        can_view_s4: bool,
        viewer_user_id: &str,
    ) -> Result<PlanChangesResponse, StorageError> {
        let conn = self.lock_conn();
        let latest_seq: i64 = conn
            .query_row(
                "SELECT current_seq FROM plans WHERE id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        let mut tasks = query_wbs_tasks(
            &conn,
            "SELECT id, plan_id, parent_id, rank, name, duration,
                    constraint_type, constraint_date, constraint_auto, deadline,
                    percent_complete, progress_method, weight, assigned_resource_id,
                    assignee_label, planned_mm, deliverable, acceptance, note, external_ref,
                    custom_code,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM wbs_tasks
             WHERE plan_id = ?1 AND updated_seq > ?2
             ORDER BY updated_seq ASC",
            params![plan_id, since_seq],
        )?;
        if !tasks.is_empty() {
            let active_rows = load_active_wbs_for_resolve(&conn, plan_id)?;
            let tuples: Vec<(String, Option<String>, String)> = active_rows
                .iter()
                .map(|r| (r.id.clone(), r.parent_id.clone(), r.rank.clone()))
                .collect();
            let outline_map = compute_wbs_outline_keys(&tuples);
            for task in &mut tasks {
                if task.deleted_seq.is_none() {
                    task.human_key = task
                        .custom_code
                        .clone()
                        .or_else(|| outline_map.get(&task.id).cloned());
                }
            }
        }

        let dependencies = query_wbs_dependencies(
            &conn,
            "SELECT id, plan_id, predecessor_id, successor_id, dep_type, lag,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM wbs_dependencies
             WHERE plan_id = ?1 AND updated_seq > ?2
             ORDER BY updated_seq ASC",
            params![plan_id, since_seq],
        )?;

        let attachments = query_attachments(
            &conn,
            "SELECT a.id, a.plan_id, a.entity_type, a.entity_id,
                    a.storage_provider, a.storage_bucket, a.storage_key,
                    a.original_name, a.mime_type, a.byte_size, a.sha256,
                    a.uploaded_by, a.updated_seq, a.deleted_seq, a.purged_at, a.created_at
             FROM attachments a
             WHERE a.plan_id = ?1 AND a.updated_seq > ?2
               AND NOT (
                   a.entity_type = 'document'
                   AND EXISTS (
                       SELECT 1 FROM documents d
                       WHERE d.id = a.entity_id AND d.plan_id = a.plan_id
                         AND d.visibility = 'private'
                         AND (d.author_user_id IS NULL OR d.author_user_id <> ?3)
                   )
               )
             ORDER BY a.updated_seq ASC",
            params![plan_id, since_seq, viewer_user_id],
        )?;

        let mut stmt = conn
            .prepare(
                "SELECT plan_id, seq, tx_id, client_op_id, actor_user_id,
                        op_type, entity_type, entity_id, changed_fields,
                        before_json, after_json, sensitivity, created_at
                 FROM plan_op_logs
                 WHERE plan_id = ?1 AND seq > ?2
                 ORDER BY seq ASC",
            )
            .map_err(map_sqlite_err)?;

        let rows = stmt
            .query_map(params![plan_id, since_seq], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                ))
            })
            .map_err(map_sqlite_err)?;

        let mut op_logs = Vec::new();
        for item in rows {
            let t = item.map_err(map_sqlite_err)?;
            let sensitivity = match t.11.as_str() {
                "s4_financial" => Sensitivity::S4Financial,
                "private_doc" => Sensitivity::PrivateDoc,
                _ => Sensitivity::Normal,
            };

            if sensitivity == Sensitivity::S4Financial && !can_view_s4 {
                continue;
            }
            if sensitivity == Sensitivity::PrivateDoc && t.4.as_deref() != Some(viewer_user_id) {
                continue;
            }

            let changed_fields: Vec<String> = serde_json::from_str(&t.8).unwrap_or_default();
            let before_json = t.9.and_then(|s| serde_json::from_str(&s).ok());
            let after_json = t.10.and_then(|s| serde_json::from_str(&s).ok());

            op_logs.push(OpLogEntry {
                plan_id: t.0,
                seq: t.1,
                tx_id: t.2,
                client_op_id: t.3,
                actor_user_id: t.4,
                op_type: t.5,
                entity_type: t.6,
                entity_id: t.7,
                changed_fields,
                before_json,
                after_json,
                sensitivity,
                created_at: t.12,
            });
        }

        let domain_changes = query_domain_changes_since(&conn, plan_id, since_seq, viewer_user_id)?;

        Ok(PlanChangesResponse {
            plan_id: plan_id.to_string(),
            since_seq,
            latest_seq,
            tasks,
            dependencies,
            attachments,
            execution_tasks: domain_changes.execution_tasks,
            records: domain_changes.records,
            intakes: domain_changes.intakes,
            documents: domain_changes.documents,
            comments: domain_changes.comments,
            op_logs,
        })
    }

    /// Contributor 진척률 전용 패치 권한 확인용: 해당 WBS 작업이 사용자에게 배정되었는지 검사한다.
    pub(crate) fn is_wbs_task_assigned_to_user_inner(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let resolved_id = resolve_wbs_task_id_conn(&conn, plan_id, task_id)?
            .unwrap_or_else(|| task_id.to_string());
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM wbs_tasks wt
                 LEFT JOIN resources r
                   ON r.id = wt.assigned_resource_id
                  AND r.workspace_id = (SELECT p.workspace_id FROM plans p WHERE p.id = ?2)
                  AND r.deleted_at IS NULL
                 LEFT JOIN users u ON u.id = ?3
                 WHERE wt.id = ?1 AND wt.plan_id = ?2 AND wt.deleted_seq IS NULL
                   AND (
                     r.linked_user_id = ?3
                     OR wt.assignee_label = ?3
                     OR (u.display_name IS NOT NULL AND wt.assignee_label = u.display_name)
                     OR (u.email IS NOT NULL AND LOWER(wt.assignee_label) = LOWER(u.email))
                   )",
                params![resolved_id, plan_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Ok(count > 0)
    }
}

/// WBS 작업 키(정확 원시 `id`, `customCode`, 아웃라인 번호 `WBS-1.1`)를 정규 `wbs_tasks.id`로 해석한다.
///
/// - 1순위: 정확 원시 `id` 일치 (Soft Delete 포함 — `ENTITY_DELETED` 충돌 판별 유지)
/// - 2순위: 활성 WBS `custom_code`(대소문자 무시) 또는 아웃라인 번호(`WBS-1.1`)
/// - 타 엔티티 키(`TASK-1`, `ISSUE-1` 등)는 교차 엔티티 가드로 `DomainError::Validation` 반환.
fn resolve_wbs_task_id_conn(
    conn: &Connection,
    plan_id: &str,
    raw_key: &str,
) -> Result<Option<String>, StorageError> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let exact: Option<String> = conn
        .query_row(
            "SELECT id FROM wbs_tasks WHERE plan_id = ?1 AND id = ?2",
            params![plan_id, trimmed],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    if exact.is_some() {
        return Ok(exact);
    }

    let Ok(parsed) = parse_human_key(trimmed) else {
        return Ok(None);
    };

    match parsed {
        ParsedHumanKey::WbsRawId(_) => Ok(None),
        ParsedHumanKey::WbsCustomCode(code) => {
            let rows = load_active_wbs_for_resolve(conn, plan_id)?;
            let matched: Vec<String> = rows
                .into_iter()
                .filter(|r| {
                    r.custom_code
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(&code))
                })
                .map(|r| r.id)
                .collect();
            match matched.len() {
                0 => Ok(None),
                1 => Ok(matched.into_iter().next()),
                n => Err(StorageError::Conflict(format!(
                    "AMBIGUOUS_KEY: WBS key '{trimmed}' matched {n} tasks; specify raw task id or unique customCode"
                ))),
            }
        }
        ParsedHumanKey::WbsOutline(segments) => {
            let target_outline = format!(
                "WBS-{}",
                segments
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(".")
            );
            let rows = load_active_wbs_for_resolve(conn, plan_id)?;
            let tuples: Vec<(String, Option<String>, String)> = rows
                .iter()
                .map(|r| (r.id.clone(), r.parent_id.clone(), r.rank.clone()))
                .collect();
            let outline_map = compute_wbs_outline_keys(&tuples);
            let matched: Vec<String> = rows
                .into_iter()
                .filter(|r| {
                    let outline = outline_map.get(&r.id).map_or("", String::as_str);
                    outline == target_outline
                        || r.custom_code
                            .as_deref()
                            .is_some_and(|c| c.eq_ignore_ascii_case(&target_outline))
                })
                .map(|r| r.id)
                .collect();
            match matched.len() {
                0 => Ok(None),
                1 => Ok(matched.into_iter().next()),
                n => Err(StorageError::Conflict(format!(
                    "AMBIGUOUS_KEY: WBS key '{trimmed}' matched {n} tasks; specify raw task id or unique customCode"
                ))),
            }
        }
        other => Err(StorageError::Domain(
            xplanner_domain::DomainError::Validation(format!(
                "Expected a WBS task key, but got {} key '{trimmed}'",
                other.entity_type()
            )),
        )),
    }
}

pub(crate) fn bump_plan_seq(
    tx: &Connection,
    plan_id: &str,
    actor_user_id: &str,
    now: &str,
) -> Result<i64, StorageError> {
    let current: i64 = tx
        .query_row(
            "SELECT current_seq FROM plans WHERE id = ?1",
            params![plan_id],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    let next = current + 1;
    tx.execute(
        "UPDATE plans SET current_seq = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?1",
        params![plan_id, next, actor_user_id, now],
    )
    .map_err(map_sqlite_err)?;
    Ok(next)
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps directly to plan_op_logs columns"
)]
pub(crate) fn insert_op_log(
    tx: &Connection,
    plan_id: &str,
    seq: i64,
    tx_id: &str,
    client_op_id: Option<&str>,
    actor_user_id: &str,
    op_type: &str,
    entity_type: &str,
    entity_id: &str,
    changed_fields: &[&str],
    before_json: Option<&str>,
    after_json: Option<&str>,
    sensitivity: &str,
    created_at: &str,
) -> Result<(), StorageError> {
    let changed_json =
        serde_json::to_string(changed_fields).map_err(|e| StorageError::Database(e.to_string()))?;
    tx.execute(
        "INSERT INTO plan_op_logs (
            plan_id, seq, tx_id, client_op_id, actor_user_id,
            op_type, entity_type, entity_id, changed_fields,
            before_json, after_json, sensitivity, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            plan_id,
            seq,
            tx_id,
            client_op_id,
            actor_user_id,
            op_type,
            entity_type,
            entity_id,
            changed_json,
            before_json,
            after_json,
            sensitivity,
            created_at
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn load_active_parent_map(
    tx: &Connection,
    plan_id: &str,
) -> Result<HashMap<String, Option<String>>, StorageError> {
    let mut stmt = tx
        .prepare("SELECT id, parent_id FROM wbs_tasks WHERE plan_id = ?1 AND deleted_seq IS NULL")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![plan_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .map_err(map_sqlite_err)?;
    let mut map = HashMap::new();
    for item in rows {
        let (id, pid) = item.map_err(map_sqlite_err)?;
        map.insert(id, pid);
    }
    Ok(map)
}

fn load_active_deps(
    tx: &Connection,
    plan_id: &str,
) -> Result<Vec<(String, String, String)>, StorageError> {
    let mut stmt = tx
        .prepare(
            "SELECT id, predecessor_id, successor_id FROM wbs_dependencies
             WHERE plan_id = ?1 AND deleted_seq IS NULL",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![plan_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sqlite_err)?);
    }
    Ok(out)
}

fn load_single_wbs_task(
    tx: &Connection,
    plan_id: &str,
    task_id: &str,
) -> Result<Option<WbsTaskRecord>, StorageError> {
    let mut list = query_wbs_tasks(
        tx,
        "SELECT id, plan_id, parent_id, rank, name, duration,
                constraint_type, constraint_date, constraint_auto, deadline,
                percent_complete, progress_method, weight, assigned_resource_id,
                assignee_label, planned_mm, deliverable, acceptance, note, external_ref,
                custom_code,
                row_version, updated_seq, deleted_seq, created_at, updated_at
         FROM wbs_tasks
         WHERE plan_id = ?1 AND id = ?2",
        params![plan_id, task_id],
    )?;
    Ok(list.pop())
}

fn query_wbs_tasks<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<WbsTaskRecord>, StorageError> {
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params, |r| {
            Ok(WbsTaskRecord {
                id: r.get(0)?,
                plan_id: r.get(1)?,
                parent_id: r.get(2)?,
                rank: r.get(3)?,
                name: r.get(4)?,
                duration: r.get(5)?,
                constraint_type: r.get(6)?,
                constraint_date: r.get(7)?,
                constraint_auto: r.get::<_, Option<i64>>(8)?.map(|v| v != 0),
                deadline: r.get(9)?,
                percent_complete: r.get(10)?,
                progress_method: r.get(11)?,
                weight: r.get(12)?,
                assigned_resource_id: r.get(13)?,
                assignee_label: r.get(14)?,
                planned_mm: r.get(15)?,
                deliverable: r.get(16)?,
                acceptance: r.get(17)?,
                note: r.get(18)?,
                external_ref: r.get(19)?,
                custom_code: r.get(20)?,
                human_key: None,
                row_version: r.get(21)?,
                updated_seq: r.get(22)?,
                deleted_seq: r.get(23)?,
                created_at: r.get(24)?,
                updated_at: r.get(25)?,
            })
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sqlite_err)?);
    }
    Ok(out)
}

fn query_wbs_dependencies<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<WbsDependencyRecord>, StorageError> {
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params, |r| {
            Ok(WbsDependencyRecord {
                id: r.get(0)?,
                plan_id: r.get(1)?,
                predecessor_id: r.get(2)?,
                successor_id: r.get(3)?,
                dep_type: r.get(4)?,
                lag: r.get(5)?,
                row_version: r.get(6)?,
                updated_seq: r.get(7)?,
                deleted_seq: r.get(8)?,
                created_at: r.get(9)?,
                updated_at: r.get(10)?,
            })
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sqlite_err)?);
    }
    Ok(out)
}

fn query_attachments<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<AttachmentMeta>, StorageError> {
    let mut stmt = conn.prepare(sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params, |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, Option<i64>>(13)?,
                r.get::<_, Option<String>>(14)?,
                r.get::<_, String>(15)?,
            ))
        })
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for item in rows {
        let tuple = item.map_err(map_sqlite_err)?;
        let provider = match tuple.4.as_str() {
            "local" => StorageProvider::Local,
            "s3" => StorageProvider::S3,
            other => {
                return Err(StorageError::Database(format!(
                    "알 수 없는 storage_provider: {other}"
                )));
            }
        };
        let byte_size = u64::try_from(tuple.9)
            .map_err(|_| StorageError::Database("음수 byte_size 감지".to_string()))?;

        out.push(AttachmentMeta {
            id: tuple.0,
            plan_id: tuple.1,
            entity_type: AttachmentEntityType::parse(&tuple.2)?,
            entity_id: tuple.3,
            storage_provider: provider,
            storage_bucket: tuple.5,
            storage_key: tuple.6,
            original_name: tuple.7,
            mime_type: tuple.8,
            byte_size,
            sha256: tuple.10,
            uploaded_by: tuple.11,
            updated_seq: tuple.12,
            deleted_seq: tuple.13,
            purged_at: tuple.14,
            created_at: tuple.15,
        });
    }
    Ok(out)
}

/// A3.4: WBS 서브트리 Soft Delete 시 모든 종속 테이블을 동일 ACID 트랜잭션 내에서 연쇄 정리한다.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single ACID helper cascading A3.4 cleanup across all WBS-dependent tables"
)]
fn cascade_wbs_subtree_dependents(
    tx: &Connection,
    plan_id: &str,
    subtree_ids: &[String],
    tx_id: &str,
    actor_user_id: &str,
    current_seq: &mut i64,
    applied_ops: &mut usize,
    now: &str,
) -> Result<(), StorageError> {
    for tid in subtree_ids {
        // 1a. 문서 측 entity_links -> missing_at Tombstone 표기 (src/store/project-store.ts tombstoneTargets)
        let doc_link_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM entity_links
                     WHERE plan_id = ?1
                       AND source_type = 'document'
                       AND target_type = 'wbs_task'
                       AND target_id = ?2
                       AND deleted_seq IS NULL
                       AND missing_at IS NULL
                     ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, tid], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        for link_id in doc_link_ids {
            *current_seq += 1;
            tx.execute(
                "UPDATE entity_links
                 SET missing_at = ?3, updated_seq = ?4
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![link_id, plan_id, now, *current_seq],
            )
            .map_err(map_sqlite_err)?;
            let after = json!({ "missingAt": now, "targetId": tid }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "entity_link.tombstone",
                "entity_link",
                &link_id,
                &["missingAt"],
                None,
                Some(&after),
                "normal",
                now,
            )?;
            *applied_ops += 1;
        }

        // 1b. 비문서(execution_task, record, intake) entity_links -> Soft Delete (pruneLinks / pruneRecordLinks)
        let other_link_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM entity_links
                     WHERE plan_id = ?1
                       AND source_type <> 'document'
                       AND target_type = 'wbs_task'
                       AND target_id = ?2
                       AND deleted_seq IS NULL
                     ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, tid], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        for link_id in other_link_ids {
            *current_seq += 1;
            tx.execute(
                "UPDATE entity_links
                 SET deleted_seq = ?3, updated_seq = ?3
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![link_id, plan_id, *current_seq],
            )
            .map_err(map_sqlite_err)?;
            let after = json!({ "deletedSeq": *current_seq, "targetId": tid }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "entity_link.prune",
                "entity_link",
                &link_id,
                &["deletedSeq"],
                None,
                Some(&after),
                "normal",
                now,
            )?;
            *applied_ops += 1;
        }

        // 2. raci_entries -> Soft Delete
        let raci_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM raci_entries
                     WHERE plan_id = ?1 AND wbs_task_id = ?2 AND deleted_seq IS NULL
                     ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, tid], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        for raci_id in raci_ids {
            *current_seq += 1;
            tx.execute(
                "UPDATE raci_entries
                 SET deleted_seq = ?3, updated_seq = ?3
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![raci_id, plan_id, *current_seq],
            )
            .map_err(map_sqlite_err)?;
            let after = json!({ "deletedSeq": *current_seq, "wbsTaskId": tid }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "raci.delete",
                "raci_entry",
                &raci_id,
                &["deletedSeq"],
                None,
                Some(&after),
                "normal",
                now,
            )?;
            *applied_ops += 1;
        }

        // 3. [S4] finance_cost_actuals -> Soft Delete (s4_financial OpLog)
        let cost_actual_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM finance_cost_actuals
                     WHERE plan_id = ?1 AND wbs_task_id = ?2 AND deleted_seq IS NULL
                     ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, tid], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        for ca_id in cost_actual_ids {
            *current_seq += 1;
            tx.execute(
                "UPDATE finance_cost_actuals
                 SET deleted_seq = ?3, updated_seq = ?3, row_version = row_version + 1, updated_at = ?4
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![ca_id, plan_id, *current_seq, now],
            )
            .map_err(map_sqlite_err)?;
            let after = json!({ "deletedSeq": *current_seq, "wbsTaskId": tid }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "finance.cost_actual.delete",
                "finance_cost_actual",
                &ca_id,
                &["deletedSeq"],
                None,
                Some(&after),
                "s4_financial",
                now,
            )?;
            *applied_ops += 1;
        }

        // 4. [S4] finance_task_costs -> 물리 Delete (deleted_seq 없는 1:1 PK 테이블)
        let deleted_tc = tx
            .execute(
                "DELETE FROM finance_task_costs WHERE plan_id = ?1 AND wbs_task_id = ?2",
                params![plan_id, tid],
            )
            .map_err(map_sqlite_err)?;
        if deleted_tc > 0 {
            *current_seq += 1;
            let after = json!({ "deleted": true, "wbsTaskId": tid }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "finance.task_cost.delete",
                "finance_task_cost",
                tid,
                &["actualCost"],
                None,
                Some(&after),
                "s4_financial",
                now,
            )?;
            *applied_ops += 1;
        }

        // 5. intakes.target_wbs_task_id -> NULL 정리
        let intake_ids: Vec<String> = {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM intakes
                     WHERE plan_id = ?1 AND target_wbs_task_id = ?2 AND deleted_seq IS NULL
                     ORDER BY id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![plan_id, tid], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        for intake_id in intake_ids {
            *current_seq += 1;
            tx.execute(
                "UPDATE intakes
                 SET target_wbs_task_id = NULL, row_version = row_version + 1, updated_seq = ?3, updated_at = ?4
                 WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                params![intake_id, plan_id, *current_seq, now],
            )
            .map_err(map_sqlite_err)?;
            let before = json!({ "targetWbsTaskId": tid }).to_string();
            let after = json!({ "targetWbsTaskId": Value::Null }).to_string();
            insert_op_log(
                tx,
                plan_id,
                *current_seq,
                tx_id,
                None,
                actor_user_id,
                "intake.unlink_wbs",
                "intake",
                &intake_id,
                &["targetWbsTaskId"],
                Some(&before),
                Some(&after),
                "normal",
                now,
            )?;
            *applied_ops += 1;
        }
    }
    Ok(())
}

type WbsPatchOutcome = (
    WbsTaskRecord,
    Vec<&'static str>,
    serde_json::Map<String, Value>,
    serde_json::Map<String, Value>,
);

#[expect(
    clippy::too_many_lines,
    reason = "maps all 16+ editable WBS fields and camelCase aliases atomically"
)]
fn apply_wbs_patch_fields(
    existing: &WbsTaskRecord,
    obj: &serde_json::Map<String, Value>,
) -> Result<WbsPatchOutcome, StorageError> {
    let mut next = existing.clone();
    let mut changed_fields: Vec<&'static str> = Vec::new();
    let mut before_map = serde_json::Map::new();
    let mut after_map = serde_json::Map::new();

    if let Some(v) = obj.get("name").and_then(Value::as_str) {
        before_map.insert("name".to_string(), json!(existing.name));
        after_map.insert("name".to_string(), json!(v));
        next.name = v.to_string();
        changed_fields.push("name");
    }
    if let Some(v) = obj.get("rank").and_then(Value::as_str) {
        before_map.insert("rank".to_string(), json!(existing.rank));
        after_map.insert("rank".to_string(), json!(v));
        next.rank = v.to_string();
        changed_fields.push("rank");
    }
    if let Some(v) = obj.get("duration").and_then(Value::as_i64) {
        if v < 0 {
            return Err(StorageError::Domain(
                xplanner_domain::DomainError::Validation(
                    "duration은 0 이상의 정수여야 합니다".to_string(),
                ),
            ));
        }
        before_map.insert("duration".to_string(), json!(existing.duration));
        after_map.insert("duration".to_string(), json!(v));
        next.duration = v;
        changed_fields.push("duration");
    }
    if let Some(v) = obj
        .get("percentComplete")
        .or_else(|| obj.get("progress"))
        .and_then(Value::as_f64)
    {
        before_map.insert(
            "percentComplete".to_string(),
            json!(existing.percent_complete),
        );
        let clamped = v.clamp(0.0, 100.0);
        after_map.insert("percentComplete".to_string(), json!(clamped));
        next.percent_complete = clamped;
        changed_fields.push("percentComplete");
    }
    if let Some(v) = obj.get("progressMethod").and_then(Value::as_str) {
        if !matches!(v, "percent" | "0/100" | "50/50" | "milestone") {
            return Err(StorageError::Domain(
                xplanner_domain::DomainError::Validation(format!(
                    "지원되지 않는 progressMethod입니다: {v}"
                )),
            ));
        }
        before_map.insert(
            "progressMethod".to_string(),
            json!(existing.progress_method),
        );
        after_map.insert("progressMethod".to_string(), json!(v));
        next.progress_method = v.to_string();
        changed_fields.push("progressMethod");
    }
    if let Some(v) = obj.get("weight") {
        before_map.insert("weight".to_string(), json!(existing.weight));
        next.weight = v.as_f64();
        after_map.insert("weight".to_string(), json!(next.weight));
        changed_fields.push("weight");
    }
    if let Some(v) = obj.get("assignedResourceId") {
        before_map.insert(
            "assignedResourceId".to_string(),
            json!(existing.assigned_resource_id),
        );
        next.assigned_resource_id = v.as_str().map(ToString::to_string);
        after_map.insert(
            "assignedResourceId".to_string(),
            json!(next.assigned_resource_id),
        );
        changed_fields.push("assignedResourceId");
    }
    if let Some(v) = obj.get("assigneeLabel").or_else(|| obj.get("assignee")) {
        before_map.insert("assigneeLabel".to_string(), json!(existing.assignee_label));
        next.assignee_label = v.as_str().map(ToString::to_string);
        after_map.insert("assigneeLabel".to_string(), json!(next.assignee_label));
        changed_fields.push("assigneeLabel");
    }
    if let Some(v) = obj.get("plannedMm") {
        before_map.insert("plannedMm".to_string(), json!(existing.planned_mm));
        next.planned_mm = v.as_f64();
        after_map.insert("plannedMm".to_string(), json!(next.planned_mm));
        changed_fields.push("plannedMm");
    }
    if let Some(v) = obj.get("deliverable") {
        before_map.insert("deliverable".to_string(), json!(existing.deliverable));
        next.deliverable = v.as_str().map(ToString::to_string);
        after_map.insert("deliverable".to_string(), json!(next.deliverable));
        changed_fields.push("deliverable");
    }
    if let Some(v) = obj.get("acceptance") {
        before_map.insert("acceptance".to_string(), json!(existing.acceptance));
        next.acceptance = v.as_str().map(ToString::to_string);
        after_map.insert("acceptance".to_string(), json!(next.acceptance));
        changed_fields.push("acceptance");
    }
    if let Some(v) = obj.get("note").or_else(|| obj.get("notes")) {
        before_map.insert("note".to_string(), json!(existing.note));
        next.note = v.as_str().map(ToString::to_string);
        after_map.insert("note".to_string(), json!(next.note));
        changed_fields.push("note");
    }
    if let Some(v) = obj.get("externalRef") {
        before_map.insert("externalRef".to_string(), json!(existing.external_ref));
        next.external_ref = v.as_str().map(ToString::to_string);
        after_map.insert("externalRef".to_string(), json!(next.external_ref));
        changed_fields.push("externalRef");
    }
    if let Some(v) = obj.get("deadline") {
        before_map.insert("deadline".to_string(), json!(existing.deadline));
        next.deadline = v.as_str().map(ToString::to_string);
        after_map.insert("deadline".to_string(), json!(next.deadline));
        changed_fields.push("deadline");
    }
    if let Some(v) = obj.get("constraintType") {
        before_map.insert(
            "constraintType".to_string(),
            json!(existing.constraint_type),
        );
        let parsed = v.as_str().map(ToString::to_string);
        if let Some(ref ct) = parsed {
            if !matches!(ct.as_str(), "SNET" | "MSO") {
                return Err(StorageError::Domain(
                    xplanner_domain::DomainError::Validation(format!(
                        "지원되지 않는 constraintType입니다: {ct}"
                    )),
                ));
            }
        }
        next.constraint_type = parsed;
        after_map.insert("constraintType".to_string(), json!(next.constraint_type));
        changed_fields.push("constraintType");
    }
    if let Some(v) = obj.get("constraintDate") {
        before_map.insert(
            "constraintDate".to_string(),
            json!(existing.constraint_date),
        );
        next.constraint_date = v.as_str().map(ToString::to_string);
        after_map.insert("constraintDate".to_string(), json!(next.constraint_date));
        changed_fields.push("constraintDate");
    }
    if let Some(v) = obj.get("constraintAuto") {
        before_map.insert(
            "constraintAuto".to_string(),
            json!(existing.constraint_auto),
        );
        next.constraint_auto = v.as_bool();
        after_map.insert("constraintAuto".to_string(), json!(next.constraint_auto));
        changed_fields.push("constraintAuto");
    }
    if let Some(v) = obj.get("customCode").or_else(|| obj.get("custom_code")) {
        before_map.insert("customCode".to_string(), json!(existing.custom_code));
        next.custom_code = if v.is_null() {
            None
        } else if let Some(raw) = v.as_str() {
            if raw.trim().is_empty() {
                None
            } else {
                Some(validate_custom_code(raw)?)
            }
        } else {
            return Err(StorageError::Domain(
                xplanner_domain::DomainError::Validation(
                    "customCode는 문자열 또는 null이어야 합니다".to_string(),
                ),
            ));
        };
        after_map.insert("customCode".to_string(), json!(next.custom_code));
        changed_fields.push("customCode");
    }

    Ok((next, changed_fields, before_map, after_map))
}

struct DomainChangesSlice {
    execution_tasks: Vec<ExecutionTaskRecord>,
    records: Vec<RecordItem>,
    intakes: Vec<IntakeItem>,
    documents: Vec<DocumentSummary>,
    comments: Vec<CommentRecord>,
}

#[expect(
    clippy::too_many_lines,
    reason = "queries incremental deltas across all 5 extended domain tables"
)]
fn query_domain_changes_since(
    conn: &Connection,
    plan_id: &str,
    since_seq: i64,
    viewer_user_id: &str,
) -> Result<DomainChangesSlice, StorageError> {
    let mut et_stmt = conn
        .prepare(
            "SELECT id, plan_id, seq, title, status, priority, bucket_id, rank,
                    start_date, due_date, completed_at, notes,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM execution_tasks
             WHERE plan_id = ?1 AND updated_seq > ?2
             ORDER BY updated_seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let execution_tasks = et_stmt
        .query_map(params![plan_id, since_seq], |r| {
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
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut rec_stmt = conn
        .prepare(
            "SELECT id, plan_id, kind, seq, title, author_user_id, status, severity,
                    probability, impact_score, due_date, sections_json, closed_at,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM records
             WHERE plan_id = ?1 AND updated_seq > ?2
             ORDER BY updated_seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let records = rec_stmt
        .query_map(params![plan_id, since_seq], |r| {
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
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut in_stmt = conn
        .prepare(
            "SELECT id, plan_id, seq, title, description, source, intake_type, status, priority,
                    requester, target_wbs_task_id, gate_tag_type, acceptance_criteria_json,
                    row_version, updated_seq, deleted_seq, created_at, updated_at
             FROM intakes
             WHERE plan_id = ?1 AND updated_seq > ?2
             ORDER BY updated_seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let intakes = in_stmt
        .query_map(params![plan_id, since_seq], |r| {
            let ac_raw: String = r.get(12)?;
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
                acceptance_criteria: serde_json::from_str(&ac_raw).unwrap_or_default(),
                row_version: r.get(13)?,
                updated_seq: r.get(14)?,
                deleted_seq: r.get(15)?,
                created_at: r.get(16)?,
                updated_at: r.get(17)?,
            })
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut doc_stmt = conn
        .prepare(
            "SELECT id, plan_id, seq, title, kind, visibility, author_user_id, held_at,
                    row_version, updated_seq, created_at, updated_at
             FROM documents
             WHERE plan_id = ?1 AND updated_seq > ?2
               AND (visibility = 'plan' OR author_user_id = ?3)
             ORDER BY updated_seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let documents = doc_stmt
        .query_map(params![plan_id, since_seq, viewer_user_id], |r| {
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
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut cmt_stmt = conn
        .prepare(
            "SELECT c.id, c.plan_id, c.entity_type, c.entity_id, c.parent_comment_id, c.author_user_id,
                    c.body, c.row_version, c.updated_seq, c.deleted_seq, c.created_at, c.updated_at
             FROM comments c
             WHERE c.plan_id = ?1 AND c.updated_seq > ?2
               AND NOT (
                   c.entity_type = 'document'
                   AND EXISTS (
                       SELECT 1 FROM documents d
                       WHERE d.id = c.entity_id AND d.plan_id = c.plan_id
                         AND d.visibility = 'private'
                         AND (d.author_user_id IS NULL OR d.author_user_id <> ?3)
                   )
               )
             ORDER BY c.updated_seq ASC",
        )
        .map_err(map_sqlite_err)?;
    let comments = cmt_stmt
        .query_map(params![plan_id, since_seq, viewer_user_id], |r| {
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
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    Ok(DomainChangesSlice {
        execution_tasks,
        records,
        intakes,
        documents,
        comments,
    })
}

struct MutationBatchOutcome {
    tx_id: String,
    initial_seq: i64,
    final_seq: i64,
    deduplicated: bool,
    applied_ops: usize,
    would_create: usize,
    would_update: usize,
    would_delete: usize,
    would_create_deps: usize,
    would_update_deps: usize,
    would_delete_deps: usize,
    pruned_dependency_ids: Vec<String>,
    warnings: Vec<String>,
}

struct ActiveWbsResolveRow {
    id: String,
    parent_id: Option<String>,
    rank: String,
    name: String,
    custom_code: Option<String>,
    row_version: i64,
}

fn load_active_wbs_for_resolve(
    conn: &Connection,
    plan_id: &str,
) -> Result<Vec<ActiveWbsResolveRow>, StorageError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, parent_id, rank, name, custom_code, row_version
             FROM wbs_tasks
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY COALESCE(parent_id, ''), rank ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![plan_id], |r| {
            Ok(ActiveWbsResolveRow {
                id: r.get(0)?,
                parent_id: r.get(1)?,
                rank: r.get(2)?,
                name: r.get(3)?,
                custom_code: r.get(4)?,
                row_version: r.get(5)?,
            })
        })
        .map_err(map_sqlite_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
}

fn attach_wbs_human_keys(tasks: &mut [WbsTaskRecord]) {
    let tuples: Vec<(String, Option<String>, String)> = tasks
        .iter()
        .filter(|t| t.deleted_seq.is_none())
        .map(|t| (t.id.clone(), t.parent_id.clone(), t.rank.clone()))
        .collect();
    let outline_map = compute_wbs_outline_keys(&tuples);
    for task in tasks.iter_mut() {
        if task.deleted_seq.is_none() {
            task.human_key = task
                .custom_code
                .clone()
                .or_else(|| outline_map.get(&task.id).cloned());
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single ACID transaction executor shared identically by commit and dryRun=true rollback paths"
)]
fn execute_mutation_batch_tx(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    actor_user_id: &str,
    batch: &MutationBatch,
    conflict_policy: ConflictPolicy,
    now: &str,
) -> Result<MutationBatchOutcome, StorageError> {
    let initial_seq: i64 = tx
        .query_row(
            "SELECT current_seq FROM plans WHERE id = ?1",
            params![plan_id],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;

    // 1. 멱등성 검사 (client_op_id 재전송 시 해당 tx_id의 최종 커밋 seq 반환)
    if let Some(ref client_op_id) = batch.client_op_id {
        let existing_tx: Option<String> = tx
            .query_row(
                "SELECT tx_id FROM plan_op_logs WHERE plan_id = ?1 AND client_op_id = ?2",
                params![plan_id, client_op_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        if let Some(prev_tx) = existing_tx {
            let applied_seq: i64 = tx
                .query_row(
                    "SELECT MAX(seq) FROM plan_op_logs WHERE plan_id = ?1 AND tx_id = ?2",
                    params![plan_id, prev_tx],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            return Ok(MutationBatchOutcome {
                tx_id: prev_tx,
                initial_seq,
                final_seq: applied_seq,
                deduplicated: true,
                applied_ops: 0,
                would_create: 0,
                would_update: 0,
                would_delete: 0,
                would_create_deps: 0,
                would_update_deps: 0,
                would_delete_deps: 0,
                pruned_dependency_ids: Vec::new(),
                warnings: vec![format!(
                    "이미 처리된 clientOpId({client_op_id})입니다. 재실행 시 중복 반영되지 않습니다"
                )],
            });
        }
    }

    let mut warnings = Vec::new();
    if batch.base_seq != initial_seq {
        if conflict_policy == ConflictPolicy::StrictReject {
            return Err(StorageError::Conflict(format!(
                "BASE_SEQ_CONFLICT: expected={} actual={initial_seq}",
                batch.base_seq
            )));
        }
        warnings.push(format!(
            "baseSeq({})가 현재 플랜 currentSeq({})와 다릅니다 (HybridLww 모드로 병합 예정)",
            batch.base_seq, initial_seq
        ));
    }

    // 현재 플랜의 활성 WBS 부모 맵과 의존성 간선 로드
    let mut parent_map = load_active_parent_map(tx, plan_id)?;
    let mut active_deps = load_active_deps(tx, plan_id)?;
    let mut current_seq = initial_seq;

    let mut applied_ops = 0usize;
    let mut would_create = 0usize;
    let mut would_update = 0usize;
    let mut would_delete = 0usize;
    let mut would_create_deps = 0usize;
    let mut would_update_deps = 0usize;
    let mut would_delete_deps = 0usize;
    let mut pruned_dependency_ids = Vec::new();
    // clientOpId는 실제로 기록되는 첫 op-log 행에 붙인다. 앞선 명령이 no-op으로 건너뛰어도
    // 소모되지 않아야 재전송 배치가 중복 반영되지 않는다.
    let mut pending_client_op = batch.client_op_id.as_deref();

    for cmd in &batch.commands {
        match cmd {
            DomainCommand::WbsTaskCreate {
                task_id,
                parent_id,
                rank,
                name,
                duration,
                custom_code,
            } => {
                let resolved_parent_id = match parent_id.as_deref() {
                    Some(pid) => {
                        let resolved = if parent_map.contains_key(pid) {
                            Some(pid.to_string())
                        } else {
                            resolve_wbs_task_id_conn(tx, plan_id, pid)?
                                .filter(|id| parent_map.contains_key(id))
                        };
                        let Some(actual_pid) = resolved else {
                            return Err(StorageError::Conflict(format!(
                                "상위 WBS 작업({pid})이 존재하지 않거나 삭제되었습니다"
                            )));
                        };
                        Some(actual_pid)
                    }
                    None => None,
                };
                let normalized_code = match custom_code.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => Some(validate_custom_code(raw)?),
                    _ => None,
                };
                current_seq += 1;
                tx.execute(
                    "INSERT INTO wbs_tasks (
                        id, plan_id, parent_id, rank, name, duration, custom_code,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, NULL, ?9, ?9)",
                    params![
                        task_id,
                        plan_id,
                        resolved_parent_id,
                        rank,
                        name,
                        i64::from(*duration),
                        normalized_code,
                        current_seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;

                parent_map.insert(task_id.clone(), resolved_parent_id.clone());
                let after = json!({
                    "parentId": resolved_parent_id,
                    "rank": rank,
                    "name": name,
                    "duration": duration,
                    "customCode": normalized_code
                })
                .to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.task.create",
                    "wbs_task",
                    task_id,
                    &["parentId", "rank", "name", "duration", "customCode"],
                    None,
                    Some(&after),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_create += 1;
            }

            DomainCommand::WbsTaskPatch {
                task_id,
                base_row_version,
                fields,
            } => {
                let resolved_id = resolve_wbs_task_id_conn(tx, plan_id, task_id)?
                    .ok_or_else(|| StorageError::NotFound(format!("wbs_task={task_id}")))?;
                let Some(existing) = load_single_wbs_task(tx, plan_id, &resolved_id)? else {
                    return Err(StorageError::NotFound(format!("wbs_task={task_id}")));
                };
                if existing.deleted_seq.is_some() {
                    return Err(StorageError::Conflict(format!(
                        "ENTITY_DELETED: 삭제된 WBS 작업({resolved_id})은 수정할 수 없습니다"
                    )));
                }
                if conflict_policy == ConflictPolicy::StrictReject
                    && existing.row_version != *base_row_version
                {
                    return Err(StorageError::Conflict(format!(
                        "FIELD_CONFLICT: wbs_task={resolved_id} expected_version={base_row_version} actual_version={}",
                        existing.row_version
                    )));
                }

                let Some(obj) = fields.as_object() else {
                    return Err(StorageError::Domain(
                        xplanner_domain::DomainError::Validation(
                            "patch fields는 JSON 객체여야 합니다".to_string(),
                        ),
                    ));
                };

                let (next, changed_fields, before_map, after_map) =
                    apply_wbs_patch_fields(&existing, obj)?;

                if changed_fields.is_empty() {
                    continue;
                }

                current_seq += 1;
                tx.execute(
                    "UPDATE wbs_tasks
                     SET name = ?3, duration = ?4, constraint_type = ?5, constraint_date = ?6,
                         constraint_auto = ?7, deadline = ?8, percent_complete = ?9,
                         progress_method = ?10, weight = ?11, assigned_resource_id = ?12,
                         assignee_label = ?13, planned_mm = ?14, deliverable = ?15,
                         acceptance = ?16, note = ?17, external_ref = ?18, rank = ?19,
                         custom_code = ?20,
                         row_version = row_version + 1, updated_seq = ?21, updated_at = ?22
                     WHERE id = ?1 AND plan_id = ?2",
                    params![
                        resolved_id,
                        plan_id,
                        next.name,
                        next.duration,
                        next.constraint_type,
                        next.constraint_date,
                        next.constraint_auto.map(i64::from),
                        next.deadline,
                        next.percent_complete,
                        next.progress_method,
                        next.weight,
                        next.assigned_resource_id,
                        next.assignee_label,
                        next.planned_mm,
                        next.deliverable,
                        next.acceptance,
                        next.note,
                        next.external_ref,
                        next.rank,
                        next.custom_code,
                        current_seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;

                let before_s = Value::Object(before_map).to_string();
                let after_s = Value::Object(after_map).to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.task.update",
                    "wbs_task",
                    &resolved_id,
                    &changed_fields,
                    Some(&before_s),
                    Some(&after_s),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_update += 1;
            }

            DomainCommand::WbsTaskMove {
                task_id,
                base_row_version,
                new_parent_id,
                new_rank,
            } => {
                let resolved_id = resolve_wbs_task_id_conn(tx, plan_id, task_id)?
                    .ok_or_else(|| StorageError::NotFound(format!("wbs_task={task_id}")))?;
                let Some(existing) = load_single_wbs_task(tx, plan_id, &resolved_id)? else {
                    return Err(StorageError::NotFound(format!("wbs_task={task_id}")));
                };
                if existing.deleted_seq.is_some() {
                    return Err(StorageError::Conflict(format!(
                        "ENTITY_DELETED: 삭제된 WBS 작업({resolved_id})은 이동할 수 없습니다"
                    )));
                }
                if conflict_policy == ConflictPolicy::StrictReject
                    && existing.row_version != *base_row_version
                {
                    return Err(StorageError::Conflict(format!(
                        "FIELD_CONFLICT: wbs_task={resolved_id}"
                    )));
                }
                let resolved_new_parent_id = match new_parent_id.as_deref() {
                    Some(np) => {
                        let resolved = if parent_map.contains_key(np) {
                            Some(np.to_string())
                        } else {
                            resolve_wbs_task_id_conn(tx, plan_id, np)?
                                .filter(|id| parent_map.contains_key(id))
                        };
                        let Some(actual_np) = resolved else {
                            return Err(StorageError::Conflict(format!(
                                "대상 상위 작업({np})이 존재하지 않습니다"
                            )));
                        };
                        Some(actual_np)
                    }
                    None => None,
                };

                // A2.1: 트리 순환 검증
                validate_wbs_reparent(
                    &parent_map,
                    &resolved_id,
                    resolved_new_parent_id.as_deref(),
                )?;

                current_seq += 1;
                tx.execute(
                    "UPDATE wbs_tasks
                     SET parent_id = ?3, rank = ?4, row_version = row_version + 1,
                         updated_seq = ?5, updated_at = ?6
                     WHERE id = ?1 AND plan_id = ?2",
                    params![
                        resolved_id,
                        plan_id,
                        resolved_new_parent_id,
                        new_rank,
                        current_seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;

                parent_map.insert(resolved_id.clone(), resolved_new_parent_id.clone());

                let before =
                    json!({ "parentId": existing.parent_id, "rank": existing.rank }).to_string();
                let after =
                    json!({ "parentId": resolved_new_parent_id, "rank": new_rank }).to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.task.move",
                    "wbs_task",
                    &resolved_id,
                    &["parentId", "rank"],
                    Some(&before),
                    Some(&after),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_update += 1;

                // A2.2: 이동으로 인해 조상-자손 관계가 된 기존 의존성 간선 자동 정리(동일 tx_id)
                let mut remaining = Vec::with_capacity(active_deps.len());
                for (dep_id, pred, succ) in active_deps {
                    if is_ancestor_or_descendant(&parent_map, &pred, &succ) {
                        current_seq += 1;
                        tx.execute(
                            "UPDATE wbs_dependencies
                             SET deleted_seq = ?3, updated_seq = ?3, row_version = row_version + 1, updated_at = ?4
                             WHERE id = ?1 AND plan_id = ?2",
                            params![dep_id, plan_id, current_seq, now],
                        )
                        .map_err(map_sqlite_err)?;
                        let dep_before =
                            json!({ "predecessorId": pred, "successorId": succ }).to_string();
                        let dep_after =
                            json!({ "deletedSeq": current_seq, "reason": "A2.2_orthogonality" })
                                .to_string();
                        insert_op_log(
                            tx,
                            plan_id,
                            current_seq,
                            &batch.tx_id,
                            None,
                            actor_user_id,
                            "wbs.dep.prune",
                            "wbs_dependency",
                            &dep_id,
                            &["deletedSeq"],
                            Some(&dep_before),
                            Some(&dep_after),
                            "normal",
                            now,
                        )?;
                        pruned_dependency_ids.push(dep_id);
                        applied_ops += 1;
                        would_delete_deps += 1;
                    } else {
                        remaining.push((dep_id, pred, succ));
                    }
                }
                active_deps = remaining;
            }

            DomainCommand::WbsTaskDeleteSubtree { task_id } => {
                let resolved_root = if parent_map.contains_key(task_id) {
                    task_id.clone()
                } else {
                    match resolve_wbs_task_id_conn(tx, plan_id, task_id)? {
                        Some(id) => id,
                        None => continue,
                    }
                };
                let subtree = collect_subtree_ids(&parent_map, &resolved_root);
                if subtree.is_empty() {
                    continue;
                }

                let mut sorted_ids: Vec<String> = subtree.iter().cloned().collect();
                sorted_ids.sort();

                for tid in &sorted_ids {
                    current_seq += 1;
                    tx.execute(
                        "UPDATE wbs_tasks
                         SET deleted_seq = ?3, updated_seq = ?3, row_version = row_version + 1, updated_at = ?4
                         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                        params![tid, plan_id, current_seq, now],
                    )
                    .map_err(map_sqlite_err)?;
                    parent_map.remove(tid);

                    let after = json!({ "deletedSeq": current_seq }).to_string();
                    insert_op_log(
                        tx,
                        plan_id,
                        current_seq,
                        &batch.tx_id,
                        pending_client_op.take(),
                        actor_user_id,
                        "wbs.task.delete",
                        "wbs_task",
                        tid,
                        &["deletedSeq"],
                        None,
                        Some(&after),
                        "normal",
                        now,
                    )?;
                    applied_ops += 1;
                    would_delete += 1;
                }

                // A3.4: 서브트리에 연결된 의존성 연쇄 Soft Delete
                let mut remaining = Vec::with_capacity(active_deps.len());
                for (dep_id, pred, succ) in active_deps {
                    if subtree.contains(&pred) || subtree.contains(&succ) {
                        current_seq += 1;
                        tx.execute(
                            "UPDATE wbs_dependencies
                             SET deleted_seq = ?3, updated_seq = ?3, row_version = row_version + 1, updated_at = ?4
                             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                            params![dep_id, plan_id, current_seq, now],
                        )
                        .map_err(map_sqlite_err)?;
                        let after = json!({ "deletedSeq": current_seq }).to_string();
                        insert_op_log(
                            tx,
                            plan_id,
                            current_seq,
                            &batch.tx_id,
                            None,
                            actor_user_id,
                            "wbs.dep.delete",
                            "wbs_dependency",
                            &dep_id,
                            &["deletedSeq"],
                            None,
                            Some(&after),
                            "normal",
                            now,
                        )?;
                        pruned_dependency_ids.push(dep_id);
                        applied_ops += 1;
                        would_delete_deps += 1;
                    } else {
                        remaining.push((dep_id, pred, succ));
                    }
                }
                active_deps = remaining;

                cascade_wbs_subtree_dependents(
                    tx,
                    plan_id,
                    &sorted_ids,
                    &batch.tx_id,
                    actor_user_id,
                    &mut current_seq,
                    &mut applied_ops,
                    now,
                )?;
            }

            DomainCommand::WbsDepAdd {
                dependency_id,
                predecessor_id,
                successor_id,
                dep_type,
                lag,
            } => {
                if !matches!(dep_type.as_str(), "FS" | "SS" | "FF" | "SF") {
                    return Err(StorageError::Domain(
                        xplanner_domain::DomainError::invalid_enum(
                            "depType",
                            dep_type,
                            &["FS", "SS", "FF", "SF"],
                        ),
                    ));
                }
                let resolved_pred = if parent_map.contains_key(predecessor_id) {
                    predecessor_id.clone()
                } else {
                    resolve_wbs_task_id_conn(tx, plan_id, predecessor_id)?
                        .unwrap_or_else(|| predecessor_id.clone())
                };
                let resolved_succ = if parent_map.contains_key(successor_id) {
                    successor_id.clone()
                } else {
                    resolve_wbs_task_id_conn(tx, plan_id, successor_id)?
                        .unwrap_or_else(|| successor_id.clone())
                };
                let edge_pairs: Vec<(String, String)> = active_deps
                    .iter()
                    .map(|(_, u, v)| (u.clone(), v.clone()))
                    .collect();
                // A2.2 & A2.3: 자기루프, 조상-자손 직교성, DAG 순환 검증
                validate_new_dependency(&parent_map, &edge_pairs, &resolved_pred, &resolved_succ)?;

                current_seq += 1;
                tx.execute(
                    "INSERT INTO wbs_dependencies (
                        id, plan_id, predecessor_id, successor_id, dep_type, lag,
                        row_version, updated_seq, deleted_seq, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, NULL, ?8, ?8)",
                    params![
                        dependency_id,
                        plan_id,
                        resolved_pred,
                        resolved_succ,
                        dep_type,
                        i64::from(*lag),
                        current_seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;

                active_deps.push((
                    dependency_id.clone(),
                    resolved_pred.clone(),
                    resolved_succ.clone(),
                ));

                let after = json!({
                    "predecessorId": resolved_pred,
                    "successorId": resolved_succ,
                    "depType": dep_type,
                    "lag": lag
                })
                .to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.dep.add",
                    "wbs_dependency",
                    dependency_id,
                    &["predecessorId", "successorId", "depType", "lag"],
                    None,
                    Some(&after),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_create_deps += 1;
            }

            DomainCommand::WbsDepUpdate {
                dependency_id,
                dep_type,
                lag,
            } => {
                if !matches!(dep_type.as_str(), "FS" | "SS" | "FF" | "SF") {
                    return Err(StorageError::Domain(
                        xplanner_domain::DomainError::invalid_enum(
                            "depType",
                            dep_type,
                            &["FS", "SS", "FF", "SF"],
                        ),
                    ));
                }
                let prev: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT dep_type, lag FROM wbs_dependencies
                         WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                        params![dependency_id, plan_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(map_sqlite_err)?;
                let Some((old_type, old_lag)) = prev else {
                    return Err(StorageError::NotFound(format!("wbs_dep={dependency_id}")));
                };
                current_seq += 1;
                tx.execute(
                    "UPDATE wbs_dependencies
                     SET dep_type = ?3, lag = ?4, row_version = row_version + 1,
                         updated_seq = ?5, updated_at = ?6
                     WHERE id = ?1 AND plan_id = ?2",
                    params![
                        dependency_id,
                        plan_id,
                        dep_type,
                        i64::from(*lag),
                        current_seq,
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
                let before = json!({ "depType": old_type, "lag": old_lag }).to_string();
                let after = json!({ "depType": dep_type, "lag": lag }).to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.dep.update",
                    "wbs_dependency",
                    dependency_id,
                    &["depType", "lag"],
                    Some(&before),
                    Some(&after),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_update_deps += 1;
            }

            DomainCommand::WbsDepDelete { dependency_id } => {
                let prev_len = active_deps.len();
                active_deps.retain(|(id, _, _)| id != dependency_id);
                if active_deps.len() == prev_len {
                    continue;
                }
                current_seq += 1;
                tx.execute(
                    "UPDATE wbs_dependencies
                     SET deleted_seq = ?3, updated_seq = ?3, row_version = row_version + 1, updated_at = ?4
                     WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL",
                    params![dependency_id, plan_id, current_seq, now],
                )
                .map_err(map_sqlite_err)?;
                let after = json!({ "deletedSeq": current_seq }).to_string();
                insert_op_log(
                    tx,
                    plan_id,
                    current_seq,
                    &batch.tx_id,
                    pending_client_op.take(),
                    actor_user_id,
                    "wbs.dep.delete",
                    "wbs_dependency",
                    dependency_id,
                    &["deletedSeq"],
                    None,
                    Some(&after),
                    "normal",
                    now,
                )?;
                applied_ops += 1;
                would_delete_deps += 1;
            }

            DomainCommand::ReleaseAutoConstraints { task_ids } => {
                let target_ids: Vec<String> = if let Some(ref ids) = task_ids {
                    let mut resolved = Vec::with_capacity(ids.len());
                    for raw in ids {
                        let actual = resolve_wbs_task_id_conn(tx, plan_id, raw)?
                            .unwrap_or_else(|| raw.clone());
                        resolved.push(actual);
                    }
                    resolved
                } else {
                    let mut stmt = tx
                        .prepare(
                            "SELECT id FROM wbs_tasks
                             WHERE plan_id = ?1 AND deleted_seq IS NULL AND constraint_auto = 1",
                        )
                        .map_err(map_sqlite_err)?;
                    let found = stmt
                        .query_map(params![plan_id], |r| r.get(0))
                        .map_err(map_sqlite_err)?
                        .collect::<Result<Vec<String>, _>>()
                        .map_err(map_sqlite_err)?;
                    found
                };
                for tid in &target_ids {
                    let changed = tx
                        .execute(
                            "UPDATE wbs_tasks
                             SET constraint_type = NULL, constraint_date = NULL, constraint_auto = 0,
                                 row_version = row_version + 1, updated_seq = ?3, updated_at = ?4
                             WHERE id = ?1 AND plan_id = ?2 AND deleted_seq IS NULL AND constraint_auto = 1",
                            params![tid, plan_id, current_seq + 1, now],
                        )
                        .map_err(map_sqlite_err)?;
                    if changed > 0 {
                        current_seq += 1;
                        insert_op_log(
                            tx,
                            plan_id,
                            current_seq,
                            &batch.tx_id,
                            pending_client_op.take(),
                            actor_user_id,
                            "wbs.release_auto_constraints",
                            "wbs_task",
                            tid,
                            &["constraintType", "constraintDate", "constraintAuto"],
                            None,
                            Some(&json!({ "constraintAuto": false }).to_string()),
                            "normal",
                            now,
                        )?;
                        applied_ops += 1;
                        would_update += 1;
                    }
                }
            }
        }
    }

    tx.execute(
        "UPDATE plans SET current_seq = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?1",
        params![plan_id, current_seq, actor_user_id, now],
    )
    .map_err(map_sqlite_err)?;

    Ok(MutationBatchOutcome {
        tx_id: batch.tx_id.clone(),
        initial_seq,
        final_seq: current_seq,
        deduplicated: false,
        applied_ops,
        would_create,
        would_update,
        would_delete,
        would_create_deps,
        would_update_deps,
        would_delete_deps,
        pruned_dependency_ids,
        warnings,
    })
}

fn is_private_doc_tx(
    tx: &rusqlite::Transaction<'_>,
    plan_id: &str,
    doc_id: &str,
) -> Result<bool, StorageError> {
    let vis: Option<String> = tx
        .query_row(
            "SELECT visibility FROM documents WHERE id = ?1 AND plan_id = ?2",
            params![doc_id, plan_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    Ok(vis.as_deref() == Some("private"))
}
