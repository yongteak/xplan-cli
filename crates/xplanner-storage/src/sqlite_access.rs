//! Wave 1 Groups 01 & 02 SQLite 저장소 구현:
//! 계정·프로필·세션·X17 탈퇴·PAT(`xp_pat_`)·6자리 기기연결·초대·공용링크·접근요청·외부공유·멤버관리·Break-Glass·감사로그.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use xplanner_domain::{
    redact_s4_financial_json, AcceptInviteResult, AccessRequestRecord, AuditLogItem, AuditLogQuery,
    AuthSessionRecord, BreakGlassResult, DeviceAuthRow, MemberImpactSummary, PatAuthRecord,
    PatSummary, PatchInviteInput, PatchPlanShareInput, PatchProfileInput,
    PatchWorkspaceMemberInput, PlanInviteSummary, PlanMemberRecord, PlanRole, PlanShareInternal,
    PlanShareRecord, RejectAccessRequestInput, UpsertInviteLinkInput, UpsertPlanMemberInput,
    UserProfile, UserStatus, WorkspaceInviteLinkRecord, WorkspaceMemberRecord, WorkspaceRole,
};

use crate::sqlite::{map_sqlite_err, SqliteStorage};
use crate::{precondition, Precondition, StorageError};

impl SqliteStorage {
    // =========================================================================
    // Group 01: Profile, Password, Recovery Key, Sessions, X17 Deletion
    // =========================================================================

    pub(crate) fn update_user_profile_inner(
        &self,
        user_id: &str,
        input: &PatchProfileInput,
        now: &str,
    ) -> Result<UserProfile, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = load_user_profile_tx(&tx, user_id)?
            .ok_or_else(|| StorageError::NotFound(format!("user={user_id}")))?;

        let display_name = input
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing.display_name)
            .to_string();
        let title = match &input.title {
            Some(v) => {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => existing.title.clone(),
        };
        let affiliation = match &input.affiliation {
            Some(v) => {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => existing.affiliation.clone(),
        };
        let avatar_url = match &input.avatar_url {
            Some(v) => {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => existing.avatar_url.clone(),
        };
        let theme = input
            .theme
            .as_deref()
            .unwrap_or(&existing.theme)
            .to_string();
        let locale = input
            .locale
            .as_deref()
            .unwrap_or(&existing.locale)
            .to_string();
        let my_tasks_assignee = match &input.my_tasks_assignee {
            Some(v) => {
                let t = v.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => existing.my_tasks_assignee.clone(),
        };

        tx.execute(
            "UPDATE users
             SET display_name = ?2, title = ?3, affiliation = ?4, avatar_url = ?5,
                 theme = ?6, locale = ?7, my_tasks_assignee = ?8, updated_at = ?9
             WHERE id = ?1",
            params![
                user_id,
                display_name,
                title,
                affiliation,
                avatar_url,
                theme,
                locale,
                my_tasks_assignee,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let updated = load_user_profile_tx(&tx, user_id)?
            .ok_or_else(|| StorageError::NotFound(format!("user={user_id}")))?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(updated)
    }

    pub(crate) fn update_user_password_inner(
        &self,
        user_id: &str,
        new_password_hash: &str,
        keep_session_id: Option<&str>,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<usize, StorageError> {
        let mut conn = self.lock_conn();
        let tx = precondition::write_transaction(&mut conn)?;
        precondition::require(&tx, user_id, precondition, now)?;

        let changed = tx
            .execute(
                "UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1",
                params![user_id, new_password_hash, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StorageError::NotFound(format!("user={user_id}")));
        }

        let revoked = if let Some(keep_id) = keep_session_id {
            tx.execute(
                "UPDATE auth_sessions SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL AND id <> ?3",
                params![user_id, now, keep_id],
            )
            .map_err(map_sqlite_err)?
        } else {
            tx.execute(
                "UPDATE auth_sessions SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL",
                params![user_id, now],
            )
            .map_err(map_sqlite_err)?
        };

        tx.execute(
            "UPDATE personal_access_tokens SET revoked_at = ?2
             WHERE user_id = ?1 AND revoked_at IS NULL",
            params![user_id, now],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE device_auths SET status = 'denied'
             WHERE approved_user_id = ?1 AND status = 'approved'",
            params![user_id],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(revoked)
    }

    pub(crate) fn update_recovery_key_inner(
        &self,
        user_id: &str,
        new_recovery_key_hash: &str,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock_conn();
        let tx = precondition::write_transaction(&mut conn)?;
        precondition::require(&tx, user_id, precondition, now)?;
        let changed = tx
            .execute(
                "UPDATE users
                 SET recovery_key_hash = ?2, recovery_rotated_at = ?3, updated_at = ?3
                 WHERE id = ?1",
                params![user_id, new_recovery_key_hash, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StorageError::NotFound(format!("user={user_id}")));
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(crate) fn list_user_sessions_inner(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<Vec<AuthSessionRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, user_id, refresh_hash, device_label, ip_address,
                        expires_at, revoked_at, created_at
                 FROM auth_sessions
                 WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2
                 ORDER BY created_at DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![user_id, now], |r| {
                Ok(AuthSessionRecord {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    refresh_hash: r.get(2)?,
                    device_label: r.get(3)?,
                    ip_address: r.get(4)?,
                    expires_at: r.get(5)?,
                    revoked_at: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn revoke_user_session_inner(
        &self,
        user_id: &str,
        session_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "UPDATE auth_sessions SET revoked_at = ?3
                 WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                params![session_id, user_id, now],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn find_sole_owner_workspaces_inner(
        &self,
        user_id: &str,
    ) -> Result<Vec<String>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT w.id
                 FROM workspaces w
                 JOIN workspace_members wm
                   ON wm.workspace_id = w.id
                  AND wm.user_id = ?1
                  AND wm.role = 'owner'
                  AND wm.status = 'active'
                 WHERE w.trashed_at IS NULL
                   AND NOT EXISTS (
                     SELECT 1 FROM workspace_members other
                     WHERE other.workspace_id = w.id
                       AND other.user_id <> ?1
                       AND other.role = 'owner'
                       AND other.status = 'active'
                   )
                 ORDER BY w.created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![user_id], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn request_account_deletion_inner(
        &self,
        user_id: &str,
        requested_at: &str,
        scheduled_for: &str,
    ) -> Result<(usize, usize, usize), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let updated = tx
            .execute(
                "UPDATE users
                 SET deletion_requested_at = ?2, deletion_scheduled_for = ?3, updated_at = ?2
                 WHERE id = ?1",
                params![user_id, requested_at, scheduled_for],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("user={user_id}")));
        }

        let sessions_revoked = tx
            .execute(
                "UPDATE auth_sessions SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL",
                params![user_id, requested_at],
            )
            .map_err(map_sqlite_err)?;

        let pats_revoked = tx
            .execute(
                "UPDATE personal_access_tokens SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL",
                params![user_id, requested_at],
            )
            .map_err(map_sqlite_err)?;

        let shares_paused = tx
            .execute(
                "UPDATE plan_shares SET paused_at = ?2, updated_at = ?2
                 WHERE created_by = ?1 AND paused_at IS NULL AND revoked_at IS NULL",
                params![user_id, requested_at],
            )
            .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE resources SET account_deleted = 1, updated_at = ?2
             WHERE linked_user_id = ?1 AND deleted_at IS NULL",
            params![user_id, requested_at],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok((sessions_revoked, pats_revoked, shares_paused))
    }

    pub(crate) fn cancel_account_deletion_inner(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<UserProfile, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let updated = tx
            .execute(
                "UPDATE users
                 SET deletion_requested_at = NULL, deletion_scheduled_for = NULL, updated_at = ?2
                 WHERE id = ?1",
                params![user_id, now],
            )
            .map_err(map_sqlite_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("user={user_id}")));
        }

        tx.execute(
            "UPDATE resources SET account_deleted = 0, updated_at = ?2
             WHERE linked_user_id = ?1 AND deleted_at IS NULL",
            params![user_id, now],
        )
        .map_err(map_sqlite_err)?;

        let profile = load_user_profile_tx(&tx, user_id)?
            .ok_or_else(|| StorageError::NotFound(format!("user={user_id}")))?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(profile)
    }

    // =========================================================================
    // Group 01: PAT (`personal_access_tokens`) & 6-digit Device Connect
    // =========================================================================

    pub(crate) fn list_user_pats_inner(
        &self,
        user_id: &str,
        client_type: Option<&str>,
    ) -> Result<Vec<PatSummary>, StorageError> {
        let conn = self.lock_conn();
        if let Some(ct) = client_type {
            let mut stmt = conn
                .prepare(
                    "SELECT id, user_id, name, token_prefix, scopes_json,
                            client_type, device_name,
                            last_used_at, expires_at, revoked_at, created_at
                     FROM personal_access_tokens
                     WHERE user_id = ?1 AND client_type = ?2
                     ORDER BY created_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![user_id, ct], row_to_pat_summary)
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, user_id, name, token_prefix, scopes_json,
                            client_type, device_name,
                            last_used_at, expires_at, revoked_at, created_at
                     FROM personal_access_tokens
                     WHERE user_id = ?1
                     ORDER BY created_at DESC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![user_id], row_to_pat_summary)
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
        }
    }

    pub(crate) fn create_pat_inner(
        &self,
        record: &PatAuthRecord,
        precondition: Precondition<'_>,
    ) -> Result<PatSummary, StorageError> {
        let scopes_json = serde_json::to_string(&record.summary.scopes)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let mut conn = self.lock_conn();
        let tx = precondition::write_transaction(&mut conn)?;
        precondition::require(
            &tx,
            &record.summary.user_id,
            precondition,
            &record.summary.created_at,
        )?;
        tx.execute(
            "INSERT INTO personal_access_tokens (
                id, user_id, name, token_prefix, token_hash, scopes_json,
                client_type, device_name,
                last_used_at, expires_at, revoked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                record.summary.id,
                record.summary.user_id,
                record.summary.name,
                record.summary.token_prefix,
                record.token_hash,
                scopes_json,
                record.summary.client_type,
                record.summary.device_name,
                record.summary.last_used_at,
                record.summary.expires_at,
                record.summary.revoked_at,
                record.summary.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(record.summary.clone())
    }

    pub(crate) fn find_pat_by_hash_inner(
        &self,
        token_hash: &str,
    ) -> Result<Option<PatAuthRecord>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, user_id, name, token_prefix, scopes_json,
                    client_type, device_name,
                    last_used_at, expires_at, revoked_at, created_at, token_hash
             FROM personal_access_tokens
             WHERE token_hash = ?1",
            params![token_hash],
            |r| {
                let summary = row_to_pat_summary(r)?;
                let token_hash: String = r.get(11)?;
                Ok(PatAuthRecord {
                    summary,
                    token_hash,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn touch_pat_last_used_inner(
        &self,
        pat_id: &str,
        now: &str,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE personal_access_tokens SET last_used_at = ?2 WHERE id = ?1",
            params![pat_id, now],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(crate) fn revoke_user_pat_inner(
        &self,
        user_id: &str,
        pat_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "UPDATE personal_access_tokens SET revoked_at = ?3
                 WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
                params![pat_id, user_id, now],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn create_device_auth_inner(&self, row: &DeviceAuthRow) -> Result<(), StorageError> {
        let requested_scopes_json = serde_json::to_string(&row.requested_scopes)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO device_auths (
                id, device_name, client_type, requested_scopes_json,
                connect_token_hash, numeric_code_hash,
                failed_attempts, status, approved_user_id, issued_pat_id,
                expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                row.id,
                row.device_name,
                row.client_type,
                requested_scopes_json,
                row.connect_token_hash,
                row.numeric_code_hash,
                row.failed_attempts,
                row.status,
                row.approved_user_id,
                row.issued_pat_id,
                row.expires_at,
                row.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(crate) fn find_device_auth_by_connect_hash_inner(
        &self,
        connect_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, device_name, client_type, requested_scopes_json,
                    connect_token_hash, numeric_code_hash,
                    failed_attempts, status, approved_user_id, issued_pat_id,
                    expires_at, created_at
             FROM device_auths WHERE connect_token_hash = ?1",
            params![connect_hash],
            row_to_device_auth,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn find_pending_device_auth_by_code_hash_inner(
        &self,
        code_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, device_name, client_type, requested_scopes_json,
                    connect_token_hash, numeric_code_hash,
                    failed_attempts, status, approved_user_id, issued_pat_id,
                    expires_at, created_at
             FROM device_auths
             WHERE numeric_code_hash = ?1 AND status = 'pending'
             ORDER BY created_at DESC LIMIT 1",
            params![code_hash],
            row_to_device_auth,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn record_device_auth_failed_attempt_inner(
        &self,
        device_id: Option<&str>,
        _now: &str,
    ) -> Result<bool, StorageError> {
        // connectToken 없이 코드가 틀린 경우에는 대상 요청을 특정할 수 없다. 전역 pending 행을 모두
        // 올리면 아무 로그인 사용자나 5회 오입력으로 서버의 모든 기기 연결을 잠글 수 있으므로 기록하지 않는다.
        let Some(id) = device_id else {
            return Ok(false);
        };
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE device_auths
             SET failed_attempts = failed_attempts + 1,
                 status = CASE WHEN failed_attempts + 1 >= 5 THEN 'locked' ELSE status END
             WHERE id = ?1 AND status = 'pending'",
            params![id],
        )
        .map_err(map_sqlite_err)?;
        let locked: i64 = tx
            .query_row(
                "SELECT CASE WHEN status = 'locked' THEN 1 ELSE 0 END
                 FROM device_auths WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
            .unwrap_or(0);
        tx.commit().map_err(map_sqlite_err)?;
        Ok(locked != 0)
    }

    pub(crate) fn approve_device_auth_with_pat_inner(
        &self,
        device_id: &str,
        user_id: &str,
        pat: &PatAuthRecord,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<DeviceAuthRow, StorageError> {
        let scopes_json = serde_json::to_string(&pat.summary.scopes)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let mut conn = self.lock_conn();
        let tx = precondition::write_transaction(&mut conn)?;
        precondition::require(&tx, user_id, precondition, now)?;

        tx.execute(
            "INSERT INTO personal_access_tokens (
                id, user_id, name, token_prefix, token_hash, scopes_json,
                client_type, device_name,
                last_used_at, expires_at, revoked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, NULL, ?10)",
            params![
                pat.summary.id,
                pat.summary.user_id,
                pat.summary.name,
                pat.summary.token_prefix,
                pat.token_hash,
                scopes_json,
                pat.summary.client_type,
                pat.summary.device_name,
                pat.summary.expires_at,
                pat.summary.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;

        let changed = tx
            .execute(
                "UPDATE device_auths
                 SET status = 'approved', approved_user_id = ?2, issued_pat_id = ?3
                 WHERE id = ?1 AND status = 'pending' AND expires_at > ?4",
                params![device_id, user_id, pat.summary.id, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Err(StorageError::Conflict(
                "이미 처리되었거나 만료된 기기 인증 요청입니다".to_string(),
            ));
        }

        let updated = tx
            .query_row(
                "SELECT id, device_name, client_type, requested_scopes_json,
                        connect_token_hash, numeric_code_hash,
                        failed_attempts, status, approved_user_id, issued_pat_id,
                        expires_at, created_at
                 FROM device_auths WHERE id = ?1",
                params![device_id],
                row_to_device_auth,
            )
            .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(updated)
    }

    pub(crate) fn mark_device_auth_status_inner(
        &self,
        device_id: &str,
        status: &str,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE device_auths SET status = ?2 WHERE id = ?1",
            params![device_id, status],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    // =========================================================================
    // Group 02: Direct Invites (`plan_invites`)
    // =========================================================================

    pub(crate) fn create_invites_batch_inner(
        &self,
        workspace_id: &str,
        rows: &[(PlanInviteSummary, String)],
    ) -> Result<Vec<PlanInviteSummary>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let mut out = Vec::with_capacity(rows.len());

        for (inv, token_hash) in rows {
            if let Some(ref pid) = inv.plan_id {
                let exists: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM plans
                         WHERE id = ?1 AND workspace_id = ?2 AND lifecycle <> 'trashed'",
                        params![pid, workspace_id],
                        |r| r.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                if exists == 0 {
                    return Err(StorageError::NotFound(format!("plan={pid}")));
                }
            }
            tx.execute(
                "INSERT INTO plan_invites (
                    id, workspace_id, plan_id, channel, email, member_type, role,
                    cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                    status, token_hash, invited_by, accepted_by, accepted_at,
                    expires_at, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, NULL, NULL, ?15, ?16, ?17)",
                params![
                    inv.id,
                    inv.workspace_id,
                    inv.plan_id,
                    inv.channel,
                    inv.email,
                    inv.member_type,
                    inv.role,
                    i64::from(inv.cap_cost_view),
                    i64::from(inv.cap_share_create),
                    i64::from(inv.cap_export),
                    i64::from(inv.cap_baseline_manage),
                    inv.status,
                    token_hash,
                    inv.invited_by,
                    inv.expires_at,
                    inv.created_at,
                    inv.updated_at,
                ],
            )
            .map_err(map_sqlite_err)?;
            out.push(inv.clone());
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(out)
    }

    pub(crate) fn list_workspace_invites_inner(
        &self,
        workspace_id: &str,
        plan_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<PlanInviteSummary>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites
                 WHERE workspace_id = ?1
                   AND (?2 IS NULL OR plan_id = ?2)
                   AND (?3 IS NULL OR status = ?3)
                 ORDER BY created_at DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                params![workspace_id, plan_id, status],
                row_to_invite_summary,
            )
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn get_invite_by_id_inner(
        &self,
        invite_id: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                    cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                    status, invited_by, accepted_by, accepted_at,
                    expires_at, created_at, updated_at
             FROM plan_invites WHERE id = ?1",
            params![invite_id],
            row_to_invite_summary,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn patch_pending_invite_inner(
        &self,
        invite_id: &str,
        input: &PatchInviteInput,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites WHERE id = ?1",
                params![invite_id],
                row_to_invite_summary,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = existing else {
            return Ok(None);
        };
        if cur.status != "pending" {
            return Err(StorageError::Conflict(
                "대기 중(pending)인 초대만 수정할 수 있습니다".to_string(),
            ));
        }

        let role = input.role.as_deref().unwrap_or(&cur.role);
        let member_type = input.member_type.as_deref().unwrap_or(&cur.member_type);
        let cap_cost_view = input.cap_cost_view.unwrap_or(cur.cap_cost_view);
        let cap_share_create = input.cap_share_create.unwrap_or(cur.cap_share_create);
        let cap_export = input.cap_export.unwrap_or(cur.cap_export);
        let cap_baseline_manage = input.cap_baseline_manage.unwrap_or(cur.cap_baseline_manage);

        tx.execute(
            "UPDATE plan_invites
             SET role = ?2, member_type = ?3, cap_cost_view = ?4, cap_share_create = ?5,
                 cap_export = ?6, cap_baseline_manage = ?7, updated_at = ?8
             WHERE id = ?1",
            params![
                invite_id,
                role,
                member_type,
                i64::from(cap_cost_view),
                i64::from(cap_share_create),
                i64::from(cap_export),
                i64::from(cap_baseline_manage),
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let updated = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites WHERE id = ?1",
                params![invite_id],
                row_to_invite_summary,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn resend_invite_inner(
        &self,
        invite_id: &str,
        new_token_hash: &str,
        new_expires_at: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let changed = tx
            .execute(
                "UPDATE plan_invites
                 SET token_hash = ?2, expires_at = ?3, status = 'pending', updated_at = ?4
                 WHERE id = ?1 AND status IN ('pending','expired')",
                params![invite_id, new_token_hash, new_expires_at, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Ok(None);
        }

        let updated = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites WHERE id = ?1",
                params![invite_id],
                row_to_invite_summary,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn revoke_invite_inner(
        &self,
        invite_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "UPDATE plan_invites SET status = 'revoked', updated_at = ?2
                 WHERE id = ?1 AND status = 'pending'",
                params![invite_id, now],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn preview_invite_by_token_hash_inner(
        &self,
        token_hash: &str,
    ) -> Result<Option<crate::InvitePreviewRow>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT i.id, i.workspace_id, i.plan_id, i.channel, i.email, i.member_type, i.role,
                    i.cap_cost_view, i.cap_share_create, i.cap_export, i.cap_baseline_manage,
                    i.status, i.invited_by, i.accepted_by, i.accepted_at,
                    i.expires_at, i.created_at, i.updated_at,
                    w.name, p.name, u.display_name
             FROM plan_invites i
             JOIN workspaces w ON w.id = i.workspace_id
             LEFT JOIN plans p ON p.id = i.plan_id
             LEFT JOIN users u ON u.id = i.invited_by
             WHERE i.token_hash = ?1",
            params![token_hash],
            |r| {
                let inv = row_to_invite_summary(r)?;
                Ok((inv, r.get(18)?, r.get(19)?, r.get(20)?))
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single ACID transaction handling upgrade-only membership, guest/member, and resource auto-linking"
    )]
    pub(crate) fn accept_invite_for_existing_user_inner(
        &self,
        invite_id: &str,
        user_id: &str,
        user_email: &str,
        ws_member_id: &str,
        plan_member_id: Option<&str>,
        now: &str,
    ) -> Result<AcceptInviteResult, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let inv = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites WHERE id = ?1",
                params![invite_id],
                row_to_invite_summary,
            )
            .optional()
            .map_err(map_sqlite_err)?
            .ok_or_else(|| StorageError::NotFound(format!("invite={invite_id}")))?;

        if inv.status != "pending" || inv.expires_at.as_str() <= now {
            return Err(StorageError::Conflict(
                "유효하지 않거나 이미 만료·처리된 초대입니다".to_string(),
            ));
        }

        // 워크스페이스 멤버십: 기존 더 높은 역할은 절대 강등하지 않음 (upgrade-only)
        let target_ws_role = if inv.plan_id.is_some() {
            if inv.member_type == "guest" {
                WorkspaceRole::Guest
            } else {
                WorkspaceRole::Viewer
            }
        } else {
            WorkspaceRole::parse(&inv.role)?
        };

        let existing_ws: Option<(String, String)> = tx
            .query_row(
                "SELECT role, member_type FROM workspace_members
                 WHERE workspace_id = ?1 AND user_id = ?2",
                params![inv.workspace_id, user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let final_ws_role = if let Some((cur_role_raw, cur_type)) = existing_ws {
            let cur_role = WorkspaceRole::parse(&cur_role_raw)?;
            let upgraded_role = if cur_role >= target_ws_role {
                cur_role
            } else {
                target_ws_role
            };
            let upgraded_type = if cur_type == "member" || inv.member_type == "member" {
                "member"
            } else {
                "guest"
            };
            tx.execute(
                "UPDATE workspace_members
                 SET role = ?3, member_type = ?4, status = 'active'
                 WHERE workspace_id = ?1 AND user_id = ?2",
                params![
                    inv.workspace_id,
                    user_id,
                    upgraded_role.as_str(),
                    upgraded_type
                ],
            )
            .map_err(map_sqlite_err)?;
            upgraded_role
        } else {
            tx.execute(
                "INSERT INTO workspace_members (
                    id, workspace_id, user_id, role, member_type, status, joined_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
                params![
                    ws_member_id,
                    inv.workspace_id,
                    user_id,
                    target_ws_role.as_str(),
                    inv.member_type,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            target_ws_role
        };

        // 플랜 멤버십 (플랜 단위 초대일 때): 기존 더 높은 역할 절대 강등 금지 + 능력 플래그 OR 병합
        let final_plan_role = if let Some(ref pid) = inv.plan_id {
            let target_plan_role = PlanRole::parse(&inv.role)?;
            let existing_pm: Option<(String, i64, i64, i64, i64)> = tx
                .query_row(
                    "SELECT role, cap_cost_view, cap_baseline_approve, cap_export, cap_share_create
                     FROM plan_members WHERE plan_id = ?1 AND user_id = ?2",
                    params![pid, user_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(map_sqlite_err)?;

            let chosen_role = if let Some((cur_raw, c_cost, c_base, c_exp, c_shr)) = existing_pm {
                let cur_role = PlanRole::parse(&cur_raw)?;
                let upgraded = if cur_role >= target_plan_role {
                    cur_role
                } else {
                    target_plan_role
                };
                tx.execute(
                    "UPDATE plan_members
                     SET role = ?3,
                         cap_cost_view = ?4,
                         cap_baseline_approve = ?5,
                         cap_export = ?6,
                         cap_share_create = ?7,
                         admin_grant_until = NULL,
                         updated_at = ?8
                     WHERE plan_id = ?1 AND user_id = ?2",
                    params![
                        pid,
                        user_id,
                        upgraded.as_str(),
                        i64::from(c_cost != 0 || inv.cap_cost_view),
                        i64::from(c_base != 0 || inv.cap_baseline_manage),
                        i64::from(c_exp != 0 || inv.cap_export),
                        i64::from(c_shr != 0 || inv.cap_share_create),
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
                upgraded
            } else {
                let pm_id = plan_member_id.unwrap_or(ws_member_id);
                tx.execute(
                    "INSERT INTO plan_members (
                        id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                        cap_export, cap_share_create, admin_grant_until, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
                    params![
                        pm_id,
                        pid,
                        user_id,
                        target_plan_role.as_str(),
                        i64::from(inv.cap_cost_view),
                        i64::from(inv.cap_baseline_manage),
                        i64::from(inv.cap_export),
                        i64::from(inv.cap_share_create),
                        now
                    ],
                )
                .map_err(map_sqlite_err)?;
                target_plan_role
            };
            Some(chosen_role.as_str().to_string())
        } else {
            None
        };

        // 동일 이메일 미연결 리소스 자동 연결 (`resources.linked_user_id`)
        let linked_resource_count = tx
            .execute(
                "UPDATE resources
                 SET linked_user_id = ?2, account_deleted = 0, updated_at = ?4
                 WHERE workspace_id = ?1
                   AND LOWER(email) = LOWER(?3)
                   AND linked_user_id IS NULL
                   AND deleted_at IS NULL",
                params![inv.workspace_id, user_id, user_email, now],
            )
            .map_err(map_sqlite_err)?;

        if inv.channel == "direct" {
            tx.execute(
                "UPDATE plan_invites
                 SET status = 'accepted', accepted_by = ?2, accepted_at = ?3, updated_at = ?3
                 WHERE id = ?1",
                params![inv.id, user_id, now],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        let primary_role = final_plan_role
            .clone()
            .unwrap_or_else(|| final_ws_role.as_str().to_string());
        Ok(AcceptInviteResult {
            accepted: true,
            workspace_id: inv.workspace_id,
            plan_id: inv.plan_id,
            role: primary_role,
            workspace_role: final_ws_role.as_str().to_string(),
            plan_role: final_plan_role,
            linked_resource_count,
        })
    }

    pub(crate) fn decline_invite_by_token_hash_inner(
        &self,
        token_hash: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, channel, email, member_type, role,
                        cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                        status, invited_by, accepted_by, accepted_at,
                        expires_at, created_at, updated_at
                 FROM plan_invites WHERE token_hash = ?1",
                params![token_hash],
                row_to_invite_summary,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(mut cur) = existing else {
            return Ok(None);
        };
        if cur.status != "pending" {
            return Err(StorageError::Conflict(
                "대기 중(pending)인 초대만 거절할 수 있습니다".to_string(),
            ));
        }

        tx.execute(
            "UPDATE plan_invites SET status = 'declined', updated_at = ?2 WHERE id = ?1",
            params![cur.id, now],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;

        cur.status = "declined".to_string();
        cur.updated_at = now.to_string();
        Ok(Some(cur))
    }

    // =========================================================================
    // Group 02: Public Workspace Invite Links & Access Requests
    // =========================================================================

    pub(crate) fn get_active_workspace_invite_link_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceInviteLinkRecord>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, workspace_id, token_hint, default_role, require_approval,
                    allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                    created_by, created_at, updated_at
             FROM workspace_invite_links
             WHERE workspace_id = ?1 AND revoked_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
            params![workspace_id],
            row_to_invite_link,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit fields for workspace invite link upsert"
    )]
    pub(crate) fn upsert_workspace_invite_link_inner(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        input: &UpsertInviteLinkInput,
        now: &str,
    ) -> Result<(Option<WorkspaceInviteLinkRecord>, bool), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        if !input.enabled {
            tx.execute(
                "UPDATE workspace_invite_links SET revoked_at = ?2, updated_at = ?2
                 WHERE workspace_id = ?1 AND revoked_at IS NULL",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            return Ok((None, false));
        }

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, token_hint, default_role, require_approval,
                        allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM workspace_invite_links
                 WHERE workspace_id = ?1 AND revoked_at IS NULL
                 ORDER BY created_at DESC LIMIT 1",
                params![workspace_id],
                row_to_invite_link,
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let default_role = input.default_role.as_deref().unwrap_or("viewer");
        let require_approval = input.require_approval.unwrap_or(true);
        let allowed_domains = input.allowed_domains.clone().unwrap_or_default();
        let domains_json = serde_json::to_string(&allowed_domains)
            .map_err(|e| StorageError::Database(e.to_string()))?;

        if let Some(cur) = existing {
            tx.execute(
                "UPDATE workspace_invite_links
                 SET default_role = ?2, require_approval = ?3, allowed_domains_json = ?4,
                     max_uses = ?5, updated_at = ?6
                 WHERE id = ?1",
                params![
                    cur.id,
                    default_role,
                    i64::from(require_approval),
                    domains_json,
                    input.max_uses,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            let updated = tx
                .query_row(
                    "SELECT id, workspace_id, token_hint, default_role, require_approval,
                            allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                            created_by, created_at, updated_at
                     FROM workspace_invite_links WHERE id = ?1",
                    params![cur.id],
                    row_to_invite_link,
                )
                .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok((Some(updated), false))
        } else {
            tx.execute(
                "INSERT INTO workspace_invite_links (
                    id, workspace_id, token_hash, token_hint, default_role,
                    require_approval, allowed_domains_json, max_uses, use_count,
                    expires_at, revoked_at, created_by, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, NULL, NULL, ?9, ?10, ?10)",
                params![
                    new_link_id,
                    workspace_id,
                    token_hash,
                    token_hint,
                    default_role,
                    i64::from(require_approval),
                    domains_json,
                    input.max_uses,
                    actor_user_id,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
            let created = tx
                .query_row(
                    "SELECT id, workspace_id, token_hint, default_role, require_approval,
                            allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                            created_by, created_at, updated_at
                     FROM workspace_invite_links WHERE id = ?1",
                    params![new_link_id],
                    row_to_invite_link,
                )
                .map_err(map_sqlite_err)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok((Some(created), true))
        }
    }

    pub(crate) fn rotate_workspace_invite_link_inner(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        now: &str,
    ) -> Result<WorkspaceInviteLinkRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let prev = tx
            .query_row(
                "SELECT id, workspace_id, token_hint, default_role, require_approval,
                        allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM workspace_invite_links
                 WHERE workspace_id = ?1 AND revoked_at IS NULL
                 ORDER BY created_at DESC LIMIT 1",
                params![workspace_id],
                row_to_invite_link,
            )
            .optional()
            .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE workspace_invite_links SET revoked_at = ?2, updated_at = ?2
             WHERE workspace_id = ?1 AND revoked_at IS NULL",
            params![workspace_id, now],
        )
        .map_err(map_sqlite_err)?;

        let (default_role, require_approval, domains_json, max_uses) = if let Some(p) = prev {
            (
                p.default_role,
                p.require_approval,
                serde_json::to_string(&p.allowed_domains)
                    .map_err(|e| StorageError::Database(e.to_string()))?,
                p.max_uses,
            )
        } else {
            ("viewer".to_string(), true, "[]".to_string(), None)
        };

        tx.execute(
            "INSERT INTO workspace_invite_links (
                id, workspace_id, token_hash, token_hint, default_role,
                require_approval, allowed_domains_json, max_uses, use_count,
                expires_at, revoked_at, created_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, NULL, NULL, ?9, ?10, ?10)",
            params![
                new_link_id,
                workspace_id,
                token_hash,
                token_hint,
                default_role,
                i64::from(require_approval),
                domains_json,
                max_uses,
                actor_user_id,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let created = tx
            .query_row(
                "SELECT id, workspace_id, token_hint, default_role, require_approval,
                        allowed_domains_json, max_uses, use_count, expires_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM workspace_invite_links WHERE id = ?1",
                params![new_link_id],
                row_to_invite_link,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(created)
    }

    pub(crate) fn preview_workspace_invite_link_by_hash_inner(
        &self,
        token_hash: &str,
    ) -> Result<Option<(WorkspaceInviteLinkRecord, String)>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT l.id, l.workspace_id, l.token_hint, l.default_role, l.require_approval,
                    l.allowed_domains_json, l.max_uses, l.use_count, l.expires_at, l.revoked_at,
                    l.created_by, l.created_at, l.updated_at, w.name
             FROM workspace_invite_links l
             JOIN workspaces w ON w.id = l.workspace_id
             WHERE l.token_hash = ?1 AND w.trashed_at IS NULL",
            params![token_hash],
            |r| Ok((row_to_invite_link(r)?, r.get(13)?)),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn check_access_request_guard_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
        email: &str,
        domain: &str,
        now: &str,
    ) -> Result<Option<&'static str>, StorageError> {
        let conn = self.lock_conn();
        let blocked: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_access_requests
                 WHERE workspace_id = ?1
                   AND is_blocked = 1
                   AND (
                     (block_scope = 'email' AND LOWER(requester_email) = LOWER(?2))
                     OR (block_scope = 'domain' AND LOWER(requester_domain) = LOWER(?3))
                     OR (block_scope = 'user' AND requester_user_id = ?4)
                     OR (block_scope IS NULL AND LOWER(requester_email) = LOWER(?2))
                   )",
                params![workspace_id, email, domain, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if blocked > 0 {
            return Ok(Some("blocked"));
        }

        let in_cooldown: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_access_requests
                 WHERE workspace_id = ?1
                   AND LOWER(requester_email) = LOWER(?2)
                   AND status = 'rejected'
                   AND cooldown_until IS NOT NULL
                   AND cooldown_until > ?3",
                params![workspace_id, email, now],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if in_cooldown > 0 {
            return Ok(Some("cooldown"));
        }

        Ok(None)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic creation of workspace access request or direct join"
    )]
    pub(crate) fn submit_access_request_inner(
        &self,
        link: &WorkspaceInviteLinkRecord,
        req_id: &str,
        ws_member_id: &str,
        user_id: &str,
        email: &str,
        domain: &str,
        message: Option<&str>,
        now: &str,
    ) -> Result<AccessRequestRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        // 같은 사용자의 대기 중 요청이 있으면 중복 행을 만들거나 사용 횟수를 다시 소모하지 않는다.
        let pending = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests
                 WHERE workspace_id = ?1 AND requester_user_id = ?2 AND status = 'requested'
                 ORDER BY created_at DESC LIMIT 1",
                params![link.workspace_id, user_id],
                row_to_access_request,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if let Some(existing) = pending {
            return Ok(existing);
        }

        // 서비스 계층의 한도 검사는 트랜잭션 밖이므로 동시 요청이 max_uses를 넘지 않게 여기서 다시 막는다.
        let consumed = tx
            .execute(
                "UPDATE workspace_invite_links SET use_count = use_count + 1, updated_at = ?2
                 WHERE id = ?1 AND (max_uses IS NULL OR use_count < max_uses)",
                params![link.id, now],
            )
            .map_err(map_sqlite_err)?;
        if consumed == 0 {
            return Err(StorageError::Conflict(
                "공용 초대 링크 사용 한도를 초과했습니다".to_string(),
            ));
        }

        let status = if link.require_approval {
            "requested"
        } else {
            let target_role = WorkspaceRole::parse(&link.default_role)?;
            upsert_workspace_member_upgrade_only(
                &tx,
                &link.workspace_id,
                user_id,
                ws_member_id,
                target_role,
                "member",
                now,
            )?;
            "approved"
        };

        let assigned_role = if link.require_approval {
            None
        } else {
            Some(link.default_role.as_str())
        };

        tx.execute(
            "INSERT INTO workspace_access_requests (
                id, workspace_id, invite_link_id, requester_user_id,
                requester_email, requester_domain, message, status,
                assigned_role, cooldown_until, is_blocked, block_scope,
                reviewed_by, reviewed_at, review_note, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, 0, NULL, NULL, ?10, NULL, ?11, ?11)",
            params![
                req_id,
                link.workspace_id,
                link.id,
                user_id,
                email,
                domain,
                message,
                status,
                assigned_role,
                if link.require_approval { None } else { Some(now) },
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let rec = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests WHERE id = ?1",
                params![req_id],
                row_to_access_request,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn list_workspace_access_requests_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<AccessRequestRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests
                 WHERE workspace_id = ?1
                 ORDER BY created_at DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![workspace_id], row_to_access_request)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn approve_access_request_inner(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        ws_member_id: &str,
        role_override: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests
                 WHERE id = ?1 AND workspace_id = ?2",
                params![request_id, workspace_id],
                row_to_access_request,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = existing else {
            return Ok(None);
        };
        if cur.status != "requested" {
            return Err(StorageError::Conflict(
                "대기 중(requested)인 접근 요청만 승인할 수 있습니다".to_string(),
            ));
        }

        let role_str = role_override.unwrap_or("viewer");
        let role = WorkspaceRole::parse(role_str)?;
        if let Some(ref uid) = cur.requester_user_id {
            upsert_workspace_member_upgrade_only(
                &tx,
                workspace_id,
                uid,
                ws_member_id,
                role,
                "member",
                now,
            )?;
        }

        tx.execute(
            "UPDATE workspace_access_requests
             SET status = 'approved', assigned_role = ?2, reviewed_by = ?3,
                 reviewed_at = ?4, updated_at = ?4
             WHERE id = ?1",
            params![request_id, role.as_str(), reviewer_id, now],
        )
        .map_err(map_sqlite_err)?;

        let updated = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests WHERE id = ?1",
                params![request_id],
                row_to_access_request,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn reject_access_request_inner(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        input: &RejectAccessRequestInput,
        cooldown_until: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests
                 WHERE id = ?1 AND workspace_id = ?2",
                params![request_id, workspace_id],
                row_to_access_request,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if existing.is_none() {
            return Ok(None);
        }

        let status = if input.block { "blocked" } else { "rejected" };
        let block_scope = if input.block {
            Some(input.block_scope.as_deref().unwrap_or("email"))
        } else {
            None
        };

        tx.execute(
            "UPDATE workspace_access_requests
             SET status = ?2, cooldown_until = ?3, is_blocked = ?4, block_scope = ?5,
                 reviewed_by = ?6, reviewed_at = ?7, review_note = ?8, updated_at = ?7
             WHERE id = ?1",
            params![
                request_id,
                status,
                cooldown_until,
                i64::from(input.block),
                block_scope,
                reviewer_id,
                now,
                input.reason
            ],
        )
        .map_err(map_sqlite_err)?;

        let updated = tx
            .query_row(
                "SELECT id, workspace_id, invite_link_id, requester_user_id,
                        requester_email, requester_domain, message, status,
                        assigned_role, cooldown_until, is_blocked, block_scope,
                        reviewed_by, reviewed_at, review_note, created_at, updated_at
                 FROM workspace_access_requests WHERE id = ?1",
                params![request_id],
                row_to_access_request,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    // =========================================================================
    // Group 02: External Shares & Public Viewer (`/s/:token`)
    // =========================================================================

    pub(crate) fn build_plan_share_read_model_inner(
        &self,
        plan_id: &str,
    ) -> Result<Option<Value>, StorageError> {
        let conn = self.lock_conn();
        let plan_row: Option<(String, String, String, String, String, String)> = conn
            .query_row(
                "SELECT id, name, lifecycle, start_date, status_date, calendar_json
                 FROM plans WHERE id = ?1 AND lifecycle <> 'trashed'",
                params![plan_id],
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
        let Some((id, name, lifecycle, start_date, status_date, calendar_raw)) = plan_row else {
            return Ok(None);
        };

        let entities = query_share_plan_entities(&conn, plan_id)?;
        let tasks = entities.tasks;
        let dependencies = entities.dependencies;
        let execution_tasks = entities.execution_tasks;
        let total_tasks = tasks.len();
        #[expect(
            clippy::cast_precision_loss,
            reason = "task count is small and progress percentage is display-only"
        )]
        let avg_progress = if total_tasks == 0 {
            0.0
        } else {
            let sum: f64 = tasks
                .iter()
                .filter_map(|t| t.get("percentComplete").and_then(Value::as_f64))
                .sum();
            (sum / total_tasks as f64).round()
        };

        let calendar: Value = serde_json::from_str(&calendar_raw).unwrap_or_else(|_| json!({}));
        let mut model = json!({
            "planId": id,
            "planName": name,
            "plan": {
                "id": id,
                "name": name,
                "lifecycle": lifecycle,
                "startDate": start_date,
                "statusDate": status_date,
                "progress": avg_progress,
                "taskCount": total_tasks
            },
            "summary": {
                "totalTasks": total_tasks,
                "overallProgress": avg_progress,
                "progressPercent": avg_progress,
                "startDate": start_date,
            },
            "calendar": calendar,
            "tasks": tasks,
            "rows": tasks,
            "dependencies": dependencies,
            "executionTasks": execution_tasks
        });
        redact_s4_financial_json(&mut model);
        Ok(Some(model))
    }

    pub(crate) fn create_plan_share_inner(
        &self,
        share: &PlanShareInternal,
    ) -> Result<PlanShareRecord, StorageError> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO plan_shares (
                id, workspace_id, plan_id, mode, access_mode, token_hash, token_hint,
                password_hash, label, permissions_json, read_model_json,
                include_ws_shortcut, max_views, view_count, expires_at,
                paused_at, revoked_at, created_by, created_at, updated_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, ?14,
                NULL, NULL, ?15, ?16, ?17
             )",
            params![
                share.record.id,
                share.record.workspace_id,
                share.record.plan_id,
                share.record.mode,
                share.record.access_mode,
                share.token_hash,
                share.record.token_hint,
                share.password_hash,
                share.record.label,
                share.record.permissions.to_string(),
                share.read_model.to_string(),
                i64::from(share.record.include_ws_shortcut),
                share.record.max_views,
                share.record.expires_at,
                share.record.created_by,
                share.record.created_at,
                share.record.updated_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        Ok(share.record.clone())
    }

    pub(crate) fn list_plan_shares_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<PlanShareRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                        password_hash, label, permissions_json, include_ws_shortcut,
                        max_views, view_count, expires_at, paused_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM plan_shares
                 WHERE plan_id = ?1
                 ORDER BY created_at DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_plan_share)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn list_workspace_shares_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<PlanShareRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                        password_hash, label, permissions_json, include_ws_shortcut,
                        max_views, view_count, expires_at, paused_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM plan_shares
                 WHERE workspace_id = ?1
                 ORDER BY created_at DESC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![workspace_id], row_to_plan_share)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn get_plan_share_by_id_inner(
        &self,
        share_id: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                    password_hash, label, permissions_json, include_ws_shortcut,
                    max_views, view_count, expires_at, paused_at, revoked_at,
                    created_by, created_at, updated_at
             FROM plan_shares WHERE id = ?1",
            params![share_id],
            row_to_plan_share,
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn get_plan_share_by_token_hash_inner(
        &self,
        token_hash: &str,
    ) -> Result<Option<PlanShareInternal>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT s.id, s.workspace_id, s.plan_id, s.mode, s.access_mode, s.token_hint,
                    s.password_hash, s.label, s.permissions_json, s.include_ws_shortcut,
                    s.max_views, s.view_count, s.expires_at, s.paused_at, s.revoked_at,
                    s.created_by, s.created_at, s.updated_at,
                    s.token_hash, s.read_model_json, p.lifecycle
             FROM plan_shares s
             JOIN plans p ON p.id = s.plan_id
             WHERE s.token_hash = ?1",
            params![token_hash],
            |r| {
                let record = row_to_plan_share(r)?;
                let password_hash: Option<String> = r.get(6)?;
                let token_hash_val: String = r.get(18)?;
                let read_model_raw: String = r.get(19)?;
                let plan_lifecycle: String = r.get(20)?;
                Ok(PlanShareInternal {
                    record,
                    token_hash: token_hash_val,
                    password_hash,
                    read_model: serde_json::from_str(&read_model_raw).unwrap_or_else(|_| json!({})),
                    plan_lifecycle,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn patch_plan_share_inner(
        &self,
        share_id: &str,
        input: &PatchPlanShareInput,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                        password_hash, label, permissions_json, include_ws_shortcut,
                        max_views, view_count, expires_at, paused_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM plan_shares WHERE id = ?1",
                params![share_id],
                row_to_plan_share,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = existing else {
            return Ok(None);
        };
        if cur.revoked_at.is_some() {
            return Err(StorageError::Conflict(
                "이미 철회된 공유 링크는 수정할 수 없습니다".to_string(),
            ));
        }

        let label = input.label.as_deref().unwrap_or(&cur.label);
        let paused_at = match input.paused {
            Some(true) => cur
                .paused_at
                .as_deref()
                .or(Some(now))
                .map(ToString::to_string),
            Some(false) => None,
            None => cur.paused_at.clone(),
        };
        let expires_at = match &input.expires_at {
            Some(opt) => opt.clone(),
            None => cur.expires_at.clone(),
        };
        let max_views = match input.max_views {
            Some(opt) => opt,
            None => cur.max_views,
        };
        let created_by = input.owner_user_id.as_deref().or(cur.created_by.as_deref());

        tx.execute(
            "UPDATE plan_shares
             SET label = ?2, paused_at = ?3, expires_at = ?4, max_views = ?5,
                 created_by = ?6, updated_at = ?7
             WHERE id = ?1",
            params![share_id, label, paused_at, expires_at, max_views, created_by, now],
        )
        .map_err(map_sqlite_err)?;

        let updated = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                        password_hash, label, permissions_json, include_ws_shortcut,
                        max_views, view_count, expires_at, paused_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM plan_shares WHERE id = ?1",
                params![share_id],
                row_to_plan_share,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn rotate_plan_share_inner(
        &self,
        share_id: &str,
        new_token_hash: &str,
        new_token_hint: &str,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let changed = tx
            .execute(
                "UPDATE plan_shares
                 SET token_hash = ?2, token_hint = ?3, updated_at = ?4
                 WHERE id = ?1 AND revoked_at IS NULL",
                params![share_id, new_token_hash, new_token_hint, now],
            )
            .map_err(map_sqlite_err)?;
        if changed == 0 {
            return Ok(None);
        }
        let updated = tx
            .query_row(
                "SELECT id, workspace_id, plan_id, mode, access_mode, token_hint,
                        password_hash, label, permissions_json, include_ws_shortcut,
                        max_views, view_count, expires_at, paused_at, revoked_at,
                        created_by, created_at, updated_at
                 FROM plan_shares WHERE id = ?1",
                params![share_id],
                row_to_plan_share,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn revoke_plan_share_inner(
        &self,
        share_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "UPDATE plan_shares SET revoked_at = ?2, updated_at = ?2
                 WHERE id = ?1 AND revoked_at IS NULL",
                params![share_id, now],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn bulk_pause_workspace_shares_inner(
        &self,
        workspace_id: &str,
        now: &str,
    ) -> Result<usize, StorageError> {
        let conn = self.lock_conn();
        let paused = conn
            .execute(
                "UPDATE plan_shares SET paused_at = ?2, updated_at = ?2
                 WHERE workspace_id = ?1 AND paused_at IS NULL AND revoked_at IS NULL",
                params![workspace_id, now],
            )
            .map_err(map_sqlite_err)?;
        Ok(paused)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic 6h deduplicated share view counting and logging"
    )]
    pub(crate) fn record_share_access_inner(
        &self,
        log_id: &str,
        share_id: &str,
        session_key: &str,
        viewer_user_id: Option<&str>,
        outcome: &str,
        ip_address: Option<&str>,
        dedup_since: &str,
        now: &str,
    ) -> Result<(bool, i64), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let counted = if outcome == "ok" {
            let recent: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM share_access_logs
                     WHERE share_id = ?1
                       AND session_key = ?2
                       AND outcome = 'ok'
                       AND counted_as_view = 1
                       AND accessed_at > ?3",
                    params![share_id, session_key, dedup_since],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            recent == 0
        } else {
            false
        };

        if counted {
            tx.execute(
                "UPDATE plan_shares SET view_count = view_count + 1, updated_at = ?2
                 WHERE id = ?1",
                params![share_id, now],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.execute(
            "INSERT INTO share_access_logs (
                id, share_id, session_key, viewer_user_id, outcome,
                counted_as_view, ip_address, accessed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                log_id,
                share_id,
                session_key,
                viewer_user_id,
                outcome,
                i64::from(counted),
                ip_address,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        let view_count: i64 = tx
            .query_row(
                "SELECT view_count FROM plan_shares WHERE id = ?1",
                params![share_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok((counted, view_count))
    }

    // =========================================================================
    // Group 02: Member Admin, Break-Glass, Ownership Transfer & Audit Logs
    // =========================================================================

    pub(crate) fn get_workspace_member_role_and_type_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, String)>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT wm.role, wm.member_type
             FROM workspace_members wm
             JOIN workspaces w ON w.id = wm.workspace_id
             WHERE wm.workspace_id = ?1
               AND wm.user_id = ?2
               AND wm.status = 'active'
               AND w.trashed_at IS NULL",
            params![workspace_id, user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn list_workspace_members_inner(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<WorkspaceMemberRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT wm.id, wm.workspace_id, wm.user_id, u.email, u.display_name,
                        u.avatar_url, wm.role, wm.member_type, wm.status, wm.joined_at
                 FROM workspace_members wm
                 JOIN users u ON u.id = wm.user_id
                 WHERE wm.workspace_id = ?1 AND wm.status IN ('active','suspended')
                 ORDER BY wm.joined_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![workspace_id], row_to_ws_member)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn get_member_impact_inner(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<MemberImpactSummary, StorageError> {
        let conn = self.lock_conn();
        let owned_plan_count: i64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM plan_members pm
                 JOIN plans p ON p.id = pm.plan_id
                 WHERE p.workspace_id = ?1
                   AND p.lifecycle <> 'trashed'
                   AND pm.user_id = ?2
                   AND pm.role = 'owner'",
                params![workspace_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        let active_share_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM plan_shares
                 WHERE workspace_id = ?1 AND created_by = ?2
                   AND revoked_at IS NULL AND paused_at IS NULL",
                params![workspace_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        let assigned_task_count: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT ea.entity_id)
                 FROM entity_assignees ea
                 JOIN plans p ON p.id = ea.plan_id
                 JOIN execution_tasks et
                   ON et.id = ea.entity_id
                  AND et.plan_id = ea.plan_id
                  AND et.deleted_seq IS NULL
                 WHERE p.workspace_id = ?1
                   AND p.lifecycle <> 'trashed'
                   AND ea.entity_type = 'execution_task'
                   AND ea.deleted_seq IS NULL
                   AND (
                     ea.assignee_ref = ?2
                     OR ea.assignee_ref IN (
                       SELECT r.id FROM resources r
                       WHERE r.workspace_id = ?1
                         AND r.linked_user_id = ?2
                         AND r.deleted_at IS NULL
                     )
                   )",
                params![workspace_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        let is_owner: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_members
                 WHERE workspace_id = ?1 AND user_id = ?2 AND role = 'owner' AND status = 'active'",
                params![workspace_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        let total_owners: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_members
                 WHERE workspace_id = ?1 AND role = 'owner' AND status = 'active'",
                params![workspace_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        Ok(MemberImpactSummary {
            user_id: user_id.to_string(),
            owned_plans_count: owned_plan_count,
            active_shares_count: active_share_count,
            assigned_tasks_count: assigned_task_count,
            is_sole_workspace_owner: is_owner > 0 && total_owners == 1,
        })
    }

    pub(crate) fn count_active_workspace_owners_inner(
        &self,
        workspace_id: &str,
    ) -> Result<i64, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT COUNT(*) FROM workspace_members
             WHERE workspace_id = ?1 AND role = 'owner' AND status = 'active'",
            params![workspace_id],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)
    }

    pub(crate) fn patch_workspace_member_inner(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        input: &PatchWorkspaceMemberInput,
        now: &str,
    ) -> Result<Option<WorkspaceMemberRecord>, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT wm.id, wm.workspace_id, wm.user_id, u.email, u.display_name,
                        u.avatar_url, wm.role, wm.member_type, wm.status, wm.joined_at
                 FROM workspace_members wm
                 JOIN users u ON u.id = wm.user_id
                 WHERE wm.workspace_id = ?1 AND wm.user_id = ?2",
                params![workspace_id, target_user_id],
                row_to_ws_member,
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(cur) = existing else {
            return Ok(None);
        };

        let next_role = input.role.as_deref().unwrap_or(&cur.role);
        let next_status = input.status.as_deref().unwrap_or(&cur.status);

        tx.execute(
            "UPDATE workspace_members SET role = ?3, status = ?4
             WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, target_user_id, next_role, next_status],
        )
        .map_err(map_sqlite_err)?;

        // 중지(suspended) 전환 시 해당 사용자 활성 세션·PAT 폐기 및 해당 워크스페이스 활성 공유 일시중지 (FLOW-018, EDGE-065)
        if next_status == "suspended" {
            tx.execute(
                "UPDATE auth_sessions SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL",
                params![target_user_id, now],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "UPDATE personal_access_tokens SET revoked_at = ?2
                 WHERE user_id = ?1 AND revoked_at IS NULL",
                params![target_user_id, now],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "UPDATE plan_shares SET paused_at = ?3, updated_at = ?3
                 WHERE created_by = ?2 AND paused_at IS NULL AND revoked_at IS NULL
                   AND (workspace_id = ?1 OR plan_id IN (SELECT id FROM plans WHERE workspace_id = ?1))",
                params![workspace_id, target_user_id, now],
            )
            .map_err(map_sqlite_err)?;
        }

        let updated = tx
            .query_row(
                "SELECT wm.id, wm.workspace_id, wm.user_id, u.email, u.display_name,
                        u.avatar_url, wm.role, wm.member_type, wm.status, wm.joined_at
                 FROM workspace_members wm
                 JOIN users u ON u.id = wm.user_id
                 WHERE wm.workspace_id = ?1 AND wm.user_id = ?2",
                params![workspace_id, target_user_id],
                row_to_ws_member,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(Some(updated))
    }

    pub(crate) fn remove_or_leave_workspace_member_inner(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        new_status: &str,
    ) -> Result<bool, StorageError> {
        let now = chrono::Utc::now().to_rfc3339();
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let changed = tx
            .execute(
                "UPDATE workspace_members SET status = ?3
                 WHERE workspace_id = ?1 AND user_id = ?2 AND status IN ('active','suspended')",
                params![workspace_id, target_user_id, new_status],
            )
            .map_err(map_sqlite_err)?;
        if changed > 0 {
            tx.execute(
                "UPDATE plan_shares SET paused_at = ?3, updated_at = ?3
                 WHERE created_by = ?2 AND paused_at IS NULL AND revoked_at IS NULL
                   AND (workspace_id = ?1 OR plan_id IN (SELECT id FROM plans WHERE workspace_id = ?1))",
                params![workspace_id, target_user_id, now],
            )
            .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn list_plan_members_inner(
        &self,
        plan_id: &str,
    ) -> Result<Vec<PlanMemberRecord>, StorageError> {
        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT pm.id, pm.plan_id, pm.user_id, u.email, u.display_name,
                        pm.role, pm.cap_cost_view, pm.cap_baseline_approve,
                        pm.cap_export, pm.cap_share_create, pm.admin_grant_until,
                        pm.created_at, pm.updated_at
                 FROM plan_members pm
                 JOIN users u ON u.id = pm.user_id
                 WHERE pm.plan_id = ?1
                 ORDER BY pm.created_at ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![plan_id], row_to_plan_member)
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    pub(crate) fn count_plan_owners_inner(&self, plan_id: &str) -> Result<i64, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT COUNT(*) FROM plan_members WHERE plan_id = ?1 AND role = 'owner'",
            params![plan_id],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)
    }

    pub(crate) fn upsert_plan_member_inner(
        &self,
        plan_id: &str,
        target_user_id: &str,
        new_id: &str,
        input: &UpsertPlanMemberInput,
        now: &str,
    ) -> Result<PlanMemberRecord, StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let existing = tx
            .query_row(
                "SELECT pm.id, pm.plan_id, pm.user_id, u.email, u.display_name,
                        pm.role, pm.cap_cost_view, pm.cap_baseline_approve,
                        pm.cap_export, pm.cap_share_create, pm.admin_grant_until,
                        pm.created_at, pm.updated_at
                 FROM plan_members pm
                 JOIN users u ON u.id = pm.user_id
                 WHERE pm.plan_id = ?1 AND pm.user_id = ?2",
                params![plan_id, target_user_id],
                row_to_plan_member,
            )
            .optional()
            .map_err(map_sqlite_err)?;

        if let Some(cur) = existing {
            let role = input.role.as_deref().unwrap_or(&cur.role);
            let cap_cost = input.cap_cost_view.unwrap_or(cur.cap_cost_view);
            let cap_base = input
                .cap_baseline_approve
                .unwrap_or(cur.cap_baseline_approve);
            let cap_exp = input.cap_export.unwrap_or(cur.cap_export);
            let cap_shr = input.cap_share_create.unwrap_or(cur.cap_share_create);
            tx.execute(
                "UPDATE plan_members
                 SET role = ?3, cap_cost_view = ?4, cap_baseline_approve = ?5,
                     cap_export = ?6, cap_share_create = ?7,
                     admin_grant_until = NULL, updated_at = ?8
                 WHERE plan_id = ?1 AND user_id = ?2",
                params![
                    plan_id,
                    target_user_id,
                    role,
                    i64::from(cap_cost),
                    i64::from(cap_base),
                    i64::from(cap_exp),
                    i64::from(cap_shr),
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
        } else {
            let role = input.role.as_deref().unwrap_or("viewer");
            let cap_cost = input
                .cap_cost_view
                .unwrap_or(matches!(role, "owner" | "admin"));
            let cap_base = input
                .cap_baseline_approve
                .unwrap_or(matches!(role, "owner" | "admin"));
            let cap_exp = input
                .cap_export
                .unwrap_or(matches!(role, "owner" | "admin" | "editor"));
            let cap_shr = input
                .cap_share_create
                .unwrap_or(matches!(role, "owner" | "admin"));
            tx.execute(
                "INSERT INTO plan_members (
                    id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                    cap_export, cap_share_create, admin_grant_until, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)",
                params![
                    new_id,
                    plan_id,
                    target_user_id,
                    role,
                    i64::from(cap_cost),
                    i64::from(cap_base),
                    i64::from(cap_exp),
                    i64::from(cap_shr),
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        let rec = tx
            .query_row(
                "SELECT pm.id, pm.plan_id, pm.user_id, u.email, u.display_name,
                        pm.role, pm.cap_cost_view, pm.cap_baseline_approve,
                        pm.cap_export, pm.cap_share_create, pm.admin_grant_until,
                        pm.created_at, pm.updated_at
                 FROM plan_members pm
                 JOIN users u ON u.id = pm.user_id
                 WHERE pm.plan_id = ?1 AND pm.user_id = ?2",
                params![plan_id, target_user_id],
                row_to_plan_member,
            )
            .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rec)
    }

    pub(crate) fn delete_plan_member_inner(
        &self,
        plan_id: &str,
        target_user_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock_conn();
        let changed = conn
            .execute(
                "DELETE FROM plan_members WHERE plan_id = ?1 AND user_id = ?2",
                params![plan_id, target_user_id],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    pub(crate) fn get_plan_workspace_id_inner(
        &self,
        plan_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT workspace_id FROM plans WHERE id = ?1 AND lifecycle <> 'trashed'",
            params![plan_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    pub(crate) fn grant_plan_break_glass_inner(
        &self,
        plan_id: &str,
        user_id: &str,
        new_id: &str,
        admin_grant_until: &str,
        now: &str,
    ) -> Result<BreakGlassResult, StorageError> {
        let conn = self.lock_conn();
        // X19 Break-Glass: 기본 읽기 전용('viewer', cap_cost_view=0) 임시 부여 + 만료 시각 고정
        conn.execute(
            "INSERT INTO plan_members (
                id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                cap_export, cap_share_create, admin_grant_until, created_at, updated_at
             ) VALUES (?1, ?2, ?3, 'viewer', 0, 0, 0, 0, ?4, ?5, ?5)
             ON CONFLICT (plan_id, user_id) DO UPDATE SET
                admin_grant_until = excluded.admin_grant_until,
                updated_at = excluded.updated_at
             WHERE plan_members.admin_grant_until IS NOT NULL",
            params![new_id, plan_id, user_id, admin_grant_until, now],
        )
        .map_err(map_sqlite_err)?;
        let role: String = conn
            .query_row(
                "SELECT role FROM plan_members WHERE plan_id = ?1 AND user_id = ?2",
                params![plan_id, user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Ok(BreakGlassResult {
            plan_id: plan_id.to_string(),
            user_id: user_id.to_string(),
            role,
            admin_grant_until: admin_grant_until.to_string(),
            reason: String::new(),
        })
    }

    pub(crate) fn transfer_workspace_ownership_inner(
        &self,
        workspace_id: &str,
        from_user_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let target_active: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM workspace_members
                 WHERE workspace_id = ?1 AND user_id = ?2 AND status = 'active' AND member_type = 'member'",
                params![workspace_id, to_user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if target_active == 0 {
            return Err(StorageError::NotFound(format!(
                "workspace_member={to_user_id}"
            )));
        }

        tx.execute(
            "UPDATE workspace_members SET role = 'owner'
             WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, to_user_id],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE workspace_members SET role = 'admin'
             WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, from_user_id],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE workspaces SET owner_user_id = ?2, updated_at = ?3 WHERE id = ?1",
            params![workspace_id, to_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(crate) fn transfer_plan_ownership_inner(
        &self,
        plan_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let target_exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM plan_members WHERE plan_id = ?1 AND user_id = ?2",
                params![plan_id, to_user_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if target_exists == 0 {
            return Err(StorageError::NotFound(format!("plan_member={to_user_id}")));
        }

        tx.execute(
            "UPDATE plan_members SET role = 'admin', updated_at = ?2
             WHERE plan_id = ?1 AND role = 'owner' AND user_id <> ?3",
            params![plan_id, now, to_user_id],
        )
        .map_err(map_sqlite_err)?;
        tx.execute(
            "UPDATE plan_members
             SET role = 'owner', cap_cost_view = 1, cap_baseline_approve = 1,
                 cap_export = 1, cap_share_create = 1, admin_grant_until = NULL,
                 updated_at = ?3
             WHERE plan_id = ?1 AND user_id = ?2",
            params![plan_id, to_user_id, now],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(crate) fn query_audit_logs_inner(
        &self,
        workspace_id: &str,
        query: &AuditLogQuery,
    ) -> Result<Vec<AuditLogItem>, StorageError> {
        let limit = i64::from(query.limit.unwrap_or(100).clamp(1, 500));
        let offset = i64::from(query.offset.unwrap_or(0));
        let target_pattern = query.target_type.as_deref().map(|t| format!("{t}.%"));

        let conn = self.lock_conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, plan_id, actor_user_id, action, detail_json, ip_address, created_at
                 FROM audit_logs
                 WHERE workspace_id = ?1
                   AND (?2 IS NULL OR action = ?2)
                   AND (?3 IS NULL OR actor_user_id = ?3)
                   AND (?4 IS NULL OR action LIKE ?4)
                   AND (?5 IS NULL OR created_at >= ?5)
                   AND (?6 IS NULL OR created_at <= ?6)
                 ORDER BY created_at DESC
                 LIMIT ?7 OFFSET ?8",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(
                params![
                    workspace_id,
                    query.action,
                    query.actor_id,
                    target_pattern,
                    query.from,
                    query.to,
                    limit,
                    offset
                ],
                |r| {
                    let detail_raw: String = r.get(5)?;
                    Ok(AuditLogItem {
                        id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        plan_id: r.get(2)?,
                        actor_user_id: r.get(3)?,
                        action: r.get(4)?,
                        detail: serde_json::from_str(&detail_raw).unwrap_or_else(|_| json!({})),
                        ip_address: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }
}

fn upsert_workspace_member_upgrade_only(
    tx: &Connection,
    workspace_id: &str,
    user_id: &str,
    ws_member_id: &str,
    target_role: WorkspaceRole,
    member_type: &str,
    now: &str,
) -> Result<(), StorageError> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT role, member_type FROM workspace_members
             WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite_err)?;

    if let Some((cur_raw, cur_type)) = existing {
        let cur_role = WorkspaceRole::parse(&cur_raw)?;
        let upgraded = if cur_role >= target_role {
            cur_role
        } else {
            target_role
        };
        let next_type = if cur_type == "member" || member_type == "member" {
            "member"
        } else {
            "guest"
        };
        tx.execute(
            "UPDATE workspace_members
             SET role = ?3, member_type = ?4, status = 'active'
             WHERE workspace_id = ?1 AND user_id = ?2",
            params![workspace_id, user_id, upgraded.as_str(), next_type],
        )
        .map_err(map_sqlite_err)?;
    } else {
        tx.execute(
            "INSERT INTO workspace_members (
                id, workspace_id, user_id, role, member_type, status, joined_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
            params![
                ws_member_id,
                workspace_id,
                user_id,
                target_role.as_str(),
                member_type,
                now
            ],
        )
        .map_err(map_sqlite_err)?;
    }
    Ok(())
}

fn load_user_profile_tx(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<UserProfile>, StorageError> {
    let row = conn
        .query_row(
            "SELECT id, email, display_name, title, affiliation, avatar_url,
                    theme, locale, my_tasks_assignee, status,
                    deletion_requested_at, deletion_scheduled_for, created_at, updated_at
             FROM users WHERE id = ?1",
            params![user_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                ))
            },
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let Some(t) = row else {
        return Ok(None);
    };
    Ok(Some(UserProfile {
        id: t.0,
        email: t.1,
        display_name: t.2,
        title: t.3,
        affiliation: t.4,
        avatar_url: t.5,
        theme: t.6,
        locale: t.7,
        my_tasks_assignee: t.8,
        status: UserStatus::parse(&t.9)?,
        deletion_requested_at: t.10,
        deletion_scheduled_for: t.11,
        created_at: t.12,
        updated_at: t.13,
    }))
}

fn row_to_pat_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<PatSummary> {
    let scopes_raw: String = r.get(4)?;
    Ok(PatSummary {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        token_prefix: r.get(3)?,
        scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
        client_type: r.get(5)?,
        device_name: r.get(6)?,
        last_used_at: r.get(7)?,
        expires_at: r.get(8)?,
        revoked_at: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn row_to_device_auth(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceAuthRow> {
    let scopes_raw: String = r.get(3)?;
    Ok(DeviceAuthRow {
        id: r.get(0)?,
        device_name: r.get(1)?,
        client_type: r.get(2)?,
        requested_scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
        connect_token_hash: r.get(4)?,
        numeric_code_hash: r.get(5)?,
        failed_attempts: r.get(6)?,
        status: r.get(7)?,
        approved_user_id: r.get(8)?,
        issued_pat_id: r.get(9)?,
        expires_at: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn row_to_invite_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlanInviteSummary> {
    Ok(PlanInviteSummary {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        plan_id: r.get(2)?,
        channel: r.get(3)?,
        email: r.get(4)?,
        member_type: r.get(5)?,
        role: r.get(6)?,
        cap_cost_view: r.get::<_, i64>(7)? != 0,
        cap_share_create: r.get::<_, i64>(8)? != 0,
        cap_export: r.get::<_, i64>(9)? != 0,
        cap_baseline_manage: r.get::<_, i64>(10)? != 0,
        status: r.get(11)?,
        invited_by: r.get(12)?,
        accepted_by: r.get(13)?,
        accepted_at: r.get(14)?,
        expires_at: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

fn row_to_invite_link(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceInviteLinkRecord> {
    let domains_raw: String = r.get(5)?;
    Ok(WorkspaceInviteLinkRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        token_hint: r.get(2)?,
        default_role: r.get(3)?,
        require_approval: r.get::<_, i64>(4)? != 0,
        allowed_domains: serde_json::from_str(&domains_raw).unwrap_or_default(),
        max_uses: r.get(6)?,
        use_count: r.get(7)?,
        expires_at: r.get(8)?,
        revoked_at: r.get(9)?,
        created_by: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

fn row_to_access_request(r: &rusqlite::Row<'_>) -> rusqlite::Result<AccessRequestRecord> {
    Ok(AccessRequestRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        invite_link_id: r.get(2)?,
        requester_user_id: r.get(3)?,
        requester_email: r.get(4)?,
        requester_domain: r.get(5)?,
        message: r.get(6)?,
        status: r.get(7)?,
        assigned_role: r.get(8)?,
        cooldown_until: r.get(9)?,
        is_blocked: r.get::<_, i64>(10)? != 0,
        block_scope: r.get(11)?,
        reviewed_by: r.get(12)?,
        reviewed_at: r.get(13)?,
        review_note: r.get(14)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

fn row_to_plan_share(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlanShareRecord> {
    let pw_hash: Option<String> = r.get(6)?;
    let perms_raw: String = r.get(8)?;
    Ok(PlanShareRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        plan_id: r.get(2)?,
        mode: r.get(3)?,
        access_mode: r.get(4)?,
        token_hint: r.get(5)?,
        has_password: pw_hash.is_some(),
        label: r.get(7)?,
        permissions: serde_json::from_str(&perms_raw).unwrap_or_else(|_| json!({})),
        include_ws_shortcut: r.get::<_, i64>(9)? != 0,
        max_views: r.get(10)?,
        view_count: r.get(11)?,
        expires_at: r.get(12)?,
        paused_at: r.get(13)?,
        revoked_at: r.get(14)?,
        created_by: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

fn row_to_ws_member(r: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceMemberRecord> {
    Ok(WorkspaceMemberRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        user_id: r.get(2)?,
        email: r.get(3)?,
        display_name: r.get(4)?,
        avatar_url: r.get(5)?,
        role: r.get(6)?,
        member_type: r.get(7)?,
        status: r.get(8)?,
        joined_at: r.get(9)?,
    })
}

fn row_to_plan_member(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlanMemberRecord> {
    Ok(PlanMemberRecord {
        id: r.get(0)?,
        plan_id: r.get(1)?,
        user_id: r.get(2)?,
        email: r.get(3)?,
        display_name: r.get(4)?,
        role: r.get(5)?,
        cap_cost_view: r.get::<_, i64>(6)? != 0,
        cap_baseline_approve: r.get::<_, i64>(7)? != 0,
        cap_export: r.get::<_, i64>(8)? != 0,
        cap_share_create: r.get::<_, i64>(9)? != 0,
        admin_grant_until: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

struct SharePlanEntities {
    tasks: Vec<Value>,
    dependencies: Vec<Value>,
    execution_tasks: Vec<Value>,
}

fn query_share_plan_entities(
    conn: &rusqlite::Connection,
    plan_id: &str,
) -> Result<SharePlanEntities, StorageError> {
    let mut stmt_tasks = conn
        .prepare(
            "SELECT id, parent_id, rank, name, duration, percent_complete, deadline
             FROM wbs_tasks
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY COALESCE(parent_id, ''), rank ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let tasks: Vec<Value> = stmt_tasks
        .query_map(params![plan_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "parentId": r.get::<_, Option<String>>(1)?,
                "rank": r.get::<_, String>(2)?,
                "name": r.get::<_, String>(3)?,
                "duration": r.get::<_, i64>(4)?,
                "percentComplete": r.get::<_, f64>(5)?,
                "deadline": r.get::<_, Option<String>>(6)?,
            }))
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut stmt_deps = conn
        .prepare(
            "SELECT id, predecessor_id, successor_id, dep_type, lag
             FROM wbs_dependencies
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY id ASC",
        )
        .map_err(map_sqlite_err)?;
    let dependencies: Vec<Value> = stmt_deps
        .query_map(params![plan_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "predecessorId": r.get::<_, String>(1)?,
                "successorId": r.get::<_, String>(2)?,
                "depType": r.get::<_, String>(3)?,
                "lag": r.get::<_, i64>(4)?,
            }))
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    let mut stmt_exec = conn
        .prepare(
            "SELECT id, title, status, priority, due_date
             FROM execution_tasks
             WHERE plan_id = ?1 AND deleted_seq IS NULL
             ORDER BY rank ASC, id ASC",
        )
        .map_err(map_sqlite_err)?;
    let execution_tasks: Vec<Value> = stmt_exec
        .query_map(params![plan_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "title": r.get::<_, String>(1)?,
                "status": r.get::<_, String>(2)?,
                "priority": r.get::<_, Option<String>>(3)?,
                "dueDate": r.get::<_, Option<String>>(4)?,
            }))
        })
        .map_err(map_sqlite_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_sqlite_err)?;

    Ok(SharePlanEntities {
        tasks,
        dependencies,
        execution_tasks,
    })
}
