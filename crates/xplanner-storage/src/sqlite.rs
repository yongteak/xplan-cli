use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xplanner_domain::{
    AcceptIntakeToTaskResult, AcceptInviteResult, AccessRequestRecord, AttachmentEntityType,
    AttachmentMeta, AuditLogEntry, AuditLogItem, AuditLogQuery, AuthSessionRecord,
    BreakGlassResult, BulkUpsertResourcesInput, CapabilityWorkspaceInfo, ChecklistItemRecord,
    ClonePlanInput, CloseWeeklyInput, CommentRecord, ConflictPolicy, CreateChecklistItemInput,
    CreateCommentInput, CreateCostActualInput, CreateDocumentInput, CreateEntityLinkInput,
    CreateExecutionTaskInput, CreateGateTagInput, CreateIntakeInput, CreateRecordInput,
    CreateResourceAssignmentInput, CreateResourceInput, CreateSnapshotInput, CreateSolutionInput,
    CreateStakeholderInput, CreateTaskFromRecordInput, CreateTeamInput,
    CreateWorkFromDocumentInput, CreateWorkspaceInput, DeviceAuthRow, DocumentDetail,
    DocumentSummary, EntityAssigneeRecord, EntityLabelRecord, EntityLinkRecord,
    ExecutionTaskRecord, FinanceAssignmentRateRecord, FinanceBudgetRecord, FinanceCostActualRecord,
    FinanceSolutionRecord, FinanceTaskCostRecord, GateTagRecord, GlobalHomeResponse,
    GlobalListResponse, GlobalPortfolioResponse, GlobalQueryParams, ImportPlanInput,
    ImportPlanResult, IntakeItem, MemberImpactSummary, MemberProfileResponse, MutationApplyResult,
    MutationBatch, MutationDryRunResult, NotificationListQuery, NotificationListResponse,
    NotificationPreference, NotificationReadAllInput, NotificationReadAllResult,
    NotificationRetentionCutoffs, ParsedHumanKey, PatAuthRecord, PatSummary,
    PatchChecklistItemInput, PatchCostActualInput, PatchDocumentInput, PatchExecutionTaskInput,
    PatchGateTagInput, PatchIntakeInput, PatchInviteInput, PatchPlanInput, PatchPlanShareInput,
    PatchProfileInput, PatchRecordInput, PatchResourceAssignmentInput, PatchResourceInput,
    PatchSolutionInput, PatchStakeholderInput, PatchTeamInput, PatchWorkspaceInput,
    PatchWorkspaceMemberInput, PlanAccessContext, PlanChangesResponse, PlanChromePayload,
    PlanChromeRecord, PlanCoreResponse, PlanFinancialsResponse, PlanHistoryQuery,
    PlanHistoryResponse, PlanInviteRecord, PlanInviteSummary, PlanMemberRecord, PlanShareInternal,
    PlanShareRecord, PlanSnapshotRecord, PlanSummary, PutAssignmentRatesInput,
    PutEntityAssigneesInput, PutEntityLabelsInput, PutRaciBatchInput, PutTaskCostsInput,
    PutWeeklyDraftInput, RaciEntryRecord, RaiseIssueInput, RecordItem, RejectAccessRequestInput,
    ResolveKeyResponse, ResourceAssignmentRecord, ResourceRateRecord, ResourceRecord,
    StakeholderRecord, StorageProvider, SupersedeRecordInput, TeamRecord, UndoPlanResult,
    UpsertAssignmentRateInput, UpsertFinanceBudgetInput, UpsertInviteLinkInput,
    UpsertNotificationInput, UpsertPlanMemberInput, UpsertResourceRateInput, UpsertTaskCostInput,
    UserAuthRecord, UserProfile, UserStatus, WbsTaskNotificationSnapshot, WeeklyDraftRecord,
    WorkspaceBootstrapResponse, WorkspaceChromePayload, WorkspaceInviteLinkRecord,
    WorkspaceMemberRecord, WorkspaceSummary,
};

use crate::{precondition, Precondition};
use crate::{IntegrityReport, MigrationReport, StorageBackend, StorageError};

/// 현재 바이너리가 지원하는 최신 `SQLite` 스키마 버전.
pub const MAX_SCHEMA_VERSION: i64 = 4;

struct SqlMigration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const SQLITE_MIGRATIONS: &[SqlMigration] = &[
    SqlMigration {
        version: 1,
        name: "0001_init.sql",
        sql: include_str!("../../../migrations/sqlite/0001_init.sql"),
    },
    SqlMigration {
        version: 2,
        name: "0002_cli_client_type_and_keys.sql",
        sql: include_str!("../../../migrations/sqlite/0002_cli_client_type_and_keys.sql"),
    },
    SqlMigration {
        version: 3,
        name: "0003_notifications.sql",
        sql: include_str!("../../../migrations/sqlite/0003_notifications.sql"),
    },
    SqlMigration {
        version: 4,
        name: "0004_plan_scope_indexes.sql",
        sql: include_str!("../../../migrations/sqlite/0004_plan_scope_indexes.sql"),
    },
];

/// `SQLite` 열기 옵션.
#[derive(Debug, Clone)]
pub struct SqliteOpenOptions {
    pub path: PathBuf,
    pub wal_mode: bool,
    pub busy_timeout_ms: u64,
}

/// `SQLite`(WAL) 기반 `StorageBackend` 1차 구현체.
#[derive(Debug)]
pub struct SqliteStorage {
    conn: Mutex<Connection>,
    path: PathBuf,
    is_memory: bool,
}

impl SqliteStorage {
    /// 파일 경로 기반 `SQLite` 저장소를 연다.
    pub fn open(options: &SqliteOpenOptions) -> Result<Self, StorageError> {
        if let Some(parent) = options.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&options.path, flags)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        configure_connection(&conn, options.wal_mode, options.busy_timeout_ms, false)?;

        Ok(Self {
            conn: Mutex::new(conn),
            path: options.path.clone(),
            is_memory: false,
        })
    }

    /// 테스트용 인메모리 `SQLite` 저장소를 연다.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn =
            Connection::open_in_memory().map_err(|e| StorageError::Database(e.to_string()))?;
        configure_connection(&conn, false, 5_000, true)?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
            is_memory: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn lock_conn(&self) -> parking_lot::MutexGuard<'_, Connection> {
        self.conn.lock()
    }

    /// 종료 직전 WAL 체크포인트를 수행한다.
    pub fn checkpoint_truncate(&self) -> Result<(), StorageError> {
        if self.is_memory {
            return Ok(());
        }
        let conn = self.conn.lock();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| StorageError::Database(e.to_string()))
    }

    #[cfg(test)]
    pub(crate) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StorageError> {
        let conn = self.conn.lock();
        f(&conn).map_err(|e| StorageError::Database(e.to_string()))
    }
}

fn configure_connection(
    conn: &Connection,
    wal_mode: bool,
    busy_timeout_ms: u64,
    is_memory: bool,
) -> Result<(), StorageError> {
    conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
        .map_err(|e| StorageError::Database(e.to_string()))?;

    let found_version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| StorageError::Database(e.to_string()))?;
    if found_version > MAX_SCHEMA_VERSION {
        return Err(StorageError::SchemaTooNew {
            found: found_version,
            known: MAX_SCHEMA_VERSION,
        });
    }

    if wal_mode && !is_memory {
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::Database(format!(
                "WAL 모드 전환 실패: 현재={mode}"
            )));
        }
    }

    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA trusted_schema = OFF;",
    )
    .map_err(|e| StorageError::Database(e.to_string()))?;

    Ok(())
}

impl StorageBackend for SqliteStorage {
    fn driver_name(&self) -> &'static str {
        "sqlite"
    }

    fn migrate(&self) -> Result<MigrationReport, StorageError> {
        let mut conn = self.conn.lock();
        let previous_version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;

        if previous_version > MAX_SCHEMA_VERSION {
            return Err(StorageError::SchemaTooNew {
                found: previous_version,
                known: MAX_SCHEMA_VERSION,
            });
        }

        let mut applied_versions = Vec::new();
        let mut current_version = previous_version;

        for migration in SQLITE_MIGRATIONS {
            if migration.version <= current_version {
                continue;
            }
            let tx = conn
                .transaction()
                .map_err(|e| StorageError::Database(e.to_string()))?;
            tx.execute_batch(migration.sql)
                .map_err(|e| StorageError::Database(format!("{}: {e}", migration.name)))?;

            let now = Utc::now().to_rfc3339();
            if migration.version == 2 {
                backfill_execution_task_seqs(&tx, &now)?;
            }

            let checksum = hex::encode(Sha256::digest(migration.sql.as_bytes()));
            tx.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![migration.version, migration.name, checksum, now],
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;

            tx.pragma_update(None, "user_version", migration.version)
                .map_err(|e| StorageError::Database(e.to_string()))?;
            tx.commit()
                .map_err(|e| StorageError::Database(e.to_string()))?;

            current_version = migration.version;
            applied_versions.push(migration.version);
        }

        Ok(MigrationReport {
            previous_version,
            current_version,
            applied_versions,
        })
    }

    fn ping(&self) -> Result<(), StorageError> {
        let conn = self.conn.lock();
        let val: i64 = conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;
        if val == 1 {
            Ok(())
        } else {
            Err(StorageError::Database("SELECT 1 응답 이상".to_string()))
        }
    }

    fn backup_to(&self, target: &Path) -> Result<(), StorageError> {
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if target.exists() {
            fs::remove_file(target)?;
        }
        let target_str = target.to_string_lossy();
        let conn = self.conn.lock();
        conn.execute("VACUUM INTO ?1", params![target_str.as_ref()])
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn integrity_check(&self) -> Result<IntegrityReport, StorageError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("PRAGMA integrity_check;")
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let mut messages = Vec::new();
        for item in rows {
            messages.push(item.map_err(|e| StorageError::Database(e.to_string()))?);
        }
        let ok = messages.len() == 1 && messages[0].eq_ignore_ascii_case("ok");
        Ok(IntegrityReport { ok, messages })
    }

    fn insert_attachment(&self, meta: &AttachmentMeta) -> Result<(), StorageError> {
        let byte_size = i64::try_from(meta.byte_size)
            .map_err(|_| StorageError::Database("파일 크기가 i64 범위를 초과합니다".to_string()))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO attachments (
                id, plan_id, entity_type, entity_id,
                storage_provider, storage_bucket, storage_key,
                original_name, mime_type, byte_size, sha256,
                uploaded_by, updated_seq, deleted_seq, purged_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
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
                meta.updated_seq,
                meta.deleted_seq,
                meta.purged_at,
                meta.created_at,
            ],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn get_attachment(&self, attachment_id: &str) -> Result<Option<AttachmentMeta>, StorageError> {
        let conn = self.conn.lock();
        let row = conn
            .query_row(
                "SELECT id, plan_id, entity_type, entity_id,
                        storage_provider, storage_bucket, storage_key,
                        original_name, mime_type, byte_size, sha256,
                        uploaded_by, updated_seq, deleted_seq, purged_at, created_at
                 FROM attachments
                 WHERE id = ?1 AND deleted_seq IS NULL",
                params![attachment_id],
                |r| {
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
                },
            )
            .optional()
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let Some(tuple) = row else {
            return Ok(None);
        };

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

        Ok(Some(AttachmentMeta {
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
        }))
    }

    fn soft_delete_attachment(
        &self,
        attachment_id: &str,
        deleted_seq: i64,
    ) -> Result<bool, StorageError> {
        let conn = self.conn.lock();
        let changed = conn
            .execute(
                "UPDATE attachments
                 SET deleted_seq = ?2, updated_seq = ?2
                 WHERE id = ?1 AND deleted_seq IS NULL",
                params![attachment_id, deleted_seq],
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(changed > 0)
    }

    fn count_users(&self) -> Result<u64, StorageError> {
        let conn = self.conn.lock();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;
        u64::try_from(count).map_err(|_| StorageError::Database("음수 사용자 수 감지".to_string()))
    }

    fn create_initial_owner(
        &self,
        user: &UserAuthRecord,
        workspace_id: &str,
        workspace_name: &str,
        workspace_member_id: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let existing: i64 = tx
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;
        if existing > 0 {
            return Err(StorageError::Conflict(
                "이미 초기 소유자가 등록되어 있습니다".to_string(),
            ));
        }

        insert_user_row(&tx, user)?;

        tx.execute(
            "INSERT INTO workspaces (id, name, owner_user_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)",
            params![workspace_id, workspace_name, user.profile.id, user.profile.created_at],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "INSERT INTO workspace_members (id, workspace_id, user_id, role, member_type, joined_at)
             VALUES (?1, ?2, ?3, 'owner', 'member', ?4)",
            params![
                workspace_member_id,
                workspace_id,
                user.profile.id,
                user.profile.created_at
            ],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn create_user(&self, user: &UserAuthRecord) -> Result<(), StorageError> {
        let conn = self.conn.lock();
        insert_user_row(&conn, user)
    }

    fn find_user_by_email(&self, email: &str) -> Result<Option<UserAuthRecord>, StorageError> {
        let conn = self.conn.lock();
        query_user_record(
            &conn,
            "SELECT id, email, password_hash, recovery_key_hash, recovery_rotated_at,
                    display_name, title, affiliation, avatar_url, theme, locale,
                    my_tasks_assignee, status, deletion_requested_at, deletion_scheduled_for,
                    created_at, updated_at
             FROM users WHERE email = ?1",
            email,
        )
    }

    fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserAuthRecord>, StorageError> {
        let conn = self.conn.lock();
        query_user_record(
            &conn,
            "SELECT id, email, password_hash, recovery_key_hash, recovery_rotated_at,
                    display_name, title, affiliation, avatar_url, theme, locale,
                    my_tasks_assignee, status, deletion_requested_at, deletion_scheduled_for,
                    created_at, updated_at
             FROM users WHERE id = ?1",
            user_id,
        )
    }

    fn rotate_password_and_recovery(
        &self,
        user_id: &str,
        password_hash: &str,
        recovery_key_hash: &str,
        rotated_at: &str,
        precondition: Option<Precondition<'_>>,
    ) -> Result<(), StorageError> {
        let mut conn = self.conn.lock();
        let tx = precondition::write_transaction(&mut conn)?;
        if let Some(precondition) = precondition {
            precondition::require(&tx, user_id, precondition, rotated_at)?;
        }

        let updated = tx
            .execute(
                "UPDATE users
                 SET password_hash = ?2,
                     recovery_key_hash = ?3,
                     recovery_rotated_at = ?4,
                     updated_at = ?4
                 WHERE id = ?1",
                params![user_id, password_hash, recovery_key_hash, rotated_at],
            )
            .map_err(map_sqlite_err)?;

        if updated == 0 {
            return Err(StorageError::NotFound(format!("user={user_id}")));
        }

        tx.execute(
            "UPDATE auth_sessions
             SET revoked_at = ?2
             WHERE user_id = ?1 AND revoked_at IS NULL",
            params![user_id, rotated_at],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE personal_access_tokens
             SET revoked_at = ?2
             WHERE user_id = ?1 AND revoked_at IS NULL",
            params![user_id, rotated_at],
        )
        .map_err(map_sqlite_err)?;

        tx.execute(
            "UPDATE device_auths
             SET status = 'denied'
             WHERE approved_user_id = ?1 AND status = 'approved'",
            params![user_id],
        )
        .map_err(map_sqlite_err)?;

        // 이 계정이 밖으로 열어 둔 통로. 공유는 소유자가 다시 켤 수 있게 일시중지만 한다.
        for sql in [
            "UPDATE plan_shares SET paused_at = ?2, updated_at = ?2
             WHERE created_by = ?1 AND paused_at IS NULL AND revoked_at IS NULL",
            "UPDATE plan_invites SET status = 'revoked', updated_at = ?2
             WHERE invited_by = ?1 AND status = 'pending'",
            "UPDATE workspace_invite_links SET revoked_at = ?2, updated_at = ?2
             WHERE created_by = ?1 AND revoked_at IS NULL",
        ] {
            tx.execute(sql, params![user_id, rotated_at])
                .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn create_session(
        &self,
        session: &AuthSessionRecord,
        precondition: Precondition<'_>,
    ) -> Result<(), StorageError> {
        let mut conn = self.conn.lock();
        let tx = precondition::write_transaction(&mut conn)?;
        precondition::require(&tx, &session.user_id, precondition, &session.created_at)?;
        tx.execute(
            "INSERT INTO auth_sessions (
                id, user_id, refresh_hash, device_label, ip_address, expires_at, revoked_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                session.id,
                session.user_id,
                session.refresh_hash,
                session.device_label,
                session.ip_address,
                session.expires_at,
                session.revoked_at,
                session.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn find_session_by_refresh_hash(
        &self,
        refresh_hash: &str,
    ) -> Result<Option<AuthSessionRecord>, StorageError> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, user_id, refresh_hash, device_label, ip_address, expires_at, revoked_at, created_at
             FROM auth_sessions
             WHERE refresh_hash = ?1",
            params![refresh_hash],
            |r| {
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
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    fn is_session_active(
        &self,
        session_id: &str,
        user_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM auth_sessions
                WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL AND expires_at > ?3
             )",
            params![session_id, user_id, now],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)
    }

    fn revoke_session(&self, session_id: &str, revoked_at: &str) -> Result<bool, StorageError> {
        let conn = self.conn.lock();
        let changed = conn
            .execute(
                "UPDATE auth_sessions SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                params![session_id, revoked_at],
            )
            .map_err(map_sqlite_err)?;
        Ok(changed > 0)
    }

    fn find_valid_invite_by_token_hash(
        &self,
        token_hash: &str,
        now: &str,
    ) -> Result<Option<PlanInviteRecord>, StorageError> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT id, workspace_id, plan_id, COALESCE(email, ''), role, token_hash, invited_by, accepted_at, expires_at, created_at
             FROM plan_invites
             WHERE token_hash = ?1 AND status = 'pending' AND accepted_at IS NULL AND expires_at > ?2",
            params![token_hash, now],
            |r| {
                Ok(PlanInviteRecord {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    plan_id: r.get(2)?,
                    email: r.get(3)?,
                    role: r.get(4)?,
                    token_hash: r.get(5)?,
                    invited_by: r.get(6)?,
                    accepted_at: r.get(7)?,
                    expires_at: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)
    }

    fn accept_invite_and_create_user(
        &self,
        invite: &PlanInviteRecord,
        user: &UserAuthRecord,
        workspace_member_id: &str,
        plan_member_id: Option<&str>,
        now: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        insert_user_row(&tx, user)?;

        let invite_meta: Option<(String, i64, i64, i64, i64)> = tx
            .query_row(
                "SELECT member_type, cap_cost_view, cap_baseline_manage, cap_export, cap_share_create
                 FROM plan_invites
                 WHERE id = ?1 AND status = 'pending' AND accepted_at IS NULL AND expires_at > ?2",
                params![invite.id, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some((member_type, cap_cost, cap_baseline, cap_export, cap_share)) = invite_meta else {
            return Err(StorageError::Conflict(
                "이미 사용되었거나 만료된 초대 토큰입니다".to_string(),
            ));
        };

        let accepted = tx
            .execute(
                "UPDATE plan_invites
                 SET accepted_at = ?2, accepted_by = ?3, status = 'accepted', updated_at = ?2
                 WHERE id = ?1 AND status = 'pending' AND accepted_at IS NULL AND expires_at > ?2",
                params![invite.id, now, user.profile.id],
            )
            .map_err(map_sqlite_err)?;
        if accepted == 0 {
            return Err(StorageError::Conflict(
                "이미 사용되었거나 만료된 초대 토큰입니다".to_string(),
            ));
        }

        let is_guest = member_type == "guest";
        let ws_role = if is_guest {
            "guest"
        } else if invite.plan_id.is_some() {
            "viewer"
        } else {
            invite.role.as_str()
        };
        let ws_member_type = if is_guest { "guest" } else { "member" };
        tx.execute(
            "INSERT OR IGNORE INTO workspace_members (id, workspace_id, user_id, role, member_type, joined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                workspace_member_id,
                invite.workspace_id,
                user.profile.id,
                ws_role,
                ws_member_type,
                now
            ],
        )
        .map_err(map_sqlite_err)?;

        if let (Some(plan_id), Some(pm_id)) = (&invite.plan_id, plan_member_id) {
            tx.execute(
                "INSERT OR IGNORE INTO plan_members (
                    id, plan_id, user_id, role, cap_cost_view, cap_baseline_approve,
                    cap_export, cap_share_create, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    pm_id,
                    plan_id,
                    user.profile.id,
                    invite.role,
                    cap_cost,
                    cap_baseline,
                    cap_export,
                    cap_share,
                    now
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn append_audit_log(&self, entry: &AuditLogEntry) -> Result<(), StorageError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO audit_logs (
                id, workspace_id, plan_id, actor_user_id, action, detail_json, ip_address, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.id,
                entry.workspace_id,
                entry.plan_id,
                entry.actor_user_id,
                entry.action,
                entry.detail_json,
                entry.ip_address,
                entry.created_at,
            ],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn list_user_workspaces(&self, user_id: &str) -> Result<Vec<WorkspaceSummary>, StorageError> {
        self.list_user_workspaces_inner(user_id)
    }

    fn get_workspace_bootstrap(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<WorkspaceBootstrapResponse>, StorageError> {
        self.get_workspace_bootstrap_inner(workspace_id, user_id)
    }

    fn create_plan(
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
        self.create_plan_inner(
            plan_id,
            workspace_id,
            owner_user_id,
            plan_member_id,
            name,
            visibility,
            start_date,
            status_date,
            now,
        )
    }

    fn get_plan_access_context(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<Option<PlanAccessContext>, StorageError> {
        self.get_plan_access_context_inner(plan_id, user_id)
    }

    fn list_plan_attachments(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<AttachmentMeta>, StorageError> {
        self.list_plan_attachments_inner(plan_id, viewer_user_id)
    }

    fn insert_attachment_with_op_log(
        &self,
        meta: &AttachmentMeta,
        tx_id: &str,
        actor_user_id: &str,
    ) -> Result<i64, StorageError> {
        self.insert_attachment_with_op_log_inner(meta, tx_id, actor_user_id)
    }

    fn soft_delete_attachment_with_op_log(
        &self,
        plan_id: &str,
        attachment_id: &str,
        tx_id: &str,
        actor_user_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.soft_delete_attachment_with_op_log_inner(
            plan_id,
            attachment_id,
            tx_id,
            actor_user_id,
            now,
        )
    }

    fn get_plan_core(
        &self,
        plan_id: &str,
        user_id: &str,
        access: PlanAccessContext,
    ) -> Result<Option<PlanCoreResponse>, StorageError> {
        self.get_plan_core_inner(plan_id, user_id, access)
    }

    fn apply_mutation_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationApplyResult, StorageError> {
        self.apply_mutation_batch_inner(plan_id, actor_user_id, batch, conflict_policy, now)
    }

    fn dry_run_mutation_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        batch: &MutationBatch,
        conflict_policy: ConflictPolicy,
        now: &str,
    ) -> Result<MutationDryRunResult, StorageError> {
        self.dry_run_mutation_batch_inner(plan_id, actor_user_id, batch, conflict_policy, now)
    }

    fn get_plan_changes(
        &self,
        plan_id: &str,
        since_seq: i64,
        can_view_s4: bool,
        viewer_user_id: &str,
    ) -> Result<PlanChangesResponse, StorageError> {
        self.get_plan_changes_inner(plan_id, since_seq, can_view_s4, viewer_user_id)
    }

    fn list_execution_tasks(
        &self,
        plan_id: &str,
    ) -> Result<Vec<ExecutionTaskRecord>, StorageError> {
        self.list_execution_tasks_inner(plan_id)
    }

    fn create_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError> {
        self.create_execution_task_inner(plan_id, task_id, actor_user_id, tx_id, input, now)
    }

    fn patch_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchExecutionTaskInput,
        now: &str,
    ) -> Result<ExecutionTaskRecord, StorageError> {
        self.patch_execution_task_inner(plan_id, task_id, actor_user_id, tx_id, input, now)
    }

    fn create_gate_tag(
        &self,
        plan_id: &str,
        execution_task_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError> {
        self.create_gate_tag_inner(
            plan_id,
            execution_task_id,
            gate_id,
            actor_user_id,
            tx_id,
            input,
            now,
        )
    }

    fn patch_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchGateTagInput,
        now: &str,
    ) -> Result<GateTagRecord, StorageError> {
        self.patch_gate_tag_inner(plan_id, gate_id, actor_user_id, tx_id, input, now)
    }

    fn is_execution_task_owned_or_assigned(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<Option<bool>, StorageError> {
        self.is_execution_task_owned_or_assigned_inner(plan_id, task_id, user_id)
    }

    fn get_gate_parent_execution_task_id(
        &self,
        plan_id: &str,
        gate_id: &str,
    ) -> Result<Option<String>, StorageError> {
        self.get_gate_parent_execution_task_id_inner(plan_id, gate_id)
    }

    fn get_record_meta(
        &self,
        plan_id: &str,
        record_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, StorageError> {
        self.get_record_meta_inner(plan_id, record_id)
    }

    fn get_document_edit_info(
        &self,
        plan_id: &str,
        doc_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, Option<String>, bool)>, StorageError> {
        self.get_document_edit_info_inner(plan_id, doc_id, user_id)
    }

    fn list_records(&self, plan_id: &str) -> Result<Vec<RecordItem>, StorageError> {
        self.list_records_inner(plan_id)
    }

    fn create_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError> {
        self.create_record_inner(plan_id, record_id, actor_user_id, tx_id, input, now)
    }

    fn patch_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchRecordInput,
        now: &str,
    ) -> Result<RecordItem, StorageError> {
        self.patch_record_inner(plan_id, record_id, actor_user_id, tx_id, input, now)
    }

    fn list_intakes(&self, plan_id: &str) -> Result<Vec<IntakeItem>, StorageError> {
        self.list_intakes_inner(plan_id)
    }

    fn create_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateIntakeInput,
        now: &str,
    ) -> Result<IntakeItem, StorageError> {
        self.create_intake_inner(plan_id, intake_id, actor_user_id, tx_id, input, now)
    }

    fn list_documents(
        &self,
        plan_id: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<DocumentSummary>, StorageError> {
        self.list_documents_inner(plan_id, viewer_user_id)
    }

    fn get_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        viewer_user_id: &str,
    ) -> Result<Option<DocumentDetail>, StorageError> {
        self.get_document_inner(plan_id, doc_id, viewer_user_id)
    }

    fn create_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError> {
        self.create_document_inner(plan_id, doc_id, actor_user_id, tx_id, input, now)
    }

    fn patch_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchDocumentInput,
        now: &str,
    ) -> Result<DocumentDetail, StorageError> {
        self.patch_document_inner(plan_id, doc_id, actor_user_id, tx_id, input, now)
    }

    fn list_comments(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<CommentRecord>, StorageError> {
        self.list_comments_inner(plan_id, entity_type, entity_id)
    }

    fn create_comment(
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
        self.create_comment_inner(
            plan_id,
            entity_type,
            entity_id,
            comment_id,
            actor_user_id,
            tx_id,
            input,
            now,
        )
    }

    fn get_plan_financials(&self, plan_id: &str) -> Result<PlanFinancialsResponse, StorageError> {
        self.get_plan_financials_inner(plan_id)
    }

    fn upsert_finance_budget(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertFinanceBudgetInput,
        now: &str,
    ) -> Result<FinanceBudgetRecord, StorageError> {
        self.upsert_finance_budget_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn list_plan_snapshots(
        &self,
        plan_id: &str,
        kind: Option<&str>,
    ) -> Result<Vec<PlanSnapshotRecord>, StorageError> {
        self.list_plan_snapshots_inner(plan_id, kind)
    }

    fn create_plan_snapshot(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        input: &CreateSnapshotInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError> {
        self.create_plan_snapshot_inner(plan_id, snapshot_id, actor_user_id, input, now)
    }

    fn update_user_profile(
        &self,
        user_id: &str,
        input: &PatchProfileInput,
        now: &str,
    ) -> Result<UserProfile, StorageError> {
        self.update_user_profile_inner(user_id, input, now)
    }

    fn update_user_password(
        &self,
        user_id: &str,
        new_password_hash: &str,
        keep_session_id: Option<&str>,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<usize, StorageError> {
        self.update_user_password_inner(
            user_id,
            new_password_hash,
            keep_session_id,
            now,
            precondition,
        )
    }

    fn update_recovery_key(
        &self,
        user_id: &str,
        new_recovery_key_hash: &str,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<(), StorageError> {
        self.update_recovery_key_inner(user_id, new_recovery_key_hash, now, precondition)
    }

    fn list_user_sessions(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<Vec<AuthSessionRecord>, StorageError> {
        self.list_user_sessions_inner(user_id, now)
    }

    fn revoke_user_session(
        &self,
        user_id: &str,
        session_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.revoke_user_session_inner(user_id, session_id, now)
    }

    fn find_sole_owner_workspaces(&self, user_id: &str) -> Result<Vec<String>, StorageError> {
        self.find_sole_owner_workspaces_inner(user_id)
    }

    fn request_account_deletion(
        &self,
        user_id: &str,
        requested_at: &str,
        scheduled_for: &str,
    ) -> Result<(usize, usize, usize), StorageError> {
        self.request_account_deletion_inner(user_id, requested_at, scheduled_for)
    }

    fn cancel_account_deletion(
        &self,
        user_id: &str,
        now: &str,
    ) -> Result<UserProfile, StorageError> {
        self.cancel_account_deletion_inner(user_id, now)
    }

    fn list_user_pats(
        &self,
        user_id: &str,
        client_type: Option<&str>,
    ) -> Result<Vec<PatSummary>, StorageError> {
        self.list_user_pats_inner(user_id, client_type)
    }

    fn create_pat(
        &self,
        record: &PatAuthRecord,
        precondition: Precondition<'_>,
    ) -> Result<PatSummary, StorageError> {
        self.create_pat_inner(record, precondition)
    }

    fn find_pat_by_hash(&self, token_hash: &str) -> Result<Option<PatAuthRecord>, StorageError> {
        self.find_pat_by_hash_inner(token_hash)
    }

    fn touch_pat_last_used(&self, pat_id: &str, now: &str) -> Result<(), StorageError> {
        self.touch_pat_last_used_inner(pat_id, now)
    }

    fn revoke_user_pat(
        &self,
        user_id: &str,
        pat_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.revoke_user_pat_inner(user_id, pat_id, now)
    }

    fn create_device_auth(&self, row: &DeviceAuthRow) -> Result<(), StorageError> {
        self.create_device_auth_inner(row)
    }

    fn find_device_auth_by_connect_hash(
        &self,
        connect_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError> {
        self.find_device_auth_by_connect_hash_inner(connect_hash)
    }

    fn find_pending_device_auth_by_code_hash(
        &self,
        code_hash: &str,
    ) -> Result<Option<DeviceAuthRow>, StorageError> {
        self.find_pending_device_auth_by_code_hash_inner(code_hash)
    }

    fn record_device_auth_failed_attempt(
        &self,
        device_id: Option<&str>,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.record_device_auth_failed_attempt_inner(device_id, now)
    }

    fn approve_device_auth_with_pat(
        &self,
        device_id: &str,
        user_id: &str,
        pat: &PatAuthRecord,
        now: &str,
        precondition: Precondition<'_>,
    ) -> Result<DeviceAuthRow, StorageError> {
        self.approve_device_auth_with_pat_inner(device_id, user_id, pat, now, precondition)
    }

    fn mark_device_auth_status(&self, device_id: &str, status: &str) -> Result<(), StorageError> {
        self.mark_device_auth_status_inner(device_id, status)
    }

    fn create_invites_batch(
        &self,
        workspace_id: &str,
        rows: &[(PlanInviteSummary, String)],
    ) -> Result<Vec<PlanInviteSummary>, StorageError> {
        self.create_invites_batch_inner(workspace_id, rows)
    }

    fn list_workspace_invites(
        &self,
        workspace_id: &str,
        plan_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<PlanInviteSummary>, StorageError> {
        self.list_workspace_invites_inner(workspace_id, plan_id, status)
    }

    fn get_invite_by_id(&self, invite_id: &str) -> Result<Option<PlanInviteSummary>, StorageError> {
        self.get_invite_by_id_inner(invite_id)
    }

    fn patch_pending_invite(
        &self,
        invite_id: &str,
        input: &PatchInviteInput,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        self.patch_pending_invite_inner(invite_id, input, now)
    }

    fn resend_invite(
        &self,
        invite_id: &str,
        new_token_hash: &str,
        new_expires_at: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        self.resend_invite_inner(invite_id, new_token_hash, new_expires_at, now)
    }

    fn revoke_invite(&self, invite_id: &str, now: &str) -> Result<bool, StorageError> {
        self.revoke_invite_inner(invite_id, now)
    }

    fn preview_invite_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<crate::InvitePreviewRow>, StorageError> {
        self.preview_invite_by_token_hash_inner(token_hash)
    }

    fn accept_invite_for_existing_user(
        &self,
        invite_id: &str,
        user_id: &str,
        user_email: &str,
        ws_member_id: &str,
        plan_member_id: Option<&str>,
        now: &str,
    ) -> Result<AcceptInviteResult, StorageError> {
        self.accept_invite_for_existing_user_inner(
            invite_id,
            user_id,
            user_email,
            ws_member_id,
            plan_member_id,
            now,
        )
    }

    fn decline_invite_by_token_hash(
        &self,
        token_hash: &str,
        now: &str,
    ) -> Result<Option<PlanInviteSummary>, StorageError> {
        self.decline_invite_by_token_hash_inner(token_hash, now)
    }

    fn get_active_workspace_invite_link(
        &self,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceInviteLinkRecord>, StorageError> {
        self.get_active_workspace_invite_link_inner(workspace_id)
    }

    fn upsert_workspace_invite_link(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        input: &UpsertInviteLinkInput,
        now: &str,
    ) -> Result<(Option<WorkspaceInviteLinkRecord>, bool), StorageError> {
        self.upsert_workspace_invite_link_inner(
            workspace_id,
            actor_user_id,
            new_link_id,
            token_hash,
            token_hint,
            input,
            now,
        )
    }

    fn rotate_workspace_invite_link(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        new_link_id: &str,
        token_hash: &str,
        token_hint: &str,
        now: &str,
    ) -> Result<WorkspaceInviteLinkRecord, StorageError> {
        self.rotate_workspace_invite_link_inner(
            workspace_id,
            actor_user_id,
            new_link_id,
            token_hash,
            token_hint,
            now,
        )
    }

    fn preview_workspace_invite_link_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<(WorkspaceInviteLinkRecord, String)>, StorageError> {
        self.preview_workspace_invite_link_by_hash_inner(token_hash)
    }

    fn check_access_request_guard(
        &self,
        workspace_id: &str,
        user_id: &str,
        email: &str,
        domain: &str,
        now: &str,
    ) -> Result<Option<&'static str>, StorageError> {
        self.check_access_request_guard_inner(workspace_id, user_id, email, domain, now)
    }

    fn submit_access_request(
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
        self.submit_access_request_inner(
            link,
            req_id,
            ws_member_id,
            user_id,
            email,
            domain,
            message,
            now,
        )
    }

    fn list_workspace_access_requests(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<AccessRequestRecord>, StorageError> {
        self.list_workspace_access_requests_inner(workspace_id)
    }

    fn approve_access_request(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        ws_member_id: &str,
        role_override: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError> {
        self.approve_access_request_inner(
            workspace_id,
            request_id,
            reviewer_id,
            ws_member_id,
            role_override,
            now,
        )
    }

    fn reject_access_request(
        &self,
        workspace_id: &str,
        request_id: &str,
        reviewer_id: &str,
        input: &RejectAccessRequestInput,
        cooldown_until: Option<&str>,
        now: &str,
    ) -> Result<Option<AccessRequestRecord>, StorageError> {
        self.reject_access_request_inner(
            workspace_id,
            request_id,
            reviewer_id,
            input,
            cooldown_until,
            now,
        )
    }

    fn build_plan_share_read_model(&self, plan_id: &str) -> Result<Option<Value>, StorageError> {
        self.build_plan_share_read_model_inner(plan_id)
    }

    fn create_plan_share(
        &self,
        share: &PlanShareInternal,
    ) -> Result<PlanShareRecord, StorageError> {
        self.create_plan_share_inner(share)
    }

    fn list_plan_shares(&self, plan_id: &str) -> Result<Vec<PlanShareRecord>, StorageError> {
        self.list_plan_shares_inner(plan_id)
    }

    fn list_workspace_shares(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<PlanShareRecord>, StorageError> {
        self.list_workspace_shares_inner(workspace_id)
    }

    fn get_plan_share_by_id(
        &self,
        share_id: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        self.get_plan_share_by_id_inner(share_id)
    }

    fn get_plan_share_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<PlanShareInternal>, StorageError> {
        self.get_plan_share_by_token_hash_inner(token_hash)
    }

    fn patch_plan_share(
        &self,
        share_id: &str,
        input: &PatchPlanShareInput,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        self.patch_plan_share_inner(share_id, input, now)
    }

    fn rotate_plan_share(
        &self,
        share_id: &str,
        new_token_hash: &str,
        new_token_hint: &str,
        now: &str,
    ) -> Result<Option<PlanShareRecord>, StorageError> {
        self.rotate_plan_share_inner(share_id, new_token_hash, new_token_hint, now)
    }

    fn revoke_plan_share(&self, share_id: &str, now: &str) -> Result<bool, StorageError> {
        self.revoke_plan_share_inner(share_id, now)
    }

    fn bulk_pause_workspace_shares(
        &self,
        workspace_id: &str,
        now: &str,
    ) -> Result<usize, StorageError> {
        self.bulk_pause_workspace_shares_inner(workspace_id, now)
    }

    fn record_share_access(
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
        self.record_share_access_inner(
            log_id,
            share_id,
            session_key,
            viewer_user_id,
            outcome,
            ip_address,
            dedup_since,
            now,
        )
    }

    fn get_workspace_member_role_and_type(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<(String, String)>, StorageError> {
        self.get_workspace_member_role_and_type_inner(workspace_id, user_id)
    }

    fn list_workspace_members(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<WorkspaceMemberRecord>, StorageError> {
        self.list_workspace_members_inner(workspace_id)
    }

    fn get_member_impact(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<MemberImpactSummary, StorageError> {
        self.get_member_impact_inner(workspace_id, user_id)
    }

    fn count_active_workspace_owners(&self, workspace_id: &str) -> Result<i64, StorageError> {
        self.count_active_workspace_owners_inner(workspace_id)
    }

    fn patch_workspace_member(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        input: &PatchWorkspaceMemberInput,
        now: &str,
    ) -> Result<Option<WorkspaceMemberRecord>, StorageError> {
        self.patch_workspace_member_inner(workspace_id, target_user_id, input, now)
    }

    fn remove_or_leave_workspace_member(
        &self,
        workspace_id: &str,
        target_user_id: &str,
        new_status: &str,
    ) -> Result<bool, StorageError> {
        self.remove_or_leave_workspace_member_inner(workspace_id, target_user_id, new_status)
    }

    fn list_plan_members(&self, plan_id: &str) -> Result<Vec<PlanMemberRecord>, StorageError> {
        self.list_plan_members_inner(plan_id)
    }

    fn count_plan_owners(&self, plan_id: &str) -> Result<i64, StorageError> {
        self.count_plan_owners_inner(plan_id)
    }

    fn upsert_plan_member(
        &self,
        plan_id: &str,
        target_user_id: &str,
        new_id: &str,
        input: &UpsertPlanMemberInput,
        now: &str,
    ) -> Result<PlanMemberRecord, StorageError> {
        self.upsert_plan_member_inner(plan_id, target_user_id, new_id, input, now)
    }

    fn delete_plan_member(
        &self,
        plan_id: &str,
        target_user_id: &str,
    ) -> Result<bool, StorageError> {
        self.delete_plan_member_inner(plan_id, target_user_id)
    }

    fn get_plan_workspace_id(&self, plan_id: &str) -> Result<Option<String>, StorageError> {
        self.get_plan_workspace_id_inner(plan_id)
    }

    fn grant_plan_break_glass(
        &self,
        plan_id: &str,
        user_id: &str,
        new_id: &str,
        admin_grant_until: &str,
        now: &str,
    ) -> Result<BreakGlassResult, StorageError> {
        self.grant_plan_break_glass_inner(plan_id, user_id, new_id, admin_grant_until, now)
    }

    fn transfer_workspace_ownership(
        &self,
        workspace_id: &str,
        from_user_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError> {
        self.transfer_workspace_ownership_inner(workspace_id, from_user_id, to_user_id, now)
    }

    fn transfer_plan_ownership(
        &self,
        plan_id: &str,
        to_user_id: &str,
        now: &str,
    ) -> Result<(), StorageError> {
        self.transfer_plan_ownership_inner(plan_id, to_user_id, now)
    }

    fn query_audit_logs(
        &self,
        workspace_id: &str,
        query: &AuditLogQuery,
    ) -> Result<Vec<AuditLogItem>, StorageError> {
        self.query_audit_logs_inner(workspace_id, query)
    }

    fn create_workspace(
        &self,
        workspace_id: &str,
        member_id: &str,
        owner_user_id: &str,
        input: &CreateWorkspaceInput,
        now: &str,
    ) -> Result<WorkspaceSummary, StorageError> {
        self.create_workspace_inner(workspace_id, member_id, owner_user_id, input, now)
    }

    fn get_workspace_policy(&self, workspace_id: &str) -> Result<Option<Value>, StorageError> {
        self.get_workspace_policy_inner(workspace_id)
    }

    fn patch_workspace(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        input: &PatchWorkspaceInput,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError> {
        self.patch_workspace_inner(workspace_id, actor_user_id, input, now)
    }

    fn transition_workspace_lifecycle(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
        action: &str,
        now: &str,
    ) -> Result<Option<WorkspaceSummary>, StorageError> {
        self.transition_workspace_lifecycle_inner(workspace_id, actor_user_id, action, now)
    }

    fn list_workspace_teams(&self, workspace_id: &str) -> Result<Vec<TeamRecord>, StorageError> {
        self.list_workspace_teams_inner(workspace_id)
    }

    fn get_team_workspace_id(&self, team_id: &str) -> Result<Option<String>, StorageError> {
        self.get_team_workspace_id_inner(team_id)
    }

    fn create_team(
        &self,
        workspace_id: &str,
        team_id: &str,
        input: &CreateTeamInput,
        now: &str,
    ) -> Result<TeamRecord, StorageError> {
        self.create_team_inner(workspace_id, team_id, input, now)
    }

    fn patch_team(
        &self,
        team_id: &str,
        input: &PatchTeamInput,
        now: &str,
    ) -> Result<Option<TeamRecord>, StorageError> {
        self.patch_team_inner(team_id, input, now)
    }

    fn delete_team(&self, team_id: &str, now: &str) -> Result<bool, StorageError> {
        self.delete_team_inner(team_id, now)
    }

    fn set_team_members(
        &self,
        workspace_id: &str,
        team_id: &str,
        resource_ids: &[String],
        now: &str,
    ) -> Result<usize, StorageError> {
        self.set_team_members_inner(workspace_id, team_id, resource_ids, now)
    }

    fn list_workspace_resources(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError> {
        self.list_workspace_resources_inner(workspace_id)
    }

    fn get_resource_by_id(
        &self,
        resource_id: &str,
    ) -> Result<Option<ResourceRecord>, StorageError> {
        self.get_resource_by_id_inner(resource_id)
    }

    fn create_resource(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &CreateResourceInput,
        now: &str,
    ) -> Result<ResourceRecord, StorageError> {
        self.create_resource_inner(workspace_id, resource_id, input, now)
    }

    fn bulk_upsert_resources(
        &self,
        workspace_id: &str,
        input: &BulkUpsertResourcesInput,
        now: &str,
    ) -> Result<Vec<ResourceRecord>, StorageError> {
        self.bulk_upsert_resources_inner(workspace_id, input, now)
    }

    fn patch_resource(
        &self,
        resource_id: &str,
        input: &PatchResourceInput,
        now: &str,
    ) -> Result<Option<ResourceRecord>, StorageError> {
        self.patch_resource_inner(resource_id, input, now)
    }

    fn delete_resource_cascade(&self, resource_id: &str, now: &str) -> Result<bool, StorageError> {
        self.delete_resource_cascade_inner(resource_id, now)
    }

    fn list_workspace_resource_rates(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ResourceRateRecord>, StorageError> {
        self.list_workspace_resource_rates_inner(workspace_id)
    }

    fn get_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<Option<ResourceRateRecord>, StorageError> {
        self.get_resource_rate_inner(workspace_id, resource_id)
    }

    fn upsert_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
        input: &UpsertResourceRateInput,
        now: &str,
    ) -> Result<ResourceRateRecord, StorageError> {
        self.upsert_resource_rate_inner(workspace_id, resource_id, input, now)
    }

    fn delete_resource_rate(
        &self,
        workspace_id: &str,
        resource_id: &str,
    ) -> Result<bool, StorageError> {
        self.delete_resource_rate_inner(workspace_id, resource_id)
    }

    fn patch_plan_meta(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        my_role: &str,
        cap_cost_view: bool,
        input: &PatchPlanInput,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError> {
        self.patch_plan_meta_inner(plan_id, actor_user_id, my_role, cap_cost_view, input, now)
    }

    fn clone_plan(
        &self,
        source_plan_id: &str,
        new_plan_id: &str,
        new_member_id: &str,
        actor_user_id: &str,
        input: &ClonePlanInput,
        allow_financials: bool,
        now: &str,
    ) -> Result<Option<PlanSummary>, StorageError> {
        self.clone_plan_inner(
            source_plan_id,
            new_plan_id,
            new_member_id,
            actor_user_id,
            input,
            allow_financials,
            now,
        )
    }

    fn import_plan(
        &self,
        workspace_id: &str,
        plan_id: &str,
        member_id: &str,
        actor_user_id: &str,
        input: &ImportPlanInput,
        now: &str,
    ) -> Result<ImportPlanResult, StorageError> {
        self.import_plan_inner(workspace_id, plan_id, member_id, actor_user_id, input, now)
    }

    fn query_global_tasks(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        self.query_global_tasks_inner(workspace_id, user_id, query)
    }

    fn query_global_home(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalHomeResponse, StorageError> {
        self.query_global_home_inner(workspace_id, user_id, query)
    }

    fn query_global_portfolio(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<GlobalPortfolioResponse, StorageError> {
        self.query_global_portfolio_inner(workspace_id, user_id)
    }

    fn query_global_docs(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        self.query_global_docs_inner(workspace_id, user_id, query)
    }

    fn query_global_files(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        self.query_global_files_inner(workspace_id, user_id, query)
    }

    fn query_global_activity(
        &self,
        workspace_id: &str,
        user_id: &str,
        query: &GlobalQueryParams,
    ) -> Result<GlobalListResponse, StorageError> {
        self.query_global_activity_inner(workspace_id, user_id, query)
    }

    fn query_member_profile(
        &self,
        workspace_id: &str,
        viewer_user_id: &str,
        target_user_id: &str,
    ) -> Result<Option<MemberProfileResponse>, StorageError> {
        self.query_member_profile_inner(workspace_id, viewer_user_id, target_user_id)
    }

    fn get_plan_chrome(
        &self,
        plan_id: &str,
        user_id: &str,
    ) -> Result<PlanChromeRecord, StorageError> {
        self.get_plan_chrome_inner(plan_id, user_id)
    }

    fn put_plan_chrome(
        &self,
        plan_id: &str,
        user_id: &str,
        payload: &PlanChromePayload,
        now: &str,
    ) -> Result<PlanChromeRecord, StorageError> {
        self.put_plan_chrome_inner(plan_id, user_id, payload, now)
    }

    fn put_workspace_my_chrome(
        &self,
        workspace_id: &str,
        user_id: &str,
        payload: &WorkspaceChromePayload,
    ) -> Result<WorkspaceChromePayload, StorageError> {
        self.put_workspace_my_chrome_inner(workspace_id, user_id, payload)
    }

    fn is_wbs_task_assigned_to_user(
        &self,
        plan_id: &str,
        task_id: &str,
        user_id: &str,
    ) -> Result<bool, StorageError> {
        self.is_wbs_task_assigned_to_user_inner(plan_id, task_id, user_id)
    }

    fn get_comment_author(
        &self,
        plan_id: &str,
        comment_id: &str,
    ) -> Result<Option<String>, StorageError> {
        self.get_comment_author_inner(plan_id, comment_id)
    }

    fn get_intake_author(
        &self,
        plan_id: &str,
        intake_id: &str,
    ) -> Result<Option<String>, StorageError> {
        self.get_intake_author_inner(plan_id, intake_id)
    }

    fn delete_execution_task(
        &self,
        plan_id: &str,
        task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_execution_task_inner(plan_id, task_id, actor_user_id, tx_id, now)
    }

    fn delete_gate_tag(
        &self,
        plan_id: &str,
        gate_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_gate_tag_inner(plan_id, gate_id, actor_user_id, tx_id, now)
    }

    fn delete_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_record_inner(plan_id, record_id, actor_user_id, tx_id, now)
    }

    fn patch_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchIntakeInput,
        now: &str,
    ) -> Result<Option<IntakeItem>, StorageError> {
        self.patch_intake_inner(plan_id, intake_id, actor_user_id, tx_id, input, now)
    }

    fn delete_intake(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_intake_inner(plan_id, intake_id, actor_user_id, tx_id, now)
    }

    fn delete_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_document_inner(plan_id, doc_id, actor_user_id, tx_id, now)
    }

    fn restore_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.restore_document_inner(plan_id, doc_id, actor_user_id, tx_id, now)
    }

    fn purge_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.purge_document_inner(plan_id, doc_id, actor_user_id, tx_id, now)
    }

    fn patch_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        body: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<CommentRecord>, StorageError> {
        self.patch_comment_inner(plan_id, comment_id, body, actor_user_id, tx_id, now)
    }

    fn delete_comment(
        &self,
        plan_id: &str,
        comment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_comment_inner(plan_id, comment_id, actor_user_id, tx_id, now)
    }

    fn delete_plan_snapshot(&self, plan_id: &str, snapshot_id: &str) -> Result<bool, StorageError> {
        self.delete_plan_snapshot_inner(plan_id, snapshot_id)
    }

    fn list_checklist_items(
        &self,
        plan_id: &str,
        owner_id: Option<&str>,
    ) -> Result<Vec<ChecklistItemRecord>, StorageError> {
        self.list_checklist_items_inner(plan_id, owner_id)
    }

    fn create_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateChecklistItemInput,
        now: &str,
    ) -> Result<ChecklistItemRecord, StorageError> {
        self.create_checklist_item_inner(plan_id, item_id, actor_user_id, tx_id, input, now)
    }

    fn patch_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchChecklistItemInput,
        now: &str,
    ) -> Result<Option<ChecklistItemRecord>, StorageError> {
        self.patch_checklist_item_inner(plan_id, item_id, actor_user_id, tx_id, input, now)
    }

    fn delete_checklist_item(
        &self,
        plan_id: &str,
        item_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<i64>, StorageError> {
        self.delete_checklist_item_inner(plan_id, item_id, actor_user_id, tx_id, now)
    }

    fn convert_checklist_to_task(
        &self,
        plan_id: &str,
        item_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        self.convert_checklist_to_task_inner(
            plan_id,
            item_id,
            new_task_id,
            actor_user_id,
            tx_id,
            now,
        )
    }

    fn spawn_execution_task_recurrence(
        &self,
        plan_id: &str,
        source_task_id: &str,
        new_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        self.spawn_execution_task_recurrence_inner(
            plan_id,
            source_task_id,
            new_task_id,
            actor_user_id,
            tx_id,
            now,
        )
    }

    fn list_entity_links(&self, plan_id: &str) -> Result<Vec<EntityLinkRecord>, StorageError> {
        self.list_entity_links_inner(plan_id)
    }

    fn create_entity_link(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateEntityLinkInput,
        now: &str,
    ) -> Result<EntityLinkRecord, StorageError> {
        self.create_entity_link_inner(plan_id, link_id, actor_user_id, tx_id, input, now)
    }

    fn delete_entity_link(
        &self,
        plan_id: &str,
        link_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_entity_link_inner(plan_id, link_id, actor_user_id, tx_id, now)
    }

    fn list_entity_assignees(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError> {
        self.list_entity_assignees_inner(plan_id, entity_type, entity_id)
    }

    fn put_entity_assignees(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityAssigneesInput,
        now: &str,
    ) -> Result<Vec<EntityAssigneeRecord>, StorageError> {
        self.put_entity_assignees_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn list_entity_labels(
        &self,
        plan_id: &str,
        entity_type: Option<&str>,
        entity_id: Option<&str>,
    ) -> Result<Vec<EntityLabelRecord>, StorageError> {
        self.list_entity_labels_inner(plan_id, entity_type, entity_id)
    }

    fn put_entity_labels(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutEntityLabelsInput,
        now: &str,
    ) -> Result<Vec<EntityLabelRecord>, StorageError> {
        self.put_entity_labels_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn accept_intake_to_task(
        &self,
        plan_id: &str,
        intake_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<Option<AcceptIntakeToTaskResult>, StorageError> {
        self.accept_intake_to_task_inner(plan_id, intake_id, actor_user_id, tx_id, now)
    }

    fn raise_issue_from_risk(
        &self,
        plan_id: &str,
        risk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &RaiseIssueInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError> {
        self.raise_issue_from_risk_inner(plan_id, risk_id, actor_user_id, tx_id, input, now)
    }

    fn supersede_record(
        &self,
        plan_id: &str,
        old_record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &SupersedeRecordInput,
        now: &str,
    ) -> Result<Option<RecordItem>, StorageError> {
        self.supersede_record_inner(plan_id, old_record_id, actor_user_id, tx_id, input, now)
    }

    fn create_task_from_record(
        &self,
        plan_id: &str,
        record_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateTaskFromRecordInput,
        now: &str,
    ) -> Result<Option<ExecutionTaskRecord>, StorageError> {
        self.create_task_from_record_inner(plan_id, record_id, actor_user_id, tx_id, input, now)
    }

    fn create_work_from_document(
        &self,
        plan_id: &str,
        doc_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateWorkFromDocumentInput,
        now: &str,
    ) -> Result<Option<Value>, StorageError> {
        self.create_work_from_document_inner(plan_id, doc_id, actor_user_id, tx_id, input, now)
    }

    fn list_stakeholders(&self, plan_id: &str) -> Result<Vec<StakeholderRecord>, StorageError> {
        self.list_stakeholders_inner(plan_id)
    }

    fn create_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateStakeholderInput,
        now: &str,
    ) -> Result<StakeholderRecord, StorageError> {
        self.create_stakeholder_inner(plan_id, stk_id, actor_user_id, tx_id, input, now)
    }

    fn patch_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchStakeholderInput,
        now: &str,
    ) -> Result<Option<StakeholderRecord>, StorageError> {
        self.patch_stakeholder_inner(plan_id, stk_id, actor_user_id, tx_id, input, now)
    }

    fn delete_stakeholder(
        &self,
        plan_id: &str,
        stk_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_stakeholder_inner(plan_id, stk_id, actor_user_id, tx_id, now)
    }

    fn list_raci_entries(&self, plan_id: &str) -> Result<Vec<RaciEntryRecord>, StorageError> {
        self.list_raci_entries_inner(plan_id)
    }

    fn put_raci_entries(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutRaciBatchInput,
        now: &str,
    ) -> Result<Vec<RaciEntryRecord>, StorageError> {
        self.put_raci_entries_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn delete_raci_entry(
        &self,
        plan_id: &str,
        entry_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_raci_entry_inner(plan_id, entry_id, actor_user_id, tx_id, now)
    }

    fn list_resource_assignments(
        &self,
        plan_id: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError> {
        self.list_resource_assignments_inner(plan_id)
    }

    fn create_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateResourceAssignmentInput,
        now: &str,
    ) -> Result<ResourceAssignmentRecord, StorageError> {
        self.create_resource_assignment_inner(plan_id, asg_id, actor_user_id, tx_id, input, now)
    }

    fn patch_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchResourceAssignmentInput,
        now: &str,
    ) -> Result<Option<ResourceAssignmentRecord>, StorageError> {
        self.patch_resource_assignment_inner(plan_id, asg_id, actor_user_id, tx_id, input, now)
    }

    fn delete_resource_assignment(
        &self,
        plan_id: &str,
        asg_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_resource_assignment_inner(plan_id, asg_id, actor_user_id, tx_id, now)
    }

    fn list_cost_actuals(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError> {
        self.list_cost_actuals_inner(plan_id)
    }

    fn create_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateCostActualInput,
        now: &str,
    ) -> Result<FinanceCostActualRecord, StorageError> {
        self.create_cost_actual_inner(plan_id, id, actor_user_id, tx_id, input, now)
    }

    fn patch_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchCostActualInput,
        now: &str,
    ) -> Result<Option<FinanceCostActualRecord>, StorageError> {
        self.patch_cost_actual_inner(plan_id, id, actor_user_id, tx_id, input, now)
    }

    fn delete_cost_actual(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_cost_actual_inner(plan_id, id, actor_user_id, tx_id, now)
    }

    fn list_task_costs(&self, plan_id: &str) -> Result<Vec<FinanceTaskCostRecord>, StorageError> {
        self.list_task_costs_inner(plan_id)
    }

    fn upsert_task_cost(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertTaskCostInput,
        now: &str,
    ) -> Result<FinanceTaskCostRecord, StorageError> {
        self.upsert_task_cost_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn put_task_costs_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutTaskCostsInput,
        now: &str,
    ) -> Result<Vec<FinanceTaskCostRecord>, StorageError> {
        self.put_task_costs_batch_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn delete_task_cost(
        &self,
        plan_id: &str,
        wbs_task_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_task_cost_inner(plan_id, wbs_task_id, actor_user_id, tx_id, now)
    }

    fn list_solutions(&self, plan_id: &str) -> Result<Vec<FinanceSolutionRecord>, StorageError> {
        self.list_solutions_inner(plan_id)
    }

    fn create_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CreateSolutionInput,
        now: &str,
    ) -> Result<FinanceSolutionRecord, StorageError> {
        self.create_solution_inner(plan_id, id, actor_user_id, tx_id, input, now)
    }

    fn patch_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PatchSolutionInput,
        now: &str,
    ) -> Result<Option<FinanceSolutionRecord>, StorageError> {
        self.patch_solution_inner(plan_id, id, actor_user_id, tx_id, input, now)
    }

    fn delete_solution(
        &self,
        plan_id: &str,
        id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_solution_inner(plan_id, id, actor_user_id, tx_id, now)
    }

    fn list_assignment_rates(
        &self,
        plan_id: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError> {
        self.list_assignment_rates_inner(plan_id)
    }

    fn upsert_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &UpsertAssignmentRateInput,
        now: &str,
    ) -> Result<FinanceAssignmentRateRecord, StorageError> {
        self.upsert_assignment_rate_inner(plan_id, assignment_id, actor_user_id, tx_id, input, now)
    }

    fn put_assignment_rates_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutAssignmentRatesInput,
        now: &str,
    ) -> Result<Vec<FinanceAssignmentRateRecord>, StorageError> {
        self.put_assignment_rates_batch_inner(plan_id, actor_user_id, tx_id, input, now)
    }

    fn delete_assignment_rate(
        &self,
        plan_id: &str,
        assignment_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        now: &str,
    ) -> Result<bool, StorageError> {
        self.delete_assignment_rate_inner(plan_id, assignment_id, actor_user_id, tx_id, now)
    }

    fn get_weekly_draft(
        &self,
        plan_id: &str,
        status_date: Option<&str>,
    ) -> Result<Option<WeeklyDraftRecord>, StorageError> {
        self.get_weekly_draft_inner(plan_id, status_date)
    }

    fn put_weekly_draft(
        &self,
        plan_id: &str,
        draft_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &PutWeeklyDraftInput,
        now: &str,
    ) -> Result<WeeklyDraftRecord, StorageError> {
        self.put_weekly_draft_inner(plan_id, draft_id, actor_user_id, tx_id, input, now)
    }

    fn close_weekly_draft(
        &self,
        plan_id: &str,
        snapshot_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        input: &CloseWeeklyInput,
        now: &str,
    ) -> Result<PlanSnapshotRecord, StorageError> {
        self.close_weekly_draft_inner(plan_id, snapshot_id, actor_user_id, tx_id, input, now)
    }

    fn put_stakeholders_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateStakeholderInput],
        now: &str,
    ) -> Result<Vec<StakeholderRecord>, StorageError> {
        self.put_stakeholders_batch_inner(plan_id, actor_user_id, tx_id, items, now)
    }

    fn put_resource_assignments_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateResourceAssignmentInput],
        now: &str,
    ) -> Result<Vec<ResourceAssignmentRecord>, StorageError> {
        self.put_resource_assignments_batch_inner(plan_id, actor_user_id, tx_id, items, now)
    }

    fn put_cost_actuals_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateCostActualInput],
        now: &str,
    ) -> Result<Vec<FinanceCostActualRecord>, StorageError> {
        self.put_cost_actuals_batch_inner(plan_id, actor_user_id, tx_id, items, now)
    }

    fn put_solutions_batch(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        tx_id: &str,
        items: &[CreateSolutionInput],
        now: &str,
    ) -> Result<Vec<FinanceSolutionRecord>, StorageError> {
        self.put_solutions_batch_inner(plan_id, actor_user_id, tx_id, items, now)
    }

    fn query_plan_history(
        &self,
        plan_id: &str,
        can_view_s4: bool,
        viewer_user_id: &str,
        query: &PlanHistoryQuery,
    ) -> Result<PlanHistoryResponse, StorageError> {
        self.query_plan_history_inner(plan_id, can_view_s4, viewer_user_id, query)
    }

    fn undo_plan_transaction(
        &self,
        plan_id: &str,
        actor_user_id: &str,
        target_tx_id: Option<&str>,
        undo_tx_id: &str,
        now: &str,
    ) -> Result<UndoPlanResult, StorageError> {
        self.undo_plan_transaction_inner(plan_id, actor_user_id, target_tx_id, undo_tx_id, now)
    }

    fn get_workspace_capability_info(
        &self,
        workspace_id: &str,
        user_id: &str,
    ) -> Result<Option<CapabilityWorkspaceInfo>, StorageError> {
        self.get_workspace_capability_info_inner(workspace_id, user_id)
    }

    fn get_plan_visibility(&self, plan_id: &str) -> Result<Option<String>, StorageError> {
        self.get_plan_visibility_inner(plan_id)
    }

    fn resolve_human_key(
        &self,
        plan_id: &str,
        key: &ParsedHumanKey,
        raw_key: &str,
        viewer_user_id: &str,
    ) -> Result<Vec<ResolveKeyResponse>, StorageError> {
        self.resolve_human_key_inner(plan_id, key, raw_key, viewer_user_id)
    }

    fn upsert_notifications_batch(
        &self,
        inputs: &[UpsertNotificationInput],
        now: &str,
    ) -> Result<u64, StorageError> {
        self.upsert_notifications_batch_inner(inputs, now)
    }

    fn list_notifications(
        &self,
        recipient_user_id: &str,
        query: &NotificationListQuery,
    ) -> Result<NotificationListResponse, StorageError> {
        self.list_notifications_inner(recipient_user_id, query)
    }

    fn mark_notification_read(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError> {
        self.mark_notification_read_inner(recipient_user_id, notification_id, now)
    }

    fn mark_all_notifications_read(
        &self,
        recipient_user_id: &str,
        input: &NotificationReadAllInput,
        now: &str,
    ) -> Result<NotificationReadAllResult, StorageError> {
        self.mark_all_notifications_read_inner(recipient_user_id, input, now)
    }

    fn archive_notification(
        &self,
        recipient_user_id: &str,
        notification_id: &str,
        now: &str,
    ) -> Result<Option<u64>, StorageError> {
        self.archive_notification_inner(recipient_user_id, notification_id, now)
    }

    fn list_plan_notification_recipients(
        &self,
        plan_id: &str,
        exclude_user_id: Option<&str>,
    ) -> Result<Vec<String>, StorageError> {
        self.list_plan_notification_recipients_inner(plan_id, exclude_user_id)
    }

    fn purge_expired_notifications(
        &self,
        cutoffs: &NotificationRetentionCutoffs,
    ) -> Result<u64, StorageError> {
        self.purge_expired_notifications_inner(cutoffs)
    }

    fn list_notification_preferences(
        &self,
        user_id: &str,
    ) -> Result<Vec<NotificationPreference>, StorageError> {
        self.list_notification_preferences_inner(user_id)
    }

    fn put_notification_preferences(
        &self,
        user_id: &str,
        items: &[NotificationPreference],
        now: &str,
    ) -> Result<(), StorageError> {
        self.put_notification_preferences_inner(user_id, items, now)
    }

    fn list_entity_participant_user_ids(
        &self,
        plan_id: &str,
        entity_type: &str,
        entity_id: &str,
        include_commenters: bool,
    ) -> Result<Vec<String>, StorageError> {
        self.list_entity_participant_user_ids_inner(
            plan_id,
            entity_type,
            entity_id,
            include_commenters,
        )
    }

    fn get_wbs_task_notification_snapshots(
        &self,
        plan_id: &str,
        task_ids: &[String],
    ) -> Result<Vec<WbsTaskNotificationSnapshot>, StorageError> {
        self.get_wbs_task_notification_snapshots_inner(plan_id, task_ids)
    }
}

/// 마이그레이션 0002 실행 시 기존 `execution_tasks` (`seq IS NULL`) 행에
/// 플랜별 `(created_at ASC, id ASC)` 순서로 결정론적 일련번호를 부여하고 카운터를 동기화한다 (ASM-05).
fn backfill_execution_task_seqs(tx: &Connection, now: &str) -> Result<(), StorageError> {
    let plan_ids: Vec<String> = {
        let mut plan_stmt = tx
            .prepare(
                "SELECT DISTINCT plan_id FROM execution_tasks
                 WHERE seq IS NULL
                 ORDER BY plan_id ASC",
            )
            .map_err(map_sqlite_err)?;
        let rows = plan_stmt
            .query_map([], |r| r.get(0))
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?
    };

    for plan_id in plan_ids {
        let current_max: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM execution_tasks WHERE plan_id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;

        let task_ids: Vec<String> = {
            let mut task_stmt = tx
                .prepare(
                    "SELECT id FROM execution_tasks
                     WHERE plan_id = ?1 AND seq IS NULL
                     ORDER BY created_at ASC, id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = task_stmt
                .query_map(params![plan_id], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };

        let mut next_seq = current_max + 1;
        for task_id in task_ids {
            tx.execute(
                "UPDATE execution_tasks SET seq = ?2 WHERE id = ?1",
                params![task_id, next_seq],
            )
            .map_err(map_sqlite_err)?;
            next_seq += 1;
        }

        tx.execute(
            "INSERT INTO execution_task_counters (plan_id, next_seq, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (plan_id) DO UPDATE SET
               next_seq = CASE
                 WHEN excluded.next_seq > execution_task_counters.next_seq
                 THEN excluded.next_seq
                 ELSE execution_task_counters.next_seq
               END,
               updated_at = excluded.updated_at",
            params![plan_id, next_seq, now],
        )
        .map_err(map_sqlite_err)?;
    }

    Ok(())
}

/// `execution_task_counters`에서 플랜별 실행 작업 일련번호(`TASK-<seq>`)를 원자적으로 채번한다.
pub(crate) fn allocate_execution_task_seq(
    tx: &Connection,
    plan_id: &str,
    now: &str,
) -> Result<i64, StorageError> {
    let seq: i64 = tx
        .query_row(
            "INSERT INTO execution_task_counters (plan_id, next_seq, updated_at)
             VALUES (?1, 2, ?2)
             ON CONFLICT (plan_id) DO UPDATE SET
               next_seq = execution_task_counters.next_seq + 1,
               updated_at = excluded.updated_at
             RETURNING next_seq - 1",
            params![plan_id, now],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(seq)
}

pub(crate) fn map_sqlite_err(err: rusqlite::Error) -> StorageError {
    match err {
        rusqlite::Error::SqliteFailure(inner, _)
            if inner.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StorageError::Conflict(err.to_string())
        }
        other => StorageError::Database(other.to_string()),
    }
}

fn insert_user_row(conn: &Connection, user: &UserAuthRecord) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO users (
            id, email, password_hash, recovery_key_hash, recovery_rotated_at,
            display_name, title, affiliation, avatar_url, theme, locale,
            my_tasks_assignee, status, deletion_requested_at, deletion_scheduled_for,
            created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            user.profile.id,
            user.profile.email,
            user.password_hash,
            user.recovery_key_hash,
            user.recovery_rotated_at,
            user.profile.display_name,
            user.profile.title,
            user.profile.affiliation,
            user.profile.avatar_url,
            user.profile.theme,
            user.profile.locale,
            user.profile.my_tasks_assignee,
            user.profile.status.as_str(),
            user.profile.deletion_requested_at,
            user.profile.deletion_scheduled_for,
            user.profile.created_at,
            user.profile.updated_at,
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn query_user_record(
    conn: &Connection,
    sql: &str,
    param: &str,
) -> Result<Option<UserAuthRecord>, StorageError> {
    let row = conn
        .query_row(sql, params![param], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, Option<String>>(14)?,
                r.get::<_, String>(15)?,
                r.get::<_, String>(16)?,
            ))
        })
        .optional()
        .map_err(map_sqlite_err)?;

    let Some(tuple) = row else {
        return Ok(None);
    };

    Ok(Some(UserAuthRecord {
        profile: UserProfile {
            id: tuple.0,
            email: tuple.1,
            display_name: tuple.5,
            title: tuple.6,
            affiliation: tuple.7,
            avatar_url: tuple.8,
            theme: tuple.9,
            locale: tuple.10,
            my_tasks_assignee: tuple.11,
            status: UserStatus::parse(&tuple.12)?,
            deletion_requested_at: tuple.13,
            deletion_scheduled_for: tuple.14,
            created_at: tuple.15,
            updated_at: tuple.16,
        },
        password_hash: tuple.2,
        recovery_key_hash: tuple.3,
        recovery_rotated_at: tuple.4,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_workspace_and_plan(db: &SqliteStorage) -> Result<(), Box<dyn std::error::Error>> {
        let now = "2026-12-17T05:30:00.000Z";
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO workspaces (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
                params!["ws_01", "테스트 조직", now],
            )?;
            c.execute(
                "INSERT INTO plans (id, workspace_id, name, start_date, status_date, created_at, updated_at)
                 VALUES (?1, ?2, ?3, '2026-01-05', '2026-12-17', ?4, ?4)",
                params!["plan_01", "ws_01", "테스트 플랜", now],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn migrates_greenfield_schema_and_enforces_invariants() -> Result<(), Box<dyn std::error::Error>>
    {
        let db = SqliteStorage::open_in_memory()?;
        let first = db.migrate()?;
        assert_eq!(first.previous_version, 0);
        assert_eq!(first.current_version, 4);
        assert_eq!(first.applied_versions, vec![1, 2, 3, 4]);

        // 재실행 시 멱등해야 함
        let second = db.migrate()?;
        assert!(second.applied_versions.is_empty());

        let integrity = db.integrity_check()?;
        assert!(integrity.ok);

        // A6.3: audit_logs 수정/삭제 차단 트리거 검증
        let now = "2026-12-17T05:30:00.000Z";
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO audit_logs (id, action, created_at) VALUES ('aud_1', 'plan.created', ?1)",
                params![now],
            )
        })?;
        let upd = db.with_conn(|c| {
            c.execute(
                "UPDATE audit_logs SET action = 'tampered' WHERE id = 'aud_1'",
                [],
            )
        });
        assert!(
            upd.is_err(),
            "audit_logs UPDATE는 트리거로 차단되어야 합니다"
        );
        let del = db.with_conn(|c| c.execute("DELETE FROM audit_logs WHERE id = 'aud_1'", []));
        assert!(
            del.is_err(),
            "audit_logs DELETE는 트리거로 차단되어야 합니다"
        );

        // A2.2 / A3.1: 자기루프 의존성 및 passed 게이트 fail_reason 차단 검증
        seed_workspace_and_plan(&db)?;
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO wbs_tasks (id, plan_id, rank, name, created_at, updated_at)
                 VALUES ('t_1', 'plan_01', 'a0', '작업 1', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('ex_1', 'plan_01', '실행 1', 'a0', ?1, ?1)",
                params![now],
            )
        })?;

        let self_loop = db.with_conn(|c| {
            c.execute(
                "INSERT INTO wbs_dependencies (id, plan_id, predecessor_id, successor_id, created_at, updated_at)
                 VALUES ('dep_1', 'plan_01', 't_1', 't_1', ?1, ?1)",
                params![now],
            )
        });
        assert!(
            self_loop.is_err(),
            "자기루프 의존성은 CHECK 제약으로 차단되어야 합니다"
        );

        let bad_gate = db.with_conn(|c| {
            c.execute(
                "INSERT INTO gate_tags (id, plan_id, execution_task_id, title, status, fail_reason, rank, created_at, updated_at)
                 VALUES ('g_1', 'plan_01', 'ex_1', 'QA', 'passed', '과거사유', 'a0', ?1, ?1)",
                params![now],
            )
        });
        assert!(
            bad_gate.is_err(),
            "passed 게이트에 fail_reason 잔존은 차단되어야 합니다"
        );

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn attachments_metadata_crud_and_backup_work() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("xplanner.db");
        let db = SqliteStorage::open(&SqliteOpenOptions {
            path: db_path,
            wal_mode: true,
            busy_timeout_ms: 5_000,
        })?;
        db.migrate()?;
        seed_workspace_and_plan(&db)?;

        let meta = AttachmentMeta {
            id: "019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d".to_string(),
            plan_id: "plan_01".to_string(),
            entity_type: AttachmentEntityType::Document,
            entity_id: "doc_01".to_string(),
            storage_provider: StorageProvider::Local,
            storage_bucket: None,
            storage_key: "plan_01/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d".to_string(),
            original_name: "설계서.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            byte_size: 4096,
            sha256: "abc123".to_string(),
            uploaded_by: None,
            updated_seq: 1,
            deleted_seq: None,
            purged_at: None,
            created_at: "2026-12-17T05:30:00.000Z".to_string(),
        };

        db.insert_attachment(&meta)?;
        assert_eq!(db.get_attachment(&meta.id)?, Some(meta.clone()));
        assert!(db.soft_delete_attachment(&meta.id, 2)?);
        assert_eq!(db.get_attachment(&meta.id)?, None);

        let backup_path = dir.path().join("backup.db");
        db.backup_to(&backup_path)?;
        assert!(backup_path.is_file());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "comprehensive schema alignment verification across all Wave 0 Part A tables and enums"
    )]
    fn wave0_schema_alignment_tables_columns_and_enum_checks_work(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let db = SqliteStorage::open_in_memory()?;
        db.migrate()?;
        let now = "2026-12-17T05:30:00.000Z";

        db.with_conn(|c| {
            // 1. users new columns
            c.execute(
                "INSERT INTO users (
                    id, email, display_name, title, affiliation, theme, locale,
                    my_tasks_assignee, deletion_requested_at, deletion_scheduled_for,
                    created_at, updated_at
                 ) VALUES (
                    'u1', 'u1@corp.kr', '김PM', '수석 PM', '플랫폼본부', 'dark', 'en',
                    '김PM', NULL, NULL, ?1, ?1
                 )",
                params![now],
            )?;

            // 2. workspaces new columns
            c.execute(
                "INSERT INTO workspaces (
                    id, name, image_url, template, owner_user_id, trashed_at,
                    created_at, updated_at
                 ) VALUES (
                    'ws1', '본부', 'https://cdn.local/ws.png', 'erp', 'u1', NULL, ?1, ?1
                 )",
                params![now],
            )?;

            // 3. workspace_members new columns
            c.execute(
                "INSERT INTO workspace_members (
                    id, workspace_id, user_id, role, member_type, status,
                    open_plan_ids_json, active_plan_id, joined_at
                 ) VALUES (
                    'wm1', 'ws1', 'u1', 'owner', 'member', 'active', '[\"p1\"]', 'p1', ?1
                 )",
                params![now],
            )?;

            // 4. resources account_deleted
            c.execute(
                "INSERT INTO resources (
                    id, workspace_id, display_name, account_deleted, created_at, updated_at
                 ) VALUES ('res1', 'ws1', '개발자', 1, ?1, ?1)",
                params![now],
            )?;

            // 5. plans lifecycle='done', viewer_can_comment, archived_at, trashed_at
            c.execute(
                "INSERT INTO plans (
                    id, workspace_id, name, lifecycle, viewer_can_comment,
                    start_date, status_date, archived_at, trashed_at, created_at, updated_at
                 ) VALUES (
                    'p1', 'ws1', '완료 플랜', 'done', 1,
                    '2026-01-05', '2026-12-17', NULL, NULL, ?1, ?1
                 )",
                params![now],
            )?;

            // 6. plan_invites (8-state + 4 caps + channel + member_type), workspace_invite_links, workspace_access_requests
            c.execute(
                "INSERT INTO plan_invites (
                    id, workspace_id, plan_id, channel, email, member_type, role,
                    cap_cost_view, cap_share_create, cap_export, cap_baseline_manage,
                    status, token_hash, accepted_by, expires_at, created_at, updated_at
                 ) VALUES (
                    'inv1', 'ws1', 'p1', 'direct', 'guest@ext.kr', 'guest', 'viewer',
                    0, 0, 1, 0, 'requested', 'hash_inv1', NULL, '2026-12-24T00:00:00Z', ?1, ?1
                 )",
                params![now],
            )?;
            c.execute(
                "INSERT INTO workspace_invite_links (
                    id, workspace_id, token_hash, token_hint, default_role,
                    require_approval, allowed_domains_json, max_uses, use_count,
                    created_by, created_at, updated_at
                 ) VALUES (
                    'wil1', 'ws1', 'hash_wil1', 't_1234', 'viewer',
                    1, '[\"corp.kr\"]', 20, 0, 'u1', ?1, ?1
                 )",
                params![now],
            )?;
            c.execute(
                "INSERT INTO workspace_access_requests (
                    id, workspace_id, invite_link_id, requester_email, requester_domain,
                    status, cooldown_until, is_blocked, block_scope, created_at, updated_at
                 ) VALUES (
                    'war1', 'ws1', 'wil1', 'ext@vendor.kr', 'vendor.kr',
                    'rejected', '2026-12-20T05:30:00.000Z', 0, NULL, ?1, ?1
                 )",
                params![now],
            )?;

            // 7. plan_shares + share_access_logs
            c.execute(
                "INSERT INTO plan_shares (
                    id, workspace_id, plan_id, mode, access_mode, token_hash, token_hint,
                    password_hash, label, read_model_json, include_ws_shortcut,
                    max_views, view_count, paused_at, created_by, created_at, updated_at
                 ) VALUES (
                    'sh1', 'ws1', 'p1', 'live', 'email_code', 'hash_sh1', 'sh_1234',
                    NULL, '고객 공유', '{\"tasks\":[]}', 1, 100, 1, NULL, 'u1', ?1, ?1
                 )",
                params![now],
            )?;
            c.execute(
                "INSERT INTO share_access_logs (
                    id, share_id, session_key, outcome, counted_as_view, accessed_at
                 ) VALUES ('sal1', 'sh1', 'sess_abc', 'ok', 1, ?1)",
                params![now],
            )?;

            // 8 & 9. personal_access_tokens (xp_pat_ prefix) + device_auths (6-digit flow)
            c.execute(
                "INSERT INTO personal_access_tokens (
                    id, user_id, name, token_prefix, token_hash, created_at
                 ) VALUES ('pat1', 'u1', 'CLI Key', 'xp_pat_1234', 'hash_pat1', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO device_auths (
                    id, device_name, connect_token_hash, numeric_code_hash,
                    failed_attempts, status, approved_user_id, issued_pat_id,
                    expires_at, created_at
                 ) VALUES (
                    'dev1', 'XPlanner (Mac)', 'hash_conn1', 'hash_code1',
                    0, 'approved', 'u1', 'pat1', '2026-12-17T05:40:00.000Z', ?1
                 )",
                params![now],
            )?;

            // 10, 11, 12. execution_tasks, gate_tags(required_role), checklist_items, attachments('gate_tag'), records, intakes
            c.execute(
                "INSERT INTO execution_tasks (
                    id, plan_id, title, status, priority, rank, created_at, updated_at
                 ) VALUES ('ex1', 'p1', '작업', 'notStarted', 'important', 'a0', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO gate_tags (
                    id, plan_id, execution_task_id, gate_type, required_role,
                    title, status, rank, created_at, updated_at
                 ) VALUES ('g1', 'p1', 'ex1', 'spec', 'pm', '스펙 검수', 'unverified', 'a0', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO checklist_items (
                    id, plan_id, owner_type, owner_id, label, state,
                    dev_checked, fail_reason, assignee, due_date, rank, created_at, updated_at
                 ) VALUES (
                    'chk1', 'p1', 'gate_tag', 'g1', '기준1', 'pending',
                    1, NULL, '김PM', '2026-12-20', 'a0', ?1, ?1
                 )",
                params![now],
            )?;
            c.execute(
                "INSERT INTO attachments (
                    id, plan_id, entity_type, entity_id, storage_provider, storage_key,
                    original_name, mime_type, byte_size, sha256, created_at
                 ) VALUES (
                    'att1', 'p1', 'gate_tag', 'g1', 'local', 'p1/2026/12/att1',
                    'evidence.png', 'image/png', 128, 'deadbeef', ?1
                 )",
                params![now],
            )?;
            c.execute(
                "INSERT INTO records (
                    id, plan_id, kind, seq, title, status, created_at, updated_at
                 ) VALUES ('rec1', 'p1', 'decision', 1, '아키텍처 결정', 'accepted', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO intakes (
                    id, plan_id, seq, title, source, intake_type, status, priority,
                    gate_tag_type, created_at, updated_at
                 ) VALUES (
                    'int1', 'p1', 1, '고객 요청', 'voc', 'specChange', 'pending', 'urgent',
                    'security', ?1, ?1
                 )",
                params![now],
            )?;
            Ok(())
        })?;

        // Negative DB CHECK constraint proofs
        assert!(
            db.with_conn(|c| c.execute(
                "INSERT INTO personal_access_tokens (id, user_id, name, token_prefix, token_hash, created_at)
                 VALUES ('pat_bad', 'u1', 'Bad', 'xpl_pat_1234', 'hash_bad', ?1)",
                params![now],
            ))
            .is_err(),
            "xpl_pat_ legacy prefix must be rejected by CHECK constraint"
        );
        assert!(
            db.with_conn(|c| {
                c.execute(
                "INSERT INTO records (id, plan_id, kind, seq, title, status, created_at, updated_at)
                 VALUES ('rec_bad', 'p1', 'decision', 2, '잘못된 상태', 'decided', ?1, ?1)",
                params![now],
            )
            })
            .is_err(),
            "legacy decision status 'decided' must be rejected by CHECK constraint"
        );
        assert!(
            db.with_conn(|c| c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, status, rank, created_at, updated_at)
                 VALUES ('ex_bad', 'p1', '잘못된 상태', 'todo', 'a1', ?1, ?1)",
                params![now],
            ))
            .is_err(),
            "legacy execution_tasks status 'todo' must be rejected by CHECK constraint"
        );
        assert!(
            db.with_conn(|c| c.execute(
                "INSERT INTO intakes (id, plan_id, seq, title, source, intake_type, created_at, updated_at)
                 VALUES ('int_bad', 'p1', 2, '잘못된 출처', 'external', 'defect', ?1, ?1)",
                params![now],
            ))
            .is_err(),
            "legacy intake source/type must be rejected by CHECK constraint"
        );

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "verifies A3.4 WBS subtree soft-delete cascade and frame axiom across all dependent tables"
    )]
    fn wbs_subtree_soft_delete_cascades_all_dependents_atomically(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let db = SqliteStorage::open_in_memory()?;
        db.migrate()?;
        seed_workspace_and_plan(&db)?;
        let now = "2026-12-17T06:00:00.000Z";

        // Setup user, WBS tree (root -> child -> grandchild; sibling), and dependents
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO users (id, email, display_name, created_at, updated_at)
                 VALUES ('u1', 'pm@corp.kr', 'PM', ?1, ?1)",
                params![now],
            )?;
            for (id, parent, rank, name) in [
                ("t_root", None, "a0", "루트"),
                ("t_child", Some("t_root"), "a0", "자식"),
                ("t_grand", Some("t_child"), "a0", "손자"),
                ("t_sib", None, "a1", "형제"),
            ] {
                c.execute(
                    "INSERT INTO wbs_tasks (id, plan_id, parent_id, rank, name, created_at, updated_at)
                     VALUES (?1, 'plan_01', ?2, ?3, ?4, ?5, ?5)",
                    params![id, parent, rank, name, now],
                )?;
            }
            // Dependencies involving subtree + unrelated
            c.execute(
                "INSERT INTO wbs_dependencies (id, plan_id, predecessor_id, successor_id, created_at, updated_at)
                 VALUES ('dep_1', 'plan_01', 't_child', 't_sib', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO wbs_dependencies (id, plan_id, predecessor_id, successor_id, created_at, updated_at)
                 VALUES ('dep_2', 'plan_01', 't_sib', 't_grand', ?1, ?1)",
                params![now],
            )?;

            // entity_links: document-side -> missing_at, non-doc -> soft-delete, sibling -> untouched
            c.execute(
                "INSERT INTO entity_links (id, plan_id, source_type, source_id, target_type, target_id, relation_type, created_at)
                 VALUES ('lnk_doc_child', 'plan_01', 'document', 'doc_1', 'wbs_task', 't_child', 'doc_mention', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO entity_links (id, plan_id, source_type, source_id, target_type, target_id, relation_type, created_at)
                 VALUES ('lnk_exec_grand', 'plan_01', 'execution_task', 'ex_1', 'wbs_task', 't_grand', 'schedule_link', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO entity_links (id, plan_id, source_type, source_id, target_type, target_id, relation_type, created_at)
                 VALUES ('lnk_doc_sib', 'plan_01', 'document', 'doc_1', 'wbs_task', 't_sib', 'doc_mention', ?1)",
                params![now],
            )?;

            // stakeholders + raci_entries
            c.execute(
                "INSERT INTO stakeholders (id, plan_id, name, created_at, updated_at)
                 VALUES ('stk_1', 'plan_01', '스폰서', ?1, ?1)",
                params![now],
            )?;
            for (rid, tid) in [
                ("raci_child", "t_child"),
                ("raci_grand", "t_grand"),
                ("raci_sib", "t_sib"),
            ] {
                c.execute(
                    "INSERT INTO raci_entries (id, plan_id, stakeholder_id, wbs_task_id, letter)
                     VALUES (?1, 'plan_01', 'stk_1', ?2, 'A')",
                    params![rid, tid],
                )?;
            }

            // finance_cost_actuals (subtree + sibling + plan-level NULL)
            for (cid, tid) in [
                ("ca_child", Some("t_child")),
                ("ca_grand", Some("t_grand")),
                ("ca_sib", Some("t_sib")),
                ("ca_common", None),
            ] {
                c.execute(
                    "INSERT INTO finance_cost_actuals (id, plan_id, wbs_task_id, period_start, period_end, amount, created_at, updated_at)
                     VALUES (?1, 'plan_01', ?2, '2026-11-01', '2026-11-30', 1000000, ?3, ?3)",
                    params![cid, tid, now],
                )?;
            }

            // finance_task_costs
            for tid in ["t_child", "t_grand", "t_sib"] {
                c.execute(
                    "INSERT INTO finance_task_costs (wbs_task_id, plan_id, actual_cost, updated_at)
                     VALUES (?1, 'plan_01', 500000, ?2)",
                    params![tid, now],
                )?;
            }

            // intakes
            for (seq, iid, tid) in [
                (1, "int_child", "t_child"),
                (2, "int_grand", "t_grand"),
                (3, "int_sib", "t_sib"),
            ] {
                c.execute(
                    "INSERT INTO intakes (id, plan_id, seq, title, target_wbs_task_id, created_at, updated_at)
                     VALUES (?1, 'plan_01', ?2, '요구사항', ?3, ?4, ?4)",
                    params![iid, seq, tid, now],
                )?;
            }
            Ok(())
        })?;

        let batch = MutationBatch {
            client_op_id: Some("op-del-sub".to_string()),
            tx_id: "tx-del-sub".to_string(),
            base_seq: 0,
            commands: vec![xplanner_domain::DomainCommand::WbsTaskDeleteSubtree {
                task_id: "t_child".to_string(),
            }],
        };
        let res =
            db.apply_mutation_batch("plan_01", "u1", &batch, ConflictPolicy::HybridLww, now)?;
        assert_eq!(res.pruned_dependency_ids.len(), 2);

        // Verify every dependent table + Frame Axiom on sibling
        db.with_conn(|c| {
            let active_wbs: i64 = c.query_row(
                "SELECT COUNT(*) FROM wbs_tasks WHERE plan_id = 'plan_01' AND deleted_seq IS NULL",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(active_wbs, 2, "t_root and t_sib must survive");

            let active_deps: i64 = c.query_row(
                "SELECT COUNT(*) FROM wbs_dependencies WHERE plan_id = 'plan_01' AND deleted_seq IS NULL",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(active_deps, 0);

            // Document link marked missing_at (not soft-deleted); exec link soft-deleted; sibling untouched
            let (doc_missing, doc_del): (Option<String>, Option<i64>) = c.query_row(
                "SELECT missing_at, deleted_seq FROM entity_links WHERE id = 'lnk_doc_child'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(doc_missing.as_deref(), Some(now));
            assert_eq!(doc_del, None);

            let exec_del: Option<i64> = c.query_row(
                "SELECT deleted_seq FROM entity_links WHERE id = 'lnk_exec_grand'",
                [],
                |r| r.get(0),
            )?;
            assert!(exec_del.is_some());

            let (sib_missing, sib_del): (Option<String>, Option<i64>) = c.query_row(
                "SELECT missing_at, deleted_seq FROM entity_links WHERE id = 'lnk_doc_sib'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(sib_missing, None);
            assert_eq!(sib_del, None);

            // RACI entries
            let active_raci: Vec<String> = {
                let mut s = c.prepare(
                    "SELECT id FROM raci_entries WHERE plan_id = 'plan_01' AND deleted_seq IS NULL",
                )?;
                let rows = s.query_map([], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            assert_eq!(active_raci, vec!["raci_sib".to_string()]);

            // finance_cost_actuals
            let active_ca: Vec<String> = {
                let mut s = c.prepare(
                    "SELECT id FROM finance_cost_actuals WHERE plan_id = 'plan_01' AND deleted_seq IS NULL ORDER BY id",
                )?;
                let rows = s.query_map([], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            assert_eq!(
                active_ca,
                vec!["ca_common".to_string(), "ca_sib".to_string()]
            );

            // finance_task_costs
            let remaining_tc: Vec<String> = {
                let mut s = c.prepare(
                    "SELECT wbs_task_id FROM finance_task_costs WHERE plan_id = 'plan_01'",
                )?;
                let rows = s.query_map([], |r| r.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            assert_eq!(remaining_tc, vec!["t_sib".to_string()]);

            // intakes.target_wbs_task_id cleared for subtree, preserved for sibling
            let int_child: Option<String> = c.query_row(
                "SELECT target_wbs_task_id FROM intakes WHERE id = 'int_child'",
                [],
                |r| r.get(0),
            )?;
            let int_grand: Option<String> = c.query_row(
                "SELECT target_wbs_task_id FROM intakes WHERE id = 'int_grand'",
                [],
                |r| r.get(0),
            )?;
            let int_sib: Option<String> = c.query_row(
                "SELECT target_wbs_task_id FROM intakes WHERE id = 'int_sib'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(int_child, None);
            assert_eq!(int_grand, None);
            assert_eq!(int_sib.as_deref(), Some("t_sib"));
            Ok(())
        })?;

        // S4 sensitivity verification on op_logs: non-S4 viewer must NOT see finance cascade op_logs
        let changes_no_s4 = db.get_plan_changes("plan_01", 0, false, "u1")?;
        assert!(changes_no_s4
            .op_logs
            .iter()
            .all(|op| op.sensitivity != xplanner_domain::Sensitivity::S4Financial));
        let changes_with_s4 = db.get_plan_changes("plan_01", 0, true, "u1")?;
        assert!(changes_with_s4
            .op_logs
            .iter()
            .any(|op| op.sensitivity == xplanner_domain::Sensitivity::S4Financial));

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "ASM-05 upgrade test verifies 0001 -> 0002 deterministic backfill, counter sync, and CHECK constraints"
    )]
    fn migration_0002_backfills_execution_tasks_deterministically_and_enforces_checks(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let db = SqliteStorage::open_in_memory()?;

        // 1. 0001 스키마만 적용한 레거시 상태(user_version=1) 시뮬레이션
        let sql_0001 = SQLITE_MIGRATIONS[0].sql;
        db.with_conn(|c| {
            c.execute_batch(sql_0001)?;
            c.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at)
                 VALUES (1, '0001_init.sql', 'legacy', '2026-12-01T00:00:00.000Z')",
                [],
            )?;
            c.pragma_update(None, "user_version", 1i64)?;
            Ok(())
        })?;

        // 2. 2개 플랜에 created_at 동률 포함 execution_tasks 시드 삽입
        let now = "2026-12-10T00:00:00.000Z";
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO users (id, email, display_name, status, created_at, updated_at)
                 VALUES ('u1', 'u1@corp.kr', 'Owner', 'active', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO workspaces (id, name, owner_user_id, created_at, updated_at)
                 VALUES ('ws1', 'WS', 'u1', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO plans (id, workspace_id, name, start_date, status_date, created_at, updated_at)
                 VALUES ('plan_a', 'ws1', 'Plan A', '2026-01-01', '2026-01-05', ?1, ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO plans (id, workspace_id, name, start_date, status_date, created_at, updated_at)
                 VALUES ('plan_b', 'ws1', 'Plan B', '2026-01-01', '2026-01-05', ?1, ?1)",
                params![now],
            )?;

            // plan_a: created_at ASC, id ASC 순서 검증 (t_b < t_c 동일 시각, t_a 이후 시각)
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('t_a', 'plan_a', '세번째', 'a2', '2026-12-10T02:00:00.000Z', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('t_c', 'plan_a', '두번째', 'a1', '2026-12-10T01:00:00.000Z', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('t_b', 'plan_a', '첫번째', 'a0', '2026-12-10T01:00:00.000Z', ?1)",
                params![now],
            )?;

            // plan_b: 독립 플랜별 1부터 채번
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('pb_2', 'plan_b', 'B2', 'a1', '2026-12-10T03:00:00.000Z', ?1)",
                params![now],
            )?;
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, title, rank, created_at, updated_at)
                 VALUES ('pb_1', 'plan_b', 'B1', 'a0', '2026-12-10T01:00:00.000Z', ?1)",
                params![now],
            )?;
            Ok(())
        })?;

        // 3. 마이그레이션 0002 실행 및 무결성 확인
        let report = db.migrate()?;
        assert_eq!(report.previous_version, 1);
        assert_eq!(report.current_version, MAX_SCHEMA_VERSION);
        assert_eq!(report.applied_versions, vec![2, 3, 4]);
        assert!(db.integrity_check()?.ok);

        // 4. ASM-05 결정론적 백필 및 execution_task_counters 동기화 검증
        db.with_conn(|c| {
            let mut stmt_a = c.prepare(
                "SELECT id, seq FROM execution_tasks WHERE plan_id = 'plan_a' ORDER BY seq ASC",
            )?;
            let plan_a_rows: Vec<(String, i64)> = stmt_a
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                plan_a_rows,
                vec![
                    ("t_b".to_string(), 1),
                    ("t_c".to_string(), 2),
                    ("t_a".to_string(), 3),
                ]
            );

            let mut stmt_b = c.prepare(
                "SELECT id, seq FROM execution_tasks WHERE plan_id = 'plan_b' ORDER BY seq ASC",
            )?;
            let second_plan_rows: Vec<(String, i64)> = stmt_b
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                second_plan_rows,
                vec![("pb_1".to_string(), 1), ("pb_2".to_string(), 2)]
            );

            let next_a: i64 = c.query_row(
                "SELECT next_seq FROM execution_task_counters WHERE plan_id = 'plan_a'",
                [],
                |r| r.get(0),
            )?;
            let next_b: i64 = c.query_row(
                "SELECT next_seq FROM execution_task_counters WHERE plan_id = 'plan_b'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(next_a, 4);
            assert_eq!(next_b, 3);
            Ok(())
        })?;

        // 5. 신규 실행 작업 생성 시 카운터에서 seq=4 ('TASK-4') 원자 채번 검증
        let created = db.create_execution_task(
            "plan_a",
            "t_new",
            "u1",
            "tx_new",
            &CreateExecutionTaskInput {
                title: "네번째".to_string(),
                status: None,
                priority: None,
                bucket_id: None,
                rank: "a3".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            },
            now,
        )?;
        assert_eq!(created.seq, Some(4));
        assert_eq!(created.human_key.as_deref(), Some("TASK-4"));

        // 6. 0002 CHECK 제약 검증: 잘못된 client_type 거부
        let bad_device_ct = db.with_conn(|c| {
            c.execute(
                "INSERT INTO device_auths (
                    id, device_name, client_type, connect_token_hash, expires_at, created_at
                 ) VALUES ('d_bad', 'X', 'mobile', 'h1', ?1, ?1)",
                params![now],
            )
        });
        assert!(
            bad_device_ct.is_err(),
            "device_auths.client_type은 cli/desktop만 허용해야 합니다"
        );

        let bad_pat_ct = db.with_conn(|c| {
            c.execute(
                "INSERT INTO personal_access_tokens (
                    id, user_id, name, token_prefix, token_hash, client_type, created_at
                 ) VALUES ('p_bad', 'u1', 'Bad', 'xp_pat_1234', 'h2', 'web', ?1)",
                params![now],
            )
        });
        assert!(
            bad_pat_ct.is_err(),
            "personal_access_tokens.client_type은 pat/cli/desktop만 허용해야 합니다"
        );

        Ok(())
    }
}
