//! Wave 1 Groups 01 & 02 서비스 계층:
//! - Group 01: 프로필·비밀번호·복구키 회전·세션·T3 재인증·X17 탈퇴·PAT(`xp_pat_`)·6자리 기기 연결
//! - Group 02: 직접 초대·공용 초대 링크·접근 요청(3일 쿨다운/차단)·외부 공유(D13/X12/X20/6h dedup)·멤버 관리·X19 Break-Glass·소유권 이전·감사 로그.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rand::Rng;
use serde_json::{json, Value};
use uuid::Uuid;
use xplanner_domain::{
    redact_s4_financial_json, AcceptInviteResult, AccessRequestRecord, ApproveAccessRequestInput,
    AuditLogEntry, AuditLogItem, AuditLogQuery, BreakGlassInput, BreakGlassResult,
    BulkPauseSharesResult, CancelAccountDeletionInput, ChangePasswordInput,
    CreateAccessRequestInput, CreateInvitesInput, CreatePatInput, CreatePatResult,
    CreatePlanShareInput, CreatePlanShareResult, CreatedInviteResult, DeleteAccountRequestInput,
    DeleteAccountRequestResult, DeviceApproveInput, DeviceApproveResult, DeviceAuthRow,
    DeviceInitInput, DeviceInitResult, DevicePollInput, DevicePollResult, InviteLinkPreview,
    InviteTokenPreview, MemberImpactSummary, PatAuthRecord, PatSummary, PatchInviteInput,
    PatchPlanShareInput, PatchProfileInput, PatchWorkspaceMemberInput, PlanInviteSummary,
    PlanMemberRecord, PlanRole, PlanShareInternal, PlanShareRecord, PublicShareOpenInput,
    PublicShareOpenResult, ReauthInput, ReauthResult, RejectAccessRequestInput,
    RotatePlanShareResult, RotateRecoveryKeyInput, RotateRecoveryKeyResult, SessionSummary,
    TransferOwnershipInput, UpsertInviteLinkInput, UpsertPlanMemberInput, UserProfile, UserStatus,
    WorkspaceInviteLinkRecord, WorkspaceInviteLinkResponse, WorkspaceMemberRecord, WorkspaceRole,
};
use xplanner_storage::StorageError;

use crate::auth::{
    generate_random_token, generate_recovery_key, hash_argon2id, load_or_create_jwt_secret,
    normalize_email, normalize_new_email, normalize_recovery_key, sha256_hex, sign_reauth_jwt,
    validate_password, verify_argon2id, verify_reauth_jwt,
};
use crate::cli_ext::pat_scopes_allow;
use crate::AuthenticatedActor;
use crate::{AppService, ServiceError};
use xplanner_storage::Precondition;

const REAUTH_TTL_SECS: i64 = 300;
const DEVICE_CODE_TTL_MINS: i64 = 10;
const MAX_BATCH_INVITES: usize = 50;
const ACCESS_REQUEST_COOLDOWN_DAYS: i64 = 3;
const SHARE_VIEW_DEDUP_HOURS: i64 = 6;

fn share_unavailable() -> ServiceError {
    ServiceError::Gone {
        code: "share_unavailable",
        message: "공유 링크를 사용할 수 없습니다".to_string(),
    }
}

/// 열람 시 검증 절차가 구현된 공유 accessMode 목록.
/// `email_code`는 아직 인증 절차가 없어 허용하면 보호되지 않은 링크가 발급되므로 제외한다.
const SHARE_ACCESS_MODES: [&str; 3] = ["link", "password", "workspace"];

fn validate_share_creation_input(
    input: &CreatePlanShareInput,
) -> Result<(&str, &str, Option<String>), ServiceError> {
    let mode = input.mode.as_deref().unwrap_or("live");
    if !matches!(mode, "live" | "snapshot") {
        return Err(ServiceError::Validation(format!(
            "지원되지 않는 공유 mode입니다: {mode}"
        )));
    }
    let access_mode = input.access_mode.as_deref().unwrap_or("link");
    if !SHARE_ACCESS_MODES.contains(&access_mode) {
        return Err(ServiceError::Validation(format!(
            "지원되지 않는 accessMode입니다: {access_mode}"
        )));
    }
    if let Some(max_v) = input.max_views {
        if max_v <= 0 {
            return Err(ServiceError::Validation(
                "maxViews는 1 이상이어야 합니다".to_string(),
            ));
        }
    }
    let password_hash = if access_mode == "password" {
        let pw = input
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() >= 4)
            .ok_or_else(|| {
                ServiceError::Validation(
                    "비밀번호 보호 공유는 4자 이상의 비밀번호가 필요합니다".to_string(),
                )
            })?;
        Some(hash_argon2id(pw)?)
    } else {
        None
    };
    Ok((mode, access_mode, password_hash))
}

/// 공유 만료 시각을 RFC3339로 해석해 UTC 문자열로 정규화한다.
/// 해석할 수 없는 값을 저장하면 열람 시 항상 만료로 판정되므로 입력 단계에서 거부한다.
fn normalize_share_expires_at(raw: &str) -> Result<String, ServiceError> {
    let parsed = DateTime::parse_from_rfc3339(raw.trim()).map_err(|_| {
        ServiceError::Validation(format!(
            "expiresAt은 RFC3339 시각이어야 합니다 (예: 2026-12-31T23:59:59Z): {raw}"
        ))
    })?;
    Ok(parsed
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

fn token_hint(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 6 {
        raw.to_string()
    } else {
        chars[chars.len() - 6..].iter().collect()
    }
}

fn pat_prefix(raw: &str) -> String {
    raw.chars().take(15).collect()
}

fn generate_six_digit_code() -> String {
    let n: u32 = rand::thread_rng().gen_range(0..1_000_000);
    format!("{n:06}")
}

/// Accounts stored before `normalize_email` required a single `@` yield no domain, so they
/// never satisfy a domain allow list.
fn email_domain(email: &str) -> String {
    email
        .split_once('@')
        .map(|(_, domain)| domain)
        .filter(|domain| !domain.contains('@'))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// 감사 로그 목록을 RFC 4180 CSV 문자열로 직렬화한다.
pub fn format_audit_logs_csv(items: &[AuditLogItem]) -> String {
    let mut out =
        String::from("id,createdAt,workspaceId,planId,actorUserId,action,ipAddress,detailJson\n");
    for item in items {
        let ws = item.workspace_id.as_deref().unwrap_or_default();
        let plan = item.plan_id.as_deref().unwrap_or_default();
        let actor = item.actor_user_id.as_deref().unwrap_or_default();
        let ip = item.ip_address.as_deref().unwrap_or_default();
        let detail = serde_json::to_string(&item.detail).unwrap_or_else(|_| "{}".to_string());
        let fields = [
            csv_escape(&item.id),
            csv_escape(&item.created_at),
            csv_escape(ws),
            csv_escape(plan),
            csv_escape(actor),
            csv_escape(&item.action),
            csv_escape(ip),
            csv_escape(&detail),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

impl AppService {
    fn write_audit(
        &self,
        workspace_id: Option<String>,
        plan_id: Option<String>,
        actor_user_id: Option<String>,
        action: &str,
        detail: &Value,
        ip_address: Option<String>,
    ) -> Result<(), ServiceError> {
        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id,
            plan_id,
            actor_user_id,
            action: action.to_string(),
            detail_json: detail.to_string(),
            ip_address,
            created_at: Utc::now().to_rfc3339(),
        })?;
        Ok(())
    }

    fn require_workspace_admin(
        &self,
        workspace_id: &str,
        actor_user_id: &str,
    ) -> Result<WorkspaceRole, ServiceError> {
        let Some((role_str, _)) = self
            .storage
            .get_workspace_member_role_and_type(workspace_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "워크스페이스 멤버가 아닙니다".to_string(),
            ));
        };
        let role = WorkspaceRole::parse(&role_str)
            .map_err(|e| ServiceError::Internal(format!("잘못된 워크스페이스 역할: {e}")))?;
        if !matches!(role, WorkspaceRole::Owner | WorkspaceRole::Admin) {
            return Err(ServiceError::Forbidden(
                "워크스페이스 관리자(admin/owner) 권한이 필요합니다".to_string(),
            ));
        }
        Ok(role)
    }

    pub(crate) fn verify_t3_reauth(
        &self,
        actor_user_id: &str,
        reauth_token: &str,
    ) -> Result<(), ServiceError> {
        let secret = load_or_create_jwt_secret(
            &self.config.auth.jwt_secret_env,
            &self.config.auth.jwt_secret_file,
        )?;
        verify_reauth_jwt(reauth_token.trim(), actor_user_id, &secret)
    }

    // =========================================================================
    // Group 01: Profile, Password, Recovery Key, Sessions, Reauth, X17, PAT, Device
    // =========================================================================

    /// `PATCH /api/v2/auth/me` 프로필 필드 부분 수정.
    pub fn patch_profile(
        &self,
        user_id: &str,
        input: &PatchProfileInput,
    ) -> Result<UserProfile, ServiceError> {
        if let Some(ref name) = input.display_name {
            if name.trim().is_empty() {
                return Err(ServiceError::Validation(
                    "이름은 비워둘 수 없습니다".to_string(),
                ));
            }
        }
        if let Some(ref theme) = input.theme {
            if !matches!(theme.as_str(), "light" | "dark" | "system") {
                return Err(ServiceError::Validation(
                    "theme은 light, dark, system 중 하나여야 합니다".to_string(),
                ));
            }
        }
        let now = Utc::now().to_rfc3339();
        Ok(self.storage.update_user_profile(user_id, input, &now)?)
    }

    /// `POST /api/v2/auth/password/change` 현재 비밀번호 확인 후 변경 + 타 세션 및 모든 PAT 폐기.
    pub fn change_password(
        &self,
        user_id: &str,
        current_session_id: Option<&str>,
        input: &ChangePasswordInput,
        ip_address: Option<String>,
    ) -> Result<usize, ServiceError> {
        validate_password(&input.new_password)?;
        let Some(record) = self.storage.find_user_by_id(user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        let Some(ref stored_hash) = record.password_hash else {
            return Err(ServiceError::Unauthorized(
                "비밀번호가 설정되지 않은 계정입니다".to_string(),
            ));
        };
        if !verify_argon2id(&input.current_password, stored_hash) {
            return Err(ServiceError::Unauthorized(
                "현재 비밀번호가 올바르지 않습니다".to_string(),
            ));
        }

        let new_hash = hash_argon2id(&input.new_password)?;
        let now = Utc::now().to_rfc3339();
        let revoked = self.storage.update_user_password(
            user_id,
            &new_hash,
            current_session_id,
            &now,
            Precondition::PasswordUnchanged(stored_hash),
        )?;
        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "auth.password_changed",
            &json!({ "otherSessionsRevoked": revoked }),
            ip_address,
        )?;
        Ok(revoked)
    }

    /// `POST /api/v2/auth/recovery-key/rotate` 현재 비밀번호 검증 후 새 1줄 복구 키 발급.
    pub fn rotate_recovery_key(
        &self,
        user_id: &str,
        input: &RotateRecoveryKeyInput,
        ip_address: Option<String>,
    ) -> Result<RotateRecoveryKeyResult, ServiceError> {
        let Some(record) = self.storage.find_user_by_id(user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        let Some(ref stored_hash) = record.password_hash else {
            return Err(ServiceError::Unauthorized(
                "비밀번호가 설정되지 않은 계정입니다".to_string(),
            ));
        };
        if !verify_argon2id(&input.current_password, stored_hash) {
            return Err(ServiceError::Unauthorized(
                "현재 비밀번호가 올바르지 않습니다".to_string(),
            ));
        }

        let recovery_key = generate_recovery_key();
        let norm = normalize_recovery_key(&recovery_key)?;
        let recovery_hash = hash_argon2id(&norm)?;
        let now = Utc::now().to_rfc3339();
        self.storage.update_recovery_key(
            user_id,
            &recovery_hash,
            &now,
            Precondition::PasswordUnchanged(stored_hash),
        )?;
        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "auth.recovery_key_rotated",
            &json!({ "rotatedAt": now }),
            ip_address,
        )?;
        Ok(RotateRecoveryKeyResult {
            recovery_key,
            rotated_at: now,
        })
    }

    /// `GET /api/v2/auth/sessions` 활성 세션 목록 조회.
    pub fn list_sessions(
        &self,
        user_id: &str,
        current_session_id: Option<&str>,
    ) -> Result<Vec<SessionSummary>, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let sessions = self.storage.list_user_sessions(user_id, &now)?;
        Ok(sessions
            .into_iter()
            .map(|s| SessionSummary {
                is_current: current_session_id == Some(s.id.as_str()),
                id: s.id,
                device_label: s.device_label,
                ip_address: s.ip_address,
                created_at: s.created_at,
                expires_at: s.expires_at,
            })
            .collect())
    }

    /// `DELETE /api/v2/auth/sessions/{id}` 본인 세션 폐기.
    pub fn revoke_session(
        &self,
        user_id: &str,
        session_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let revoked = self
            .storage
            .revoke_user_session(user_id, session_id, &now)?;
        if revoked {
            self.write_audit(
                None,
                None,
                Some(user_id.to_string()),
                "auth.session_revoked",
                &json!({ "sessionId": session_id }),
                ip_address,
            )?;
        }
        Ok(revoked)
    }

    /// `POST /api/v2/auth/reauth` T3 고위험 작업용 단기 재인증 토큰(5분 TTL) 발급.
    pub fn create_reauth_token(
        &self,
        user_id: &str,
        input: &ReauthInput,
        ip_address: Option<String>,
    ) -> Result<ReauthResult, ServiceError> {
        let Some(record) = self.storage.find_user_by_id(user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        let Some(ref stored_hash) = record.password_hash else {
            return Err(ServiceError::Unauthorized(
                "비밀번호가 설정되지 않은 계정입니다".to_string(),
            ));
        };
        if !verify_argon2id(&input.password, stored_hash) {
            return Err(ServiceError::Unauthorized(
                "비밀번호가 올바르지 않습니다".to_string(),
            ));
        }

        let secret = load_or_create_jwt_secret(
            &self.config.auth.jwt_secret_env,
            &self.config.auth.jwt_secret_file,
        )?;
        let reauth_token = sign_reauth_jwt(&record.profile, REAUTH_TTL_SECS, &secret)?;
        let expires_at = (Utc::now() + Duration::seconds(REAUTH_TTL_SECS)).to_rfc3339();
        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "auth.reauth_issued",
            &json!({ "expiresAt": expires_at }),
            ip_address,
        )?;
        Ok(ReauthResult {
            reauth_token,
            expires_at,
        })
    }

    /// `POST /api/v2/auth/account/delete-request` X17 계정 삭제 요청(유예 30일 + 단독 소유자 차단).
    pub fn request_account_deletion(
        &self,
        user_id: &str,
        input: &DeleteAccountRequestInput,
        ip_address: Option<String>,
    ) -> Result<DeleteAccountRequestResult, ServiceError> {
        self.verify_t3_reauth(user_id, &input.reauth_token)?;

        let blocking = self.storage.find_sole_owner_workspaces(user_id)?;
        if !blocking.is_empty() {
            return Err(ServiceError::ConflictWithDetails {
                code: "sole_owner_workspace",
                message: "단독 소유 워크스페이스의 소유권을 먼저 이전해야 탈퇴할 수 있습니다"
                    .to_string(),
                details: json!({ "blockingWorkspaceIds": blocking }),
            });
        }

        let now = Utc::now();
        let requested_at = now.to_rfc3339();
        let scheduled_for = (now + Duration::days(30)).to_rfc3339();
        let (sessions_revoked, pats_revoked, shares_paused) = self
            .storage
            .request_account_deletion(user_id, &requested_at, &scheduled_for)?;

        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "account.deletion_requested",
            &json!({
                "deletionScheduledFor": scheduled_for,
                "sessionsRevoked": sessions_revoked,
                "patsRevoked": pats_revoked,
                "sharesPaused": shares_paused,
            }),
            ip_address,
        )?;

        Ok(DeleteAccountRequestResult {
            deletion_requested_at: requested_at,
            deletion_scheduled_for: scheduled_for,
            sessions_revoked,
            pats_revoked,
            shares_paused,
        })
    }

    /// `POST /api/v2/auth/account/delete-cancel` X17 유예 기간 내 삭제 철회.
    ///
    /// 삭제 요청 시 기존 세션이 일괄 폐기되므로 Bearer 인증 또는 `{ email, password }` 재검증을 모두 지원한다.
    pub fn cancel_account_deletion(
        &self,
        authenticated_user_id: Option<&str>,
        input: &CancelAccountDeletionInput,
        ip_address: Option<String>,
    ) -> Result<UserProfile, ServiceError> {
        let target_user_id = if let Some(uid) = authenticated_user_id {
            uid.to_string()
        } else {
            let email = input.email.as_deref().ok_or_else(|| {
                ServiceError::Unauthorized(
                    "인증 토큰 또는 이메일/비밀번호가 필요합니다".to_string(),
                )
            })?;
            let password = input.password.as_deref().ok_or_else(|| {
                ServiceError::Unauthorized("비밀번호를 입력해 주세요".to_string())
            })?;
            let norm_email = normalize_email(email)?;
            let Some(rec) = self.storage.find_user_by_email(&norm_email)? else {
                return Err(ServiceError::Unauthorized(
                    "이메일 또는 비밀번호가 올바르지 않습니다".to_string(),
                ));
            };
            if rec.profile.status != UserStatus::Active {
                return Err(ServiceError::Forbidden(
                    "이미 삭제되었거나 비활성화된 계정입니다".to_string(),
                ));
            }
            let Some(ref pw_hash) = rec.password_hash else {
                return Err(ServiceError::Unauthorized(
                    "비밀번호가 설정되지 않은 계정입니다".to_string(),
                ));
            };
            if !verify_argon2id(password, pw_hash) {
                return Err(ServiceError::Unauthorized(
                    "이메일 또는 비밀번호가 올바르지 않습니다".to_string(),
                ));
            }
            rec.profile.id
        };

        let now = Utc::now().to_rfc3339();
        let profile = self
            .storage
            .cancel_account_deletion(&target_user_id, &now)?;
        self.write_audit(
            None,
            None,
            Some(target_user_id),
            "account.deletion_cancelled",
            &json!({ "cancelledAt": now }),
            ip_address,
        )?;
        Ok(profile)
    }

    /// `GET /api/v2/auth/pats` 본인 PAT 목록 조회 (선택적 `clientType` 필터 지원).
    pub fn list_pats(
        &self,
        user_id: &str,
        client_type: Option<&str>,
    ) -> Result<Vec<PatSummary>, ServiceError> {
        let filter = client_type.map(str::trim).filter(|s| !s.is_empty());
        if let Some(ct) = filter {
            if !matches!(ct, "cli" | "desktop" | "pat") {
                return Err(ServiceError::Validation(format!(
                    "지원되지 않는 clientType 필터입니다: {ct} (허용: cli, desktop, pat)"
                )));
            }
        }
        Ok(self.storage.list_user_pats(user_id, filter)?)
    }

    /// `POST /api/v2/auth/pats` `xp_pat_` 개인 액세스 토큰 발급(원문 1회 반환).
    pub fn create_pat(
        &self,
        actor: &AuthenticatedActor,
        input: &CreatePatInput,
        ip_address: Option<String>,
    ) -> Result<CreatePatResult, ServiceError> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err(ServiceError::Validation(
                "PAT 이름을 입력해 주세요".to_string(),
            ));
        }
        let scopes = input
            .scopes
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| vec!["read".to_string(), "write".to_string()]);
        for scope in &scopes {
            if !matches!(scope.as_str(), "read" | "write" | "admin") {
                return Err(ServiceError::Validation(format!(
                    "지원되지 않는 PAT scope입니다: {scope}"
                )));
            }
        }

        let user_id = actor.user.id.as_str();
        let days = i64::from(input.expires_in_days.unwrap_or(90).clamp(1, 365));
        let now = Utc::now();
        let raw_token = generate_random_token("xp_pat_", 32);
        let record = PatAuthRecord {
            summary: PatSummary {
                id: Uuid::now_v7().to_string(),
                user_id: user_id.to_string(),
                name: name.clone(),
                token_prefix: pat_prefix(&raw_token),
                scopes: scopes.clone(),
                client_type: "pat".to_string(),
                device_name: None,
                last_used_at: None,
                expires_at: Some((now + Duration::days(days)).to_rfc3339()),
                revoked_at: None,
                created_at: now.to_rfc3339(),
            },
            token_hash: sha256_hex(&raw_token),
        };
        let summary = self.storage.create_pat(&record, actor.precondition()?)?;
        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "auth.pat_created",
            &json!({ "patId": summary.id, "name": name, "scopes": scopes }),
            ip_address,
        )?;
        Ok(CreatePatResult {
            pat: summary,
            token: raw_token,
        })
    }

    /// `DELETE /api/v2/auth/pats/{id}` 본인 PAT 폐기.
    pub fn revoke_pat(
        &self,
        user_id: &str,
        pat_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let revoked = self.storage.revoke_user_pat(user_id, pat_id, &now)?;
        if revoked {
            self.write_audit(
                None,
                None,
                Some(user_id.to_string()),
                "auth.pat_revoked",
                &json!({ "patId": pat_id }),
                ip_address,
            )?;
        }
        Ok(revoked)
    }

    /// `POST /api/v2/auth/device/init` 6자리 기기 연결 세션 생성(10분 TTL).
    pub fn device_auth_init(
        &self,
        input: &DeviceInitInput,
    ) -> Result<DeviceInitResult, ServiceError> {
        let client_type = input
            .client_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("desktop");
        if !matches!(client_type, "cli" | "desktop") {
            return Err(ServiceError::Validation(format!(
                "지원되지 않는 기기 clientType입니다: {client_type} (허용: cli, desktop)"
            )));
        }

        let requested_scopes = match input.requested_scopes.as_ref() {
            Some(scopes) if !scopes.is_empty() => {
                let mut dedup = Vec::with_capacity(scopes.len());
                for scope in scopes {
                    let s = scope.trim();
                    if !matches!(s, "read" | "write" | "admin") {
                        return Err(ServiceError::Validation(format!(
                            "지원되지 않는 requestedScopes 항목입니다: {s}"
                        )));
                    }
                    if !dedup.iter().any(|existing: &String| existing == s) {
                        dedup.push(s.to_string());
                    }
                }
                dedup
            }
            _ => vec!["read".to_string(), "write".to_string()],
        };

        let default_device_name = if client_type == "cli" {
            "XPlanFlow CLI"
        } else {
            "XPlanFlow Desktop"
        };
        let device_name = input
            .device_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_device_name)
            .to_string();
        let device_id = Uuid::now_v7().to_string();
        let connect_token = generate_random_token("xp_dc_", 24);
        let numeric_code = generate_six_digit_code();
        let now = Utc::now();
        let expires_at = (now + Duration::minutes(DEVICE_CODE_TTL_MINS)).to_rfc3339();

        self.storage.create_device_auth(&DeviceAuthRow {
            id: device_id.clone(),
            device_name,
            client_type: client_type.to_string(),
            requested_scopes: requested_scopes.clone(),
            connect_token_hash: sha256_hex(&connect_token),
            numeric_code_hash: Some(sha256_hex(&numeric_code)),
            failed_attempts: 0,
            status: "pending".to_string(),
            approved_user_id: None,
            issued_pat_id: None,
            expires_at: expires_at.clone(),
            created_at: now.to_rfc3339(),
        })?;

        let verify_path = if requested_scopes.iter().any(|s| s == "admin") {
            format!(
                "/connect?t={connect_token}&client={client_type}&scope={}",
                requested_scopes.join(",")
            )
        } else {
            format!("/connect?t={connect_token}&client={client_type}")
        };
        Ok(DeviceInitResult {
            device_id,
            verify_url: verify_path.clone(),
            verify_path,
            client_type: client_type.to_string(),
            requested_scopes,
            connect_token,
            numeric_code,
            expires_at,
        })
    }

    fn resolve_pending_device_auth_for_approve(
        &self,
        input: &DeviceApproveInput,
        code_hash: &str,
        now_str: &str,
    ) -> Result<DeviceAuthRow, ServiceError> {
        if let Some(ref raw_ct) = input.connect_token {
            let ct_hash = sha256_hex(raw_ct.trim());
            let Some(found) = self.storage.find_device_auth_by_connect_hash(&ct_hash)? else {
                return Err(ServiceError::Unauthorized(
                    "유효하지 않은 기기 연결 요청입니다".to_string(),
                ));
            };
            if found.status == "locked" {
                return Err(ServiceError::Forbidden(
                    "실패 횟수 초과로 잠긴 기기 연결 요청입니다".to_string(),
                ));
            }
            if found.status != "pending" {
                return Err(ServiceError::Unauthorized(
                    "이미 처리되었거나 만료된 기기 연결 요청입니다".to_string(),
                ));
            }
            if found.expires_at.as_str() <= now_str {
                self.storage.mark_device_auth_status(&found.id, "expired")?;
                return Err(ServiceError::Unauthorized(
                    "만료된 기기 연결 코드입니다".to_string(),
                ));
            }
            if found.numeric_code_hash.as_deref() != Some(code_hash) {
                let locked = self
                    .storage
                    .record_device_auth_failed_attempt(Some(&found.id), now_str)?;
                if locked {
                    return Err(ServiceError::Forbidden(
                        "6자리 코드 입력 5회 실패로 연결 요청이 잠겼습니다".to_string(),
                    ));
                }
                return Err(ServiceError::Unauthorized(
                    "기기 연결 코드가 일치하지 않습니다".to_string(),
                ));
            }
            Ok(found)
        } else {
            let Some(found) = self
                .storage
                .find_pending_device_auth_by_code_hash(code_hash)?
            else {
                let _ = self
                    .storage
                    .record_device_auth_failed_attempt(None, now_str);
                return Err(ServiceError::Unauthorized(
                    "유효하지 않거나 만료된 6자리 연결 코드입니다".to_string(),
                ));
            };
            if found.expires_at.as_str() <= now_str {
                self.storage.mark_device_auth_status(&found.id, "expired")?;
                return Err(ServiceError::Unauthorized(
                    "만료된 기기 연결 코드입니다".to_string(),
                ));
            }
            Ok(found)
        }
    }

    /// `POST /api/v2/auth/device/approve` 인증된 웹 사용자가 6자리 코드로 기기 연결 승인.
    ///
    /// 승인자가 PAT로 인증했다면 그 범위가 요청 범위를 모두 포함해야 한다.
    pub fn device_auth_approve(
        &self,
        actor: &AuthenticatedActor,
        input: &DeviceApproveInput,
        ip_address: Option<String>,
    ) -> Result<DeviceApproveResult, ServiceError> {
        let user_id = actor.user.id.as_str();
        let digits: String = input
            .numeric_code
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        if digits.len() != 6 {
            return Err(ServiceError::Validation(
                "6자리 숫자 연결 코드를 입력해 주세요".to_string(),
            ));
        }

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let code_hash = sha256_hex(&digits);
        let row = self.resolve_pending_device_auth_for_approve(input, &code_hash, &now_str)?;

        let raw_pat = generate_random_token("xp_pat_", 32);
        let pat_scopes = if row.requested_scopes.is_empty() {
            vec!["read".to_string(), "write".to_string()]
        } else {
            row.requested_scopes.clone()
        };
        if !pat_scopes
            .iter()
            .all(|scope| pat_scopes_allow(actor.pat_scopes.as_deref(), scope))
        {
            return Err(ServiceError::Forbidden(
                "승인에 사용한 PAT 토큰 권한보다 넓은 범위는 승인할 수 없습니다".to_string(),
            ));
        }
        let pat_name = if row.client_type == "cli" {
            format!("CLI: {}", row.device_name)
        } else {
            format!("Device: {}", row.device_name)
        };
        let pat_record = PatAuthRecord {
            summary: PatSummary {
                id: Uuid::now_v7().to_string(),
                user_id: user_id.to_string(),
                name: pat_name,
                token_prefix: pat_prefix(&raw_pat),
                scopes: pat_scopes.clone(),
                client_type: row.client_type.clone(),
                device_name: Some(row.device_name.clone()),
                last_used_at: None,
                expires_at: Some((now + Duration::days(90)).to_rfc3339()),
                revoked_at: None,
                created_at: now_str.clone(),
            },
            token_hash: sha256_hex(&raw_pat),
        };

        let approved = self.storage.approve_device_auth_with_pat(
            &row.id,
            user_id,
            &pat_record,
            &now_str,
            actor.precondition()?,
        )?;
        // 평문 PAT는 SQLite에 절대 저장하지 않고 인메모리 1회 전달 맵에만 적재
        self.stash_device_pat(&approved.id, raw_pat);

        self.write_audit(
            None,
            None,
            Some(user_id.to_string()),
            "auth.device_approved",
            &json!({
                "deviceId": approved.id,
                "deviceName": approved.device_name,
                "clientType": approved.client_type,
                "scopes": pat_scopes,
                "patId": pat_record.summary.id
            }),
            ip_address,
        )?;

        Ok(DeviceApproveResult {
            approved: true,
            device_id: approved.id,
            device_name: approved.device_name,
            client_type: approved.client_type,
            requested_scopes: pat_scopes.clone(),
            scopes: pat_scopes,
            status: approved.status,
            expires_at: approved.expires_at,
        })
    }

    /// `POST /api/v2/auth/device/poll` 기기 폴링(승인 시 `patToken` 단 1회 원자적 전달).
    pub fn device_auth_poll(
        &self,
        input: &DevicePollInput,
    ) -> Result<DevicePollResult, ServiceError> {
        let ct_hash = sha256_hex(input.connect_token.trim());
        let Some(row) = self.storage.find_device_auth_by_connect_hash(&ct_hash)? else {
            return Err(ServiceError::Unauthorized(
                "유효하지 않은 기기 연결 토큰입니다".to_string(),
            ));
        };
        let now = Utc::now().to_rfc3339();
        match row.status.as_str() {
            "pending" => {
                if row.expires_at <= now {
                    self.storage.mark_device_auth_status(&row.id, "expired")?;
                    Ok(DevicePollResult {
                        status: "expired".to_string(),
                        pat_token: None,
                        pat_id: None,
                        client_type: None,
                        device_name: None,
                        scopes: None,
                        user: None,
                    })
                } else {
                    Ok(DevicePollResult {
                        status: "pending".to_string(),
                        pat_token: None,
                        pat_id: None,
                        client_type: None,
                        device_name: None,
                        scopes: None,
                        user: None,
                    })
                }
            }
            "approved" => {
                let pat_token = self.take_device_pat(&row.id);
                self.storage.mark_device_auth_status(&row.id, "consumed")?;
                let user = if let Some(ref uid) = row.approved_user_id {
                    self.storage.find_user_by_id(uid)?.map(|r| r.profile)
                } else {
                    None
                };
                Ok(DevicePollResult {
                    status: "approved".to_string(),
                    pat_token,
                    pat_id: row.issued_pat_id,
                    client_type: Some(row.client_type),
                    device_name: Some(row.device_name),
                    scopes: Some(row.requested_scopes),
                    user,
                })
            }
            "consumed" => {
                let user = if let Some(ref uid) = row.approved_user_id {
                    self.storage.find_user_by_id(uid)?.map(|r| r.profile)
                } else {
                    None
                };
                Ok(DevicePollResult {
                    status: "approved".to_string(),
                    pat_token: None,
                    pat_id: row.issued_pat_id,
                    client_type: Some(row.client_type),
                    device_name: Some(row.device_name),
                    scopes: Some(row.requested_scopes),
                    user,
                })
            }
            "expired" => Ok(DevicePollResult {
                status: "expired".to_string(),
                pat_token: None,
                pat_id: None,
                client_type: None,
                device_name: None,
                scopes: None,
                user: None,
            }),
            _ => Ok(DevicePollResult {
                status: "denied".to_string(),
                pat_token: None,
                pat_id: None,
                client_type: None,
                device_name: None,
                scopes: None,
                user: None,
            }),
        }
    }

    // =========================================================================
    // Group 02: Direct Invites
    // =========================================================================

    /// `POST /api/v2/workspaces/{ws_id}/invites` 직접 초대 일괄 생성(최대 50건).
    pub fn create_invites_batch(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &CreateInvitesInput,
        ip_address: Option<String>,
    ) -> Result<Vec<CreatedInviteResult>, ServiceError> {
        let actor_role = self.require_workspace_admin(workspace_id, actor_user_id)?;
        if input.invites.is_empty() || input.invites.len() > MAX_BATCH_INVITES {
            return Err(ServiceError::Validation(format!(
                "초대는 1건 이상 최대 {MAX_BATCH_INVITES}건까지 일괄 발송할 수 있습니다"
            )));
        }

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let mut to_insert = Vec::with_capacity(input.invites.len());
        let mut plain_tokens = Vec::with_capacity(input.invites.len());

        for item in &input.invites {
            let email = normalize_new_email(&item.email)?;
            let member_type = item.member_type.as_deref().unwrap_or("member");
            if !matches!(member_type, "member" | "guest") {
                return Err(ServiceError::Validation(format!(
                    "잘못된 memberType입니다: {member_type}"
                )));
            }
            if item.plan_id.is_some() {
                let pr = PlanRole::parse(&item.role)
                    .map_err(|e| ServiceError::Validation(e.to_string()))?;
                if pr == PlanRole::Owner && actor_role != WorkspaceRole::Owner {
                    return Err(ServiceError::Forbidden(
                        "워크스페이스 소유자만 owner 역할 초대를 발송할 수 있습니다".to_string(),
                    ));
                }
            } else {
                let wr = WorkspaceRole::parse(&item.role)
                    .map_err(|e| ServiceError::Validation(e.to_string()))?;
                if wr == WorkspaceRole::Owner && actor_role != WorkspaceRole::Owner {
                    return Err(ServiceError::Forbidden(
                        "워크스페이스 소유자만 owner 역할 초대를 발송할 수 있습니다".to_string(),
                    ));
                }
            }

            let days = i64::from(item.expires_in_days.unwrap_or(7).clamp(1, 30));
            let raw_token = generate_random_token("xp_inv_", 24);
            let hash = sha256_hex(&raw_token);
            let summary = PlanInviteSummary {
                id: Uuid::now_v7().to_string(),
                workspace_id: workspace_id.to_string(),
                plan_id: item.plan_id.clone(),
                channel: "direct".to_string(),
                email: Some(email),
                member_type: member_type.to_string(),
                role: item.role.clone(),
                cap_cost_view: item.cap_cost_view,
                cap_share_create: item.cap_share_create,
                cap_export: item.cap_export,
                cap_baseline_manage: item.cap_baseline_manage,
                status: "pending".to_string(),
                invited_by: Some(actor_user_id.to_string()),
                accepted_by: None,
                accepted_at: None,
                expires_at: (now + Duration::days(days)).to_rfc3339(),
                created_at: now_str.clone(),
                updated_at: now_str.clone(),
            };
            plain_tokens.push(raw_token);
            to_insert.push((summary, hash));
        }

        let created = self
            .storage
            .create_invites_batch(workspace_id, &to_insert)?;
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "invite.created",
            &json!({ "count": created.len() }),
            ip_address,
        )?;

        Ok(created
            .into_iter()
            .zip(plain_tokens)
            .map(|(invite, token)| CreatedInviteResult { invite, token })
            .collect())
    }

    /// `GET /api/v2/workspaces/{ws_id}/invites` 워크스페이스 초대 목록 조회.
    pub fn list_workspace_invites(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        plan_id: Option<&str>,
        status: Option<&str>,
    ) -> Result<Vec<PlanInviteSummary>, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .list_workspace_invites(workspace_id, plan_id, status)?)
    }

    /// `PATCH /api/v2/invites/{id}` 대기 중 초대 역할·권한 플래그 수정.
    pub fn patch_invite(
        &self,
        actor_user_id: &str,
        invite_id: &str,
        input: &PatchInviteInput,
        ip_address: Option<String>,
    ) -> Result<PlanInviteSummary, ServiceError> {
        let Some(existing) = self.storage.get_invite_by_id(invite_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "invite:{invite_id}"
            ))));
        };
        let actor_role = self.require_workspace_admin(&existing.workspace_id, actor_user_id)?;
        if let Some(ref role) = input.role {
            if role == "owner" && actor_role != WorkspaceRole::Owner {
                return Err(ServiceError::Forbidden(
                    "owner 역할은 워크스페이스 소유자만 지정할 수 있습니다".to_string(),
                ));
            }
            if existing.plan_id.is_some() {
                PlanRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            } else {
                WorkspaceRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            }
        }
        if let Some(ref mt) = input.member_type {
            if !matches!(mt.as_str(), "member" | "guest") {
                return Err(ServiceError::Validation(format!(
                    "잘못된 memberType입니다: {mt}"
                )));
            }
        }

        let now = Utc::now().to_rfc3339();
        let Some(updated) = self.storage.patch_pending_invite(invite_id, input, &now)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "invite:{invite_id}"
            ))));
        };
        self.write_audit(
            Some(updated.workspace_id.clone()),
            updated.plan_id.clone(),
            Some(actor_user_id.to_string()),
            "invite.updated",
            &json!({ "inviteId": invite_id, "role": updated.role }),
            ip_address,
        )?;
        Ok(updated)
    }

    /// `POST /api/v2/invites/{id}/resend` 초대 토큰 회전 및 만료일 연장.
    pub fn resend_invite(
        &self,
        actor_user_id: &str,
        invite_id: &str,
        ip_address: Option<String>,
    ) -> Result<CreatedInviteResult, ServiceError> {
        let Some(existing) = self.storage.get_invite_by_id(invite_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "invite:{invite_id}"
            ))));
        };
        self.require_workspace_admin(&existing.workspace_id, actor_user_id)?;

        let now = Utc::now();
        let raw_token = generate_random_token("xp_inv_", 24);
        let new_hash = sha256_hex(&raw_token);
        let new_expires_at = (now + Duration::days(7)).to_rfc3339();
        let Some(invite) =
            self.storage
                .resend_invite(invite_id, &new_hash, &new_expires_at, &now.to_rfc3339())?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "invite:{invite_id}"
            ))));
        };
        self.write_audit(
            Some(invite.workspace_id.clone()),
            invite.plan_id.clone(),
            Some(actor_user_id.to_string()),
            "invite.resent",
            &json!({ "inviteId": invite_id }),
            ip_address,
        )?;
        Ok(CreatedInviteResult {
            invite,
            token: raw_token,
        })
    }

    /// `DELETE /api/v2/invites/{id}` 초대 철회.
    pub fn revoke_invite(
        &self,
        actor_user_id: &str,
        invite_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let Some(existing) = self.storage.get_invite_by_id(invite_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "invite:{invite_id}"
            ))));
        };
        self.require_workspace_admin(&existing.workspace_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let revoked = self.storage.revoke_invite(invite_id, &now)?;
        if revoked {
            self.write_audit(
                Some(existing.workspace_id),
                existing.plan_id,
                Some(actor_user_id.to_string()),
                "invite.revoked",
                &json!({ "inviteId": invite_id }),
                ip_address,
            )?;
        }
        Ok(revoked)
    }

    /// `GET /api/v2/invites/token/{token}` 비인증 안전 초대 미리보기.
    pub fn preview_invite_token(
        &self,
        raw_token: &str,
    ) -> Result<InviteTokenPreview, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let Some((inv, workspace_name, plan_name, inviter_name)) =
            self.storage.preview_invite_by_token_hash(&hash)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(
                "유효하지 않은 초대 토큰입니다".to_string(),
            )));
        };
        let now = Utc::now().to_rfc3339();
        let status = if inv.status == "pending" && inv.expires_at <= now {
            "expired".to_string()
        } else {
            inv.status
        };
        Ok(InviteTokenPreview {
            workspace_name,
            plan_name,
            inviter_name,
            role: inv.role,
            member_type: inv.member_type,
            status,
            expires_at: inv.expires_at,
        })
    }

    /// `POST /api/v2/invites/token/{token}/accept` 기존 로그인 사용자의 초대 수락(Upgrade-Only + 리소스 자동연결).
    pub fn accept_invite_token(
        &self,
        actor_user_id: &str,
        raw_token: &str,
        ip_address: Option<String>,
    ) -> Result<AcceptInviteResult, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let Some((inv, _, _, _)) = self.storage.preview_invite_by_token_hash(&hash)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(
                "유효하지 않은 초대 토큰입니다".to_string(),
            )));
        };
        let now = Utc::now().to_rfc3339();
        if inv.status != "pending" || inv.expires_at <= now {
            return Err(ServiceError::Forbidden(
                "만료되었거나 이미 처리된 초대입니다".to_string(),
            ));
        }

        let Some(user) = self.storage.find_user_by_id(actor_user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        if let Some(ref target_email) = inv.email {
            if !target_email.eq_ignore_ascii_case(&user.profile.email) {
                return Err(ServiceError::Forbidden(
                    "초대받은 이메일 주소와 로그인 계정이 일치하지 않습니다".to_string(),
                ));
            }
        }

        let ws_member_id = Uuid::now_v7().to_string();
        let plan_member_id = inv.plan_id.as_ref().map(|_| Uuid::now_v7().to_string());
        let result = self.storage.accept_invite_for_existing_user(
            &inv.id,
            actor_user_id,
            &user.profile.email,
            &ws_member_id,
            plan_member_id.as_deref(),
            &now,
        )?;
        self.write_audit(
            Some(result.workspace_id.clone()),
            result.plan_id.clone(),
            Some(actor_user_id.to_string()),
            "invite.accepted",
            &json!({
                "inviteId": inv.id,
                "workspaceRole": result.workspace_role,
                "planRole": result.plan_role,
                "linkedResourceCount": result.linked_resource_count
            }),
            ip_address,
        )?;
        Ok(result)
    }

    /// `POST /api/v2/invites/token/{token}/decline` 초대 거절.
    pub fn decline_invite_token(
        &self,
        actor_user_id: Option<&str>,
        raw_token: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let now = Utc::now().to_rfc3339();
        let Some(declined) = self.storage.decline_invite_by_token_hash(&hash, &now)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(
                "유효하지 않은 초대 토큰입니다".to_string(),
            )));
        };
        self.write_audit(
            Some(declined.workspace_id),
            declined.plan_id,
            actor_user_id.map(str::to_string),
            "invite.declined",
            &json!({ "inviteId": declined.id }),
            ip_address,
        )?;
        Ok(true)
    }

    // =========================================================================
    // Group 02: Public Workspace Invite Links & Access Requests
    // =========================================================================

    /// `GET /api/v2/workspaces/{ws_id}/invite-link` 활성 공용 초대 링크 조회.
    pub fn get_workspace_invite_link(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Option<WorkspaceInviteLinkRecord>, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .get_active_workspace_invite_link(workspace_id)?)
    }

    /// `PUT /api/v2/workspaces/{ws_id}/invite-link` 공용 초대 링크 활성화·수정·비활성화.
    pub fn upsert_workspace_invite_link(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &UpsertInviteLinkInput,
        ip_address: Option<String>,
    ) -> Result<WorkspaceInviteLinkResponse, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        if let Some(ref role) = input.default_role {
            let parsed =
                WorkspaceRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            if parsed == WorkspaceRole::Owner {
                return Err(ServiceError::Validation(
                    "공용 링크 기본 역할은 owner일 수 없습니다".to_string(),
                ));
            }
        }

        let raw_token = generate_random_token("xp_wlink_", 24);
        let hash = sha256_hex(&raw_token);
        let hint = token_hint(&raw_token);
        let new_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let (link, newly_created) = self.storage.upsert_workspace_invite_link(
            workspace_id,
            actor_user_id,
            &new_id,
            &hash,
            &hint,
            input,
            &now,
        )?;
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "invite_link.updated",
            &json!({ "enabled": input.enabled, "newlyCreated": newly_created }),
            ip_address,
        )?;
        Ok(WorkspaceInviteLinkResponse {
            link,
            token: if newly_created { Some(raw_token) } else { None },
        })
    }

    /// `POST /api/v2/workspaces/{ws_id}/invite-link/rotate` 공용 링크 토큰 즉시 회전(기존 토큰 무효화).
    pub fn rotate_workspace_invite_link(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        ip_address: Option<String>,
    ) -> Result<WorkspaceInviteLinkResponse, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        let raw_token = generate_random_token("xp_wlink_", 24);
        let hash = sha256_hex(&raw_token);
        let hint = token_hint(&raw_token);
        let new_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let link = self.storage.rotate_workspace_invite_link(
            workspace_id,
            actor_user_id,
            &new_id,
            &hash,
            &hint,
            &now,
        )?;
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "invite_link.rotated",
            &json!({ "linkId": link.id }),
            ip_address,
        )?;
        Ok(WorkspaceInviteLinkResponse {
            link: Some(link),
            token: Some(raw_token),
        })
    }

    /// `GET /api/v2/invite-links/{token}` 공용 초대 링크 안전 미리보기.
    pub fn preview_invite_link(&self, raw_token: &str) -> Result<InviteLinkPreview, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let Some((link, workspace_name)) =
            self.storage.preview_workspace_invite_link_by_hash(&hash)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(
                "유효하지 않은 공용 초대 링크입니다".to_string(),
            )));
        };
        let now = Utc::now().to_rfc3339();
        let active = link.revoked_at.is_none()
            && link
                .expires_at
                .as_deref()
                .is_none_or(|exp| exp > now.as_str())
            && link.max_uses.is_none_or(|max| link.use_count < max);
        Ok(InviteLinkPreview {
            workspace_id: link.workspace_id,
            workspace_name,
            default_role: link.default_role,
            require_approval: link.require_approval,
            active,
        })
    }

    /// `POST /api/v2/invite-links/{token}/request` 공용 링크 기반 가입/접근 요청(3일 쿨다운·차단 목록 검증).
    pub fn submit_access_request(
        &self,
        actor_user_id: &str,
        raw_token: &str,
        input: &CreateAccessRequestInput,
        ip_address: Option<String>,
    ) -> Result<AccessRequestRecord, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let Some((link, _)) = self.storage.preview_workspace_invite_link_by_hash(&hash)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(
                "유효하지 않은 공용 초대 링크입니다".to_string(),
            )));
        };
        let now = Utc::now().to_rfc3339();
        if link.revoked_at.is_some()
            || link
                .expires_at
                .as_deref()
                .is_some_and(|exp| exp <= now.as_str())
            || link.max_uses.is_some_and(|max| link.use_count >= max)
        {
            return Err(ServiceError::Forbidden(
                "비활성화되었거나 만료된 공용 초대 링크입니다".to_string(),
            ));
        }

        let Some(user) = self.storage.find_user_by_id(actor_user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        let domain = email_domain(&user.profile.email);
        if !link.allowed_domains.is_empty()
            && !link
                .allowed_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&domain))
        {
            return Err(ServiceError::Forbidden(
                "허용된 이메일 도메인에 해당하지 않습니다".to_string(),
            ));
        }

        if let Some(reason) = self.storage.check_access_request_guard(
            &link.workspace_id,
            actor_user_id,
            &user.profile.email,
            &domain,
            &now,
        )? {
            return Err(match reason {
                "blocked" => ServiceError::Forbidden(
                    "이 워크스페이스 접근 요청이 차단되어 있습니다".to_string(),
                ),
                _ => ServiceError::Forbidden(
                    "거절 후 3일 쿨다운 기간 중에는 재요청할 수 없습니다".to_string(),
                ),
            });
        }

        let req_id = Uuid::now_v7().to_string();
        let ws_member_id = Uuid::now_v7().to_string();
        let rec = self.storage.submit_access_request(
            &link,
            &req_id,
            &ws_member_id,
            actor_user_id,
            &user.profile.email,
            &domain,
            input.message.as_deref(),
            &now,
        )?;
        self.write_audit(
            Some(link.workspace_id),
            None,
            Some(actor_user_id.to_string()),
            "access_request.submitted",
            &json!({ "requestId": rec.id, "status": rec.status }),
            ip_address,
        )?;
        Ok(rec)
    }

    /// `GET /api/v2/workspaces/{ws_id}/access-requests` 접근 요청 목록 조회.
    pub fn list_access_requests(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<AccessRequestRecord>, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self.storage.list_workspace_access_requests(workspace_id)?)
    }

    /// `POST /api/v2/workspaces/{ws_id}/access-requests/{id}/approve` 접근 요청 승인.
    pub fn approve_access_request(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        request_id: &str,
        input: &ApproveAccessRequestInput,
        ip_address: Option<String>,
    ) -> Result<AccessRequestRecord, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        if let Some(ref role) = input.role {
            let parsed =
                WorkspaceRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            if parsed == WorkspaceRole::Owner {
                return Err(ServiceError::Forbidden(
                    "접근 요청 승인으로 owner 역할을 부여할 수 없습니다".to_string(),
                ));
            }
        }
        let ws_member_id = Uuid::now_v7().to_string();
        let now = Utc::now().to_rfc3339();
        let Some(rec) = self.storage.approve_access_request(
            workspace_id,
            request_id,
            actor_user_id,
            &ws_member_id,
            input.role.as_deref(),
            &now,
        )?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "access_request:{request_id}"
            ))));
        };
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "access_request.approved",
            &json!({ "requestId": request_id, "assignedRole": rec.assigned_role }),
            ip_address,
        )?;
        Ok(rec)
    }

    /// `POST /api/v2/workspaces/{ws_id}/access-requests/{id}/reject` 접근 요청 거절(3일 쿨다운 또는 차단).
    pub fn reject_access_request(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        request_id: &str,
        input: &RejectAccessRequestInput,
        ip_address: Option<String>,
    ) -> Result<AccessRequestRecord, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        if let Some(ref scope) = input.block_scope {
            if !matches!(scope.as_str(), "email" | "domain" | "user") {
                return Err(ServiceError::Validation(format!(
                    "잘못된 blockScope입니다: {scope}"
                )));
            }
        }
        let now = Utc::now();
        let cooldown_until = (!input.block)
            .then(|| (now + Duration::days(ACCESS_REQUEST_COOLDOWN_DAYS)).to_rfc3339());
        let Some(rec) = self.storage.reject_access_request(
            workspace_id,
            request_id,
            actor_user_id,
            input,
            cooldown_until.as_deref(),
            &now.to_rfc3339(),
        )?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "access_request:{request_id}"
            ))));
        };
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "access_request.rejected",
            &json!({
                "requestId": request_id,
                "blocked": input.block,
                "cooldownUntil": rec.cooldown_until
            }),
            ip_address,
        )?;
        Ok(rec)
    }

    // =========================================================================
    // Group 02: External Shares & Public Viewer (`/s/:token`)
    // =========================================================================

    fn authorize_share_management(
        &self,
        actor_user_id: &str,
        share: &PlanShareRecord,
    ) -> Result<(), ServiceError> {
        if self
            .require_workspace_admin(&share.workspace_id, actor_user_id)
            .is_ok()
        {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        if let Some(ctx) = self
            .storage
            .get_plan_access_context(&share.plan_id, actor_user_id)?
        {
            if ctx.can_create_share(&now) {
                return Ok(());
            }
        }
        Err(ServiceError::Forbidden(
            "외부 공유 링크 관리 권한이 없습니다".to_string(),
        ))
    }

    /// `GET /api/v2/plans/{plan_id}/shares` 플랜 외부 공유 목록.
    pub fn list_plan_shares(
        &self,
        actor_user_id: &str,
        plan_id: &str,
    ) -> Result<Vec<PlanShareRecord>, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        if !ctx.can_create_share(&now) {
            return Err(ServiceError::Forbidden(
                "외부 공유 조회 권한(`cap_share_create`)이 필요합니다".to_string(),
            ));
        }
        Ok(self.storage.list_plan_shares(plan_id)?)
    }

    /// `GET /api/v2/workspaces/{ws_id}/shares` 워크스페이스 전체 외부 공유 목록.
    pub fn list_workspace_shares(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<PlanShareRecord>, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self.storage.list_workspace_shares(workspace_id)?)
    }

    /// `POST /api/v2/plans/{plan_id}/shares` 외부 공유 생성(S4 원가·예산 완전 제거 Read Model).
    pub fn create_plan_share(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        input: &CreatePlanShareInput,
        ip_address: Option<String>,
    ) -> Result<CreatePlanShareResult, ServiceError> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        if !ctx.can_create_share(&now) {
            return Err(ServiceError::Forbidden(
                "외부 공유 생성 권한(`cap_share_create`)이 필요합니다".to_string(),
            ));
        }
        let Some(workspace_id) = self.storage.get_plan_workspace_id(plan_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "plan:{plan_id}"
            ))));
        };

        let (mode, access_mode, password_hash) = validate_share_creation_input(input)?;
        let expires_at = input
            .expires_at
            .as_deref()
            .map(normalize_share_expires_at)
            .transpose()?;

        let mut read_model = if mode == "snapshot" {
            self.storage
                .build_plan_share_read_model(plan_id)?
                .ok_or_else(|| {
                    ServiceError::Storage(StorageError::NotFound(format!("plan:{plan_id}")))
                })?
        } else {
            json!({})
        };
        redact_s4_financial_json(&mut read_model);

        let permissions = if let Some(ref perms) = input.permissions {
            perms.clone()
        } else if let Some(ref screens) = input.screens {
            json!({ "screens": screens })
        } else {
            json!({ "screens": ["overview", "schedule"] })
        };

        let share_token = generate_random_token("xp_shr_", 24);
        let share_id = Uuid::now_v7().to_string();
        let internal = PlanShareInternal {
            record: PlanShareRecord {
                id: share_id.clone(),
                workspace_id: workspace_id.clone(),
                plan_id: plan_id.to_string(),
                mode: mode.to_string(),
                access_mode: access_mode.to_string(),
                token_hint: token_hint(&share_token),
                has_password: password_hash.is_some(),
                label: input.label.trim().to_string(),
                permissions,
                include_ws_shortcut: input.include_ws_shortcut,
                max_views: input.max_views,
                view_count: 0,
                expires_at,
                paused_at: None,
                revoked_at: None,
                created_by: Some(actor_user_id.to_string()),
                created_at: now.clone(),
                updated_at: now,
            },
            token_hash: sha256_hex(&share_token),
            password_hash,
            read_model,
            plan_lifecycle: "active".to_string(),
        };

        let record = self.storage.create_plan_share(&internal)?;
        self.write_audit(
            Some(workspace_id),
            Some(plan_id.to_string()),
            Some(actor_user_id.to_string()),
            "share.created",
            &json!({ "shareId": share_id, "mode": mode, "accessMode": access_mode }),
            ip_address,
        )?;
        Ok(CreatePlanShareResult {
            share: record,
            token: share_token.clone(),
            share_token,
        })
    }

    /// `PATCH /api/v2/shares/{id}` 공유 수정(일시중지/재개/만료/라벨/X20 소유권 이전).
    pub fn patch_plan_share(
        &self,
        actor_user_id: &str,
        share_id: &str,
        input: &PatchPlanShareInput,
        ip_address: Option<String>,
    ) -> Result<PlanShareRecord, ServiceError> {
        let Some(existing) = self.storage.get_plan_share_by_id(share_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "share:{share_id}"
            ))));
        };
        self.authorize_share_management(actor_user_id, &existing)?;

        // X20: 공유 소유권 이전 대상은 해당 워크스페이스 활성 멤버여야 함
        if let Some(ref new_owner) = input.owner_user_id {
            if self
                .storage
                .get_workspace_member_role_and_type(&existing.workspace_id, new_owner)?
                .is_none()
            {
                return Err(ServiceError::Validation(
                    "공유 소유권 이전 대상이 활성 워크스페이스 멤버가 아닙니다".to_string(),
                ));
            }
        }

        let normalized;
        let input = if let Some(Some(raw)) = input.expires_at.as_ref() {
            normalized = PatchPlanShareInput {
                expires_at: Some(Some(normalize_share_expires_at(raw)?)),
                ..input.clone()
            };
            &normalized
        } else {
            input
        };

        let now = Utc::now().to_rfc3339();
        let Some(updated) = self.storage.patch_plan_share(share_id, input, &now)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "share:{share_id}"
            ))));
        };
        self.write_audit(
            Some(updated.workspace_id.clone()),
            Some(updated.plan_id.clone()),
            Some(actor_user_id.to_string()),
            "share.updated",
            &json!({
                "shareId": share_id,
                "paused": updated.paused_at.is_some(),
                "ownerUserId": updated.created_by
            }),
            ip_address,
        )?;
        Ok(updated)
    }

    /// `POST /api/v2/shares/{id}/rotate` 외부 공유 토큰 회전(이전 토큰 즉시 무효화).
    pub fn rotate_plan_share(
        &self,
        actor_user_id: &str,
        share_id: &str,
        ip_address: Option<String>,
    ) -> Result<RotatePlanShareResult, ServiceError> {
        let Some(existing) = self.storage.get_plan_share_by_id(share_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "share:{share_id}"
            ))));
        };
        self.authorize_share_management(actor_user_id, &existing)?;

        let new_token = generate_random_token("xp_shr_", 24);
        let new_hash = sha256_hex(&new_token);
        let new_hint = token_hint(&new_token);
        let now = Utc::now().to_rfc3339();
        let Some(updated) = self
            .storage
            .rotate_plan_share(share_id, &new_hash, &new_hint, &now)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "share:{share_id}"
            ))));
        };
        self.write_audit(
            Some(updated.workspace_id.clone()),
            Some(updated.plan_id.clone()),
            Some(actor_user_id.to_string()),
            "share.rotated",
            &json!({ "shareId": share_id }),
            ip_address,
        )?;
        Ok(RotatePlanShareResult {
            share: updated,
            token: new_token.clone(),
            share_token: new_token,
        })
    }

    /// `DELETE /api/v2/shares/{id}` 외부 공유 철회.
    pub fn revoke_plan_share(
        &self,
        actor_user_id: &str,
        share_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let Some(existing) = self.storage.get_plan_share_by_id(share_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "share:{share_id}"
            ))));
        };
        self.authorize_share_management(actor_user_id, &existing)?;
        let now = Utc::now().to_rfc3339();
        let revoked = self.storage.revoke_plan_share(share_id, &now)?;
        if revoked {
            self.write_audit(
                Some(existing.workspace_id),
                Some(existing.plan_id),
                Some(actor_user_id.to_string()),
                "share.revoked",
                &json!({ "shareId": share_id }),
                ip_address,
            )?;
        }
        Ok(revoked)
    }

    /// `POST /api/v2/workspaces/{ws_id}/shares/bulk-pause` X12 워크스페이스 전체 외부 공유 일괄 중지.
    pub fn bulk_pause_workspace_shares(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        ip_address: Option<String>,
    ) -> Result<BulkPauseSharesResult, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        let now = Utc::now().to_rfc3339();
        let paused_count = self
            .storage
            .bulk_pause_workspace_shares(workspace_id, &now)?;
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "share.bulk_paused",
            &json!({ "pausedCount": paused_count }),
            ip_address,
        )?;
        Ok(BulkPauseSharesResult { paused_count })
    }

    fn verify_public_share_gates(
        &self,
        share: &PlanShareInternal,
        input: &PublicShareOpenInput,
        viewer_user_id: Option<&str>,
        ctx: (&str, Option<&str>, &str, &str),
    ) -> Result<(), ServiceError> {
        let (session_key, ip_address, dedup_since, now) = ctx;
        // 이전 버전이 저장한 email_code처럼 검증 절차가 없는 모드는 열지 않는다.
        if !SHARE_ACCESS_MODES.contains(&share.record.access_mode.as_str()) {
            return Err(share_unavailable());
        }
        if share.record.access_mode == "workspace" {
            let Some(uid) = viewer_user_id else {
                return Err(ServiceError::UnauthorizedCode {
                    code: "workspace_auth_required",
                    message: "워크스페이스 로그인 인증이 필요합니다".to_string(),
                });
            };
            if self
                .storage
                .get_workspace_member_role_and_type(&share.record.workspace_id, uid)?
                .is_none()
            {
                return Err(ServiceError::Forbidden(
                    "해당 워크스페이스 멤버만 열람할 수 있는 공유 링크입니다".to_string(),
                ));
            }
        }
        if share.record.access_mode == "password" || share.password_hash.is_some() {
            let Some(pw) = input
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(ServiceError::UnauthorizedCode {
                    code: "password_required",
                    message: "비밀번호가 필요합니다".to_string(),
                });
            };
            let valid = share
                .password_hash
                .as_deref()
                .is_some_and(|h| verify_argon2id(pw, h));
            if !valid {
                let _ = self.storage.record_share_access(
                    &Uuid::now_v7().to_string(),
                    &share.record.id,
                    session_key,
                    viewer_user_id,
                    "bad_password",
                    ip_address,
                    dedup_since,
                    now,
                );
                return Err(ServiceError::UnauthorizedCode {
                    code: "invalid_password",
                    message: "비밀번호가 올바르지 않습니다".to_string(),
                });
            }
        }
        Ok(())
    }

    /// `POST /api/v2/shares/public/{token}/open` 공개 외부 공유 열람.
    ///
    /// - D13: 미존재·철회·일시중지·만료·조회수 초과·휴지통 플랜 모두 동일 `410 share_unavailable`
    /// - 비밀번호 보호 시 `401 password_required` / `401 invalid_password`
    /// - 6시간 세션/IP 해시 중복 제거(`share_access_logs`) + S4 민감 재무 키 완전 제거
    pub fn open_public_share(
        &self,
        raw_token: &str,
        input: &PublicShareOpenInput,
        viewer_user_id: Option<&str>,
        ip_address: Option<&str>,
    ) -> Result<PublicShareOpenResult, ServiceError> {
        let hash = sha256_hex(raw_token.trim());
        let Some(share) = self.storage.get_plan_share_by_token_hash(&hash)? else {
            return Err(share_unavailable());
        };

        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let unavailable = share.record.revoked_at.is_some()
            || share.record.paused_at.is_some()
            || share.plan_lifecycle == "trashed"
            || share.record.expires_at.as_deref().is_some_and(|exp| {
                // 정규화 이전에 저장된 오프셋 포함 값과 해석 불가 값도 안전하게 판정한다.
                DateTime::parse_from_rfc3339(exp).map_or(true, |exp| exp <= now_dt)
            })
            || share
                .record
                .max_views
                .is_some_and(|max| share.record.view_count >= max);
        if unavailable {
            return Err(share_unavailable());
        }

        let session_key = input
            .session_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| sha256_hex(ip_address.unwrap_or("anonymous")), sha256_hex);
        let dedup_since = (now_dt - Duration::hours(SHARE_VIEW_DEDUP_HOURS)).to_rfc3339();
        self.verify_public_share_gates(
            &share,
            input,
            viewer_user_id,
            (&session_key, ip_address, &dedup_since, &now),
        )?;

        let mut read_model = if share.record.mode == "snapshot" {
            share.read_model
        } else {
            self.storage
                .build_plan_share_read_model(&share.record.plan_id)?
                .ok_or_else(share_unavailable)?
        };
        redact_s4_financial_json(&mut read_model);

        let (_counted, view_count) = self.storage.record_share_access(
            &Uuid::now_v7().to_string(),
            &share.record.id,
            &session_key,
            viewer_user_id,
            "ok",
            ip_address,
            &dedup_since,
            &now,
        )?;

        Ok(PublicShareOpenResult {
            share_id: share.record.id,
            plan_id: share.record.plan_id,
            label: share.record.label,
            mode: share.record.mode,
            include_ws_shortcut: share.record.include_ws_shortcut,
            view_count,
            read_model,
        })
    }

    // =========================================================================
    // Group 02: Member Admin, Break-Glass (X19), Ownership Transfer (T3), Audit
    // =========================================================================

    /// `GET /api/v2/workspaces/{ws_id}/members` 멤버 목록(Guest는 본인 행만 반환).
    pub fn list_workspace_members(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
    ) -> Result<Vec<WorkspaceMemberRecord>, ServiceError> {
        let Some((role, member_type)) = self
            .storage
            .get_workspace_member_role_and_type(workspace_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "워크스페이스 멤버가 아닙니다".to_string(),
            ));
        };
        let members = self.storage.list_workspace_members(workspace_id)?;
        if member_type == "guest" || role == "guest" {
            Ok(members
                .into_iter()
                .filter(|m| m.user_id == actor_user_id)
                .collect())
        } else {
            Ok(members)
        }
    }

    /// `GET /api/v2/workspaces/{ws_id}/members/{user_id}/impact` T2 멤버 제거/중지 영향도 조회.
    pub fn get_member_impact(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        target_user_id: &str,
    ) -> Result<MemberImpactSummary, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self
            .storage
            .get_member_impact(workspace_id, target_user_id)?)
    }

    /// `PATCH /api/v2/workspaces/{ws_id}/members/{user_id}` 역할 변경·중지/재활성화.
    pub fn patch_workspace_member(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        target_user_id: &str,
        input: &PatchWorkspaceMemberInput,
        ip_address: Option<String>,
    ) -> Result<WorkspaceMemberRecord, ServiceError> {
        let actor_role = self.require_workspace_admin(workspace_id, actor_user_id)?;
        if let Some(ref role) = input.role {
            WorkspaceRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            if role == "owner" && actor_role != WorkspaceRole::Owner {
                return Err(ServiceError::Forbidden(
                    "워크스페이스 소유자만 owner 역할을 부여할 수 있습니다".to_string(),
                ));
            }
        }
        if let Some(ref st) = input.status {
            if !matches!(st.as_str(), "active" | "suspended") {
                return Err(ServiceError::Validation(
                    "status는 active 또는 suspended만 허용됩니다".to_string(),
                ));
            }
        }

        let members = self.storage.list_workspace_members(workspace_id)?;
        let Some(target) = members.iter().find(|m| m.user_id == target_user_id) else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "workspace_member:{target_user_id}"
            ))));
        };
        if target.role == "owner" && actor_role != WorkspaceRole::Owner {
            return Err(ServiceError::Forbidden(
                "관리자는 소유자 멤버를 수정할 수 없습니다".to_string(),
            ));
        }

        let demoting_owner = target.role == "owner"
            && (input.role.as_deref().is_some_and(|r| r != "owner")
                || input.status.as_deref() == Some("suspended"));
        if demoting_owner && self.storage.count_active_workspace_owners(workspace_id)? <= 1 {
            return Err(ServiceError::Storage(StorageError::Conflict(
                "마지막 소유자의 권한을 강등하거나 중지할 수 없습니다".to_string(),
            )));
        }

        let now = Utc::now().to_rfc3339();
        let Some(updated) =
            self.storage
                .patch_workspace_member(workspace_id, target_user_id, input, &now)?
        else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "workspace_member:{target_user_id}"
            ))));
        };
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "member.workspace_updated",
            &json!({
                "targetUserId": target_user_id,
                "role": updated.role,
                "status": updated.status
            }),
            ip_address,
        )?;
        Ok(updated)
    }

    /// `DELETE /api/v2/workspaces/{ws_id}/members/{user_id}` 워크스페이스 멤버 제거.
    pub fn remove_workspace_member(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        target_user_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let actor_role = self.require_workspace_admin(workspace_id, actor_user_id)?;
        if actor_user_id == target_user_id {
            return Err(ServiceError::Validation(
                "본인 탈퇴는 POST /leave 엔드포인트를 사용해 주세요".to_string(),
            ));
        }
        let members = self.storage.list_workspace_members(workspace_id)?;
        let Some(target) = members.iter().find(|m| m.user_id == target_user_id) else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "workspace_member:{target_user_id}"
            ))));
        };
        if target.role == "owner" {
            if actor_role != WorkspaceRole::Owner {
                return Err(ServiceError::Forbidden(
                    "관리자는 소유자 멤버를 제거할 수 없습니다".to_string(),
                ));
            }
            if self.storage.count_active_workspace_owners(workspace_id)? <= 1 {
                return Err(ServiceError::Storage(StorageError::Conflict(
                    "마지막 소유자는 제거할 수 없습니다".to_string(),
                )));
            }
        }
        let removed = self.storage.remove_or_leave_workspace_member(
            workspace_id,
            target_user_id,
            "removed",
        )?;
        if removed {
            self.write_audit(
                Some(workspace_id.to_string()),
                None,
                Some(actor_user_id.to_string()),
                "member.workspace_removed",
                &json!({ "targetUserId": target_user_id }),
                ip_address,
            )?;
        }
        Ok(removed)
    }

    /// `POST /api/v2/workspaces/{ws_id}/leave` 본인 워크스페이스 자발적 탈퇴(단독 소유자 차단).
    pub fn leave_workspace(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let Some((role, _)) = self
            .storage
            .get_workspace_member_role_and_type(workspace_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "워크스페이스 멤버가 아닙니다".to_string(),
            ));
        };
        if role == "owner" && self.storage.count_active_workspace_owners(workspace_id)? <= 1 {
            return Err(ServiceError::Storage(StorageError::Conflict(
                "마지막 소유자는 소유권을 이전한 뒤에만 워크스페이스를 나갈 수 있습니다"
                    .to_string(),
            )));
        }
        let left =
            self.storage
                .remove_or_leave_workspace_member(workspace_id, actor_user_id, "left")?;
        if left {
            self.write_audit(
                Some(workspace_id.to_string()),
                None,
                Some(actor_user_id.to_string()),
                "member.workspace_left",
                &json!({ "userId": actor_user_id }),
                ip_address,
            )?;
        }
        Ok(left)
    }

    /// `GET /api/v2/plans/{plan_id}/members` 플랜 멤버 목록 조회.
    pub fn list_plan_members(
        &self,
        actor_user_id: &str,
        plan_id: &str,
    ) -> Result<Vec<PlanMemberRecord>, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        if !ctx.can_read(&now) {
            return Err(ServiceError::Forbidden(
                "플랜 열람 권한이 없습니다".to_string(),
            ));
        }
        Ok(self.storage.list_plan_members(plan_id)?)
    }

    /// `PUT/PATCH /api/v2/plans/{plan_id}/members/{user_id}` 플랜 멤버 역할·4개 권한 플래그 갱신.
    pub fn upsert_plan_member(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        target_user_id: &str,
        input: &UpsertPlanMemberInput,
        ip_address: Option<String>,
    ) -> Result<PlanMemberRecord, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        if !ctx.can_manage_members(&now) {
            return Err(ServiceError::Forbidden(
                "플랜 멤버 관리 권한(owner/admin)이 필요합니다".to_string(),
            ));
        }

        if let Some(ref role) = input.role {
            let parsed =
                PlanRole::parse(role).map_err(|e| ServiceError::Validation(e.to_string()))?;
            if parsed == PlanRole::Owner && ctx.effective_role(&now) != Some(PlanRole::Owner) {
                return Err(ServiceError::Forbidden(
                    "플랜 소유자만 owner 역할을 부여할 수 있습니다".to_string(),
                ));
            }
        }

        let current_members = self.storage.list_plan_members(plan_id)?;
        if let Some(existing) = current_members.iter().find(|m| m.user_id == target_user_id) {
            if existing.role == "owner" && ctx.effective_role(&now) != Some(PlanRole::Owner) {
                return Err(ServiceError::Forbidden(
                    "관리자는 플랜 소유자 멤버를 수정할 수 없습니다".to_string(),
                ));
            }
            if existing.role == "owner"
                && input.role.as_deref().is_some_and(|r| r != "owner")
                && self.storage.count_plan_owners(plan_id)? <= 1
            {
                return Err(ServiceError::Storage(StorageError::Conflict(
                    "플랜의 마지막 소유자 권한을 강등할 수 없습니다".to_string(),
                )));
            }
        }

        let new_id = Uuid::now_v7().to_string();
        let updated =
            self.storage
                .upsert_plan_member(plan_id, target_user_id, &new_id, input, &now)?;
        let ws_id = self.storage.get_plan_workspace_id(plan_id)?;
        self.write_audit(
            ws_id,
            Some(plan_id.to_string()),
            Some(actor_user_id.to_string()),
            "member.plan_updated",
            &json!({
                "targetUserId": target_user_id,
                "role": updated.role,
                "capCostView": updated.cap_cost_view,
                "capShareCreate": updated.cap_share_create,
                "capExport": updated.cap_export,
                "capBaselineManage": updated.cap_baseline_approve
            }),
            ip_address,
        )?;
        Ok(updated)
    }

    /// `DELETE /api/v2/plans/{plan_id}/members/{user_id}` 플랜 멤버 제거(단독 소유자 차단).
    pub fn delete_plan_member(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        target_user_id: &str,
        ip_address: Option<String>,
    ) -> Result<bool, ServiceError> {
        let now = Utc::now().to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        if !ctx.can_manage_members(&now) {
            return Err(ServiceError::Forbidden(
                "플랜 멤버 관리 권한(owner/admin)이 필요합니다".to_string(),
            ));
        }

        let members = self.storage.list_plan_members(plan_id)?;
        if let Some(target) = members.iter().find(|m| m.user_id == target_user_id) {
            if target.role == "owner" && ctx.effective_role(&now) != Some(PlanRole::Owner) {
                return Err(ServiceError::Forbidden(
                    "관리자는 플랜 소유자 멤버를 제거할 수 없습니다".to_string(),
                ));
            }
            if target.role == "owner" && self.storage.count_plan_owners(plan_id)? <= 1 {
                return Err(ServiceError::Storage(StorageError::Conflict(
                    "플랜의 마지막 소유자는 제거할 수 없습니다".to_string(),
                )));
            }
        }

        let removed = self.storage.delete_plan_member(plan_id, target_user_id)?;
        if removed {
            let ws_id = self.storage.get_plan_workspace_id(plan_id)?;
            self.write_audit(
                ws_id,
                Some(plan_id.to_string()),
                Some(actor_user_id.to_string()),
                "member.plan_removed",
                &json!({ "targetUserId": target_user_id }),
                ip_address,
            )?;
        }
        Ok(removed)
    }

    /// `POST /api/v2/plans/{plan_id}/break-glass` X19 비공개 플랜 관리자 임시 접근(사유 필수 + 감사 기록).
    pub fn grant_plan_break_glass(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        input: &BreakGlassInput,
        ip_address: Option<String>,
    ) -> Result<BreakGlassResult, ServiceError> {
        let reason = input.reason.trim().to_string();
        if reason.is_empty() {
            return Err(ServiceError::Validation(
                "임시 접근 사유(reason)를 반드시 입력해야 합니다".to_string(),
            ));
        }
        let Some(workspace_id) = self.storage.get_plan_workspace_id(plan_id)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "plan:{plan_id}"
            ))));
        };
        self.require_workspace_admin(&workspace_id, actor_user_id)?;

        let hours = i64::from(input.duration_hours.unwrap_or(24).clamp(1, 168));
        let now = Utc::now();
        let until = (now + Duration::hours(hours)).to_rfc3339();
        let new_id = Uuid::now_v7().to_string();
        let mut res = self.storage.grant_plan_break_glass(
            plan_id,
            actor_user_id,
            &new_id,
            &until,
            &now.to_rfc3339(),
        )?;
        res.reason.clone_from(&reason);

        self.write_audit(
            Some(workspace_id),
            Some(plan_id.to_string()),
            Some(actor_user_id.to_string()),
            "security.break_glass_granted",
            &json!({ "reason": reason, "adminGrantUntil": until, "durationHours": hours }),
            ip_address,
        )?;
        Ok(res)
    }

    /// `POST /api/v2/workspaces/{ws_id}/transfer-ownership` T3 워크스페이스 소유권 이전.
    pub fn transfer_workspace_ownership(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        input: &TransferOwnershipInput,
        ip_address: Option<String>,
    ) -> Result<(), ServiceError> {
        self.verify_t3_reauth(actor_user_id, &input.reauth_token)?;
        let actor_role = self.require_workspace_admin(workspace_id, actor_user_id)?;
        if actor_role != WorkspaceRole::Owner {
            return Err(ServiceError::Forbidden(
                "워크스페이스 소유자만 소유권을 이전할 수 있습니다".to_string(),
            ));
        }
        if input.target_user_id == actor_user_id {
            return Err(ServiceError::Validation(
                "본인에게 소유권을 이전할 수 없습니다".to_string(),
            ));
        }

        let now = Utc::now().to_rfc3339();
        self.storage.transfer_workspace_ownership(
            workspace_id,
            actor_user_id,
            &input.target_user_id,
            &now,
        )?;
        self.write_audit(
            Some(workspace_id.to_string()),
            None,
            Some(actor_user_id.to_string()),
            "workspace.ownership_transferred",
            &json!({ "fromUserId": actor_user_id, "toUserId": input.target_user_id }),
            ip_address,
        )?;
        Ok(())
    }

    /// `POST /api/v2/plans/{plan_id}/transfer-ownership` T3 플랜 소유권 이전.
    pub fn transfer_plan_ownership(
        &self,
        actor_user_id: &str,
        plan_id: &str,
        input: &TransferOwnershipInput,
        ip_address: Option<String>,
    ) -> Result<(), ServiceError> {
        self.verify_t3_reauth(actor_user_id, &input.reauth_token)?;
        let now = Utc::now().to_rfc3339();
        let Some(ctx) = self
            .storage
            .get_plan_access_context(plan_id, actor_user_id)?
        else {
            return Err(ServiceError::Forbidden(
                "플랜 접근 권한이 없습니다".to_string(),
            ));
        };
        let is_plan_owner = ctx.effective_role(&now) == Some(PlanRole::Owner);
        let ws_id = self.storage.get_plan_workspace_id(plan_id)?;
        let is_ws_owner = ws_id.as_deref().is_some_and(|w| {
            self.storage
                .get_workspace_member_role_and_type(w, actor_user_id)
                .ok()
                .flatten()
                .is_some_and(|(r, _)| r == "owner")
        });
        if !is_plan_owner && !is_ws_owner {
            return Err(ServiceError::Forbidden(
                "플랜 소유자 또는 워크스페이스 소유자만 소유권을 이전할 수 있습니다".to_string(),
            ));
        }
        if input.target_user_id == actor_user_id {
            return Err(ServiceError::Validation(
                "본인에게 소유권을 이전할 수 없습니다".to_string(),
            ));
        }

        self.storage
            .transfer_plan_ownership(plan_id, &input.target_user_id, &now)?;
        self.write_audit(
            ws_id,
            Some(plan_id.to_string()),
            Some(actor_user_id.to_string()),
            "plan.ownership_transferred",
            &json!({ "fromUserId": actor_user_id, "toUserId": input.target_user_id }),
            ip_address,
        )?;
        Ok(())
    }

    /// `GET /api/v2/workspaces/{ws_id}/audit-logs` 감사 로그 조회(WS 관리자/소유자 전용).
    pub fn query_audit_logs(
        &self,
        actor_user_id: &str,
        workspace_id: &str,
        query: &AuditLogQuery,
    ) -> Result<Vec<AuditLogItem>, ServiceError> {
        self.require_workspace_admin(workspace_id, actor_user_id)?;
        Ok(self.storage.query_audit_logs(workspace_id, query)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppConfig, CreatePlanInput, LoginInput, RecoverPasswordInput, SetupOwnerInput, SignupInput,
    };
    use xplanner_domain::{CreateInviteItem, UpsertFinanceBudgetInput};

    #[test]
    fn email_domain_of_a_legacy_multi_at_address_matches_no_allow_list() {
        assert_eq!(email_domain("x@abc.com"), "abc.com");
        assert_eq!(email_domain("x@abc.com@evil.com"), "");
    }

    fn test_service(
        allow_self_signup: bool,
    ) -> Result<(tempfile::TempDir, AppService), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let mut cfg = AppConfig::default();
        cfg.database.sqlite.path = dir.path().join("xplanner.db");
        cfg.storage.local.root_dir = dir.path().join("uploads");
        cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
        cfg.auth.allow_self_signup = allow_self_signup;
        let svc = AppService::from_config(cfg)?;
        svc.storage().migrate()?;
        Ok((dir, svc))
    }

    fn setup_owner(
        svc: &AppService,
    ) -> Result<(String, String, String, String), Box<dyn std::error::Error>> {
        let created = svc.setup_initial_owner(SetupOwnerInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            display_name: "대표 소유자".to_string(),
            workspace_name: Some("메인본부".to_string()),
            device_label: Some("mac-web".to_string()),
            ip_address: Some("10.0.0.1".to_string()),
        })?;
        let ws_id = created
            .default_workspace_id
            .ok_or("default_workspace_id missing")?;
        Ok((
            created.user.id,
            ws_id,
            created.tokens.access_token,
            created.recovery_key,
        ))
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn group01_profile_password_recovery_sessions_and_pat_bearer_auth(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, _ws_id, token1, old_recovery_key) = setup_owner(&svc)?;

        // 1. 프로필 부분 수정 및 유효성 검증
        let patched = svc.patch_profile(
            &owner_id,
            &PatchProfileInput {
                display_name: Some("김소유".to_string()),
                title: Some("PMO 리드".to_string()),
                affiliation: Some("플랫폼본부".to_string()),
                avatar_url: Some("https://cdn.example/a.png".to_string()),
                theme: Some("dark".to_string()),
                locale: Some("en".to_string()),
                my_tasks_assignee: Some("김소유".to_string()),
            },
        )?;
        assert_eq!(patched.display_name, "김소유");
        assert_eq!(patched.title.as_deref(), Some("PMO 리드"));
        assert_eq!(patched.theme, "dark");
        assert_eq!(patched.locale, "en");
        assert!(matches!(
            svc.patch_profile(
                &owner_id,
                &PatchProfileInput {
                    theme: Some("neon".to_string()),
                    ..Default::default()
                },
            ),
            Err(ServiceError::Validation(_))
        ));

        // 2. 다중 세션 + isCurrent 판별 + 비밀번호 변경 시 타 세션 일괄 폐기
        let login2 = svc.login(LoginInput {
            email: "owner@corp.kr".to_string(),
            password: "owner-password-123".to_string(),
            device_label: Some("ipad".to_string()),
            ip_address: Some("10.0.0.2".to_string()),
        })?;
        let actor1 = svc.authenticate_bearer(&token1)?;
        let sessions = svc.list_sessions(&owner_id, actor1.session_id.as_deref())?;
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions.iter().filter(|s| s.is_current).count(), 1);

        let revoked_others = svc.change_password(
            &owner_id,
            actor1.session_id.as_deref(),
            &ChangePasswordInput {
                current_password: "owner-password-123".to_string(),
                new_password: "new-password-456".to_string(),
            },
            Some("10.0.0.1".to_string()),
        )?;
        assert_eq!(revoked_others, 1);
        assert!(matches!(
            svc.refresh_session(&login2.tokens.refresh_token, None, None),
            Err(ServiceError::Unauthorized(_))
        ));

        // 3. 복구 키 회전(기존 복구 키 무효화)
        let rotated = svc.rotate_recovery_key(
            &owner_id,
            &RotateRecoveryKeyInput {
                current_password: "new-password-456".to_string(),
            },
            None,
        )?;
        assert!(rotated.recovery_key.starts_with("XPL-"));
        assert_ne!(rotated.recovery_key, old_recovery_key);
        assert!(matches!(
            svc.recover_password(RecoverPasswordInput {
                email: "owner@corp.kr".to_string(),
                recovery_key: old_recovery_key,
                new_password: "hack-password-999".to_string(),
                ip_address: None,
            }),
            Err(ServiceError::Unauthorized(_))
        ));

        // 4. PAT (`xp_pat_`) 발급 · Bearer 인증 · last_used_at 갱신 · 폐기 차단
        let pat_res = svc.create_pat(
            &svc.signed_in(&owner_id)?,
            &CreatePatInput {
                name: "CI Bot".to_string(),
                scopes: Some(vec!["read".to_string(), "write".to_string()]),
                expires_in_days: Some(30),
            },
            None,
        )?;
        assert!(pat_res.token.starts_with("xp_pat_"));
        assert!(pat_res.pat.token_prefix.starts_with("xp_pat_"));

        let pat_actor = svc.authenticate_bearer(&pat_res.token)?;
        assert_eq!(pat_actor.user.id, owner_id);
        assert_eq!(pat_actor.pat_id.as_deref(), Some(pat_res.pat.id.as_str()));
        let pats_after = svc.list_pats(&owner_id, None)?;
        assert!(pats_after[0].last_used_at.is_some());

        assert!(svc.logout_pat_token(&pat_res.token)?);
        assert!(matches!(
            svc.authenticate_bearer(&pat_res.token),
            Err(ServiceError::Unauthorized(_))
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn group01_device_auth_six_digit_one_shot_and_lockout() -> Result<(), Box<dyn std::error::Error>>
    {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, _ws_id, _tok, _rk) = setup_owner(&svc)?;

        // 1. 정상 6자리 연결 + 1회성 PAT 전달 검증
        let init = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("MacBook Pro".to_string()),
            ..Default::default()
        })?;
        assert_eq!(init.numeric_code.len(), 6);
        assert!(init.verify_url.contains(&init.connect_token));

        let pending = svc.device_auth_poll(&DevicePollInput {
            connect_token: init.connect_token.clone(),
        })?;
        assert_eq!(pending.status, "pending");
        assert!(pending.pat_token.is_none());

        let approved = svc.device_auth_approve(
            &svc.signed_in(&owner_id)?,
            &DeviceApproveInput {
                numeric_code: init.numeric_code,
                connect_token: Some(init.connect_token.clone()),
            },
            Some("10.0.0.1".to_string()),
        )?;
        assert!(approved.approved);

        let first_poll = svc.device_auth_poll(&DevicePollInput {
            connect_token: init.connect_token.clone(),
        })?;
        assert_eq!(first_poll.status, "approved");
        let issued_pat = first_poll
            .pat_token
            .ok_or("first approved poll must deliver patToken once")?;
        assert!(issued_pat.starts_with("xp_pat_"));
        assert_eq!(svc.verify_access_token(&issued_pat)?.id, owner_id);

        // 2회차 폴링에서는 평문 PAT를 재반환하지 않음 (one-shot 불변식)
        let second_poll = svc.device_auth_poll(&DevicePollInput {
            connect_token: init.connect_token,
        })?;
        assert!(second_poll.pat_token.is_none());

        // 2. 5회 오입력 잠금(lockout) 검증
        let init2 = svc.device_auth_init(&DeviceInitInput {
            device_name: Some("Attacker Box".to_string()),
            ..Default::default()
        })?;
        let wrong_code = if init2.numeric_code == "000000" {
            "999999".to_string()
        } else {
            "000000".to_string()
        };
        for attempt in 1..=4 {
            let err = svc.device_auth_approve(
                &svc.signed_in(&owner_id)?,
                &DeviceApproveInput {
                    numeric_code: wrong_code.clone(),
                    connect_token: Some(init2.connect_token.clone()),
                },
                None,
            );
            assert!(
                matches!(err, Err(ServiceError::Unauthorized(_))),
                "attempt {attempt} should fail unauthorized"
            );
        }
        let fifth = svc.device_auth_approve(
            &svc.signed_in(&owner_id)?,
            &DeviceApproveInput {
                numeric_code: wrong_code,
                connect_token: Some(init2.connect_token.clone()),
            },
            None,
        );
        assert!(matches!(fifth, Err(ServiceError::Forbidden(_))));
        let locked_poll = svc.device_auth_poll(&DevicePollInput {
            connect_token: init2.connect_token,
        })?;
        assert_eq!(locked_poll.status, "denied");
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test uses ? for setup and assert! for verification"
    )]
    fn group01_x17_account_deletion_sole_owner_block_cascade_and_cancel(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, ws_id, _tok, _rk) = setup_owner(&svc)?;

        // T3 재인증 토큰은 일반 Bearer 인증에 사용 불가
        let reauth = svc.create_reauth_token(
            &owner_id,
            &ReauthInput {
                password: "owner-password-123".to_string(),
            },
            None,
        )?;
        assert!(matches!(
            svc.authenticate_bearer(&reauth.reauth_token),
            Err(ServiceError::Unauthorized(_))
        ));

        // 1. 단독 소유 워크스페이스가 있으면 409 ConflictWithDetails + blockingWorkspaceIds 차단
        let blocked = svc.request_account_deletion(
            &owner_id,
            &DeleteAccountRequestInput {
                reauth_token: reauth.reauth_token.clone(),
            },
            None,
        );
        match blocked {
            Err(ServiceError::ConflictWithDetails { code, details, .. }) => {
                assert_eq!(code, "sole_owner_workspace");
                assert_eq!(details["blockingWorkspaceIds"], json!([ws_id]));
            }
            other => panic!("expected ConflictWithDetails, got {other:?}"),
        }

        // 2. 두 번째 사용자 가입 · 초대 수락 · 소유권 이전 후 탈퇴 요청 성공 + 일괄 파급 검증
        let user2 = svc.signup(SignupInput {
            email: "successor@corp.kr".to_string(),
            password: "user2-password-123".to_string(),
            display_name: "후임 소유자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "successor@corp.kr".to_string(),
                    plan_id: None,
                    role: "admin".to_string(),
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
        svc.accept_invite_token(&user2.user.id, &invs[0].token, None)?;

        let plan = svc.create_plan(
            &owner_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "공유 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-01".to_string(),
            },
        )?;
        let share = svc.create_plan_share(
            &owner_id,
            &plan.id,
            &CreatePlanShareInput {
                label: "외부 공유".to_string(),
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
        let pat = svc.create_pat(
            &svc.signed_in(&owner_id)?,
            &CreatePatInput {
                name: "Owner PAT".to_string(),
                scopes: None,
                expires_in_days: Some(30),
            },
            None,
        )?;

        svc.transfer_workspace_ownership(
            &owner_id,
            &ws_id,
            &TransferOwnershipInput {
                target_user_id: user2.user.id,
                reauth_token: reauth.reauth_token.clone(),
            },
            None,
        )?;

        let del = svc.request_account_deletion(
            &owner_id,
            &DeleteAccountRequestInput {
                reauth_token: reauth.reauth_token,
            },
            None,
        )?;
        assert!(del.sessions_revoked >= 1);
        assert_eq!(del.pats_revoked, 1);
        assert_eq!(del.shares_paused, 1);

        // 파급 확인: PAT 즉시 거부 + 외부 공유 D13 410 일시중지
        assert!(matches!(
            svc.authenticate_bearer(&pat.token),
            Err(ServiceError::Unauthorized(_))
        ));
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

        // 3. 세션이 모두 폐기된 상태에서 email+password로 탈퇴 철회 가능
        let restored = svc.cancel_account_deletion(
            None,
            &CancelAccountDeletionInput {
                email: Some("owner@corp.kr".to_string()),
                password: Some("owner-password-123".to_string()),
            },
            None,
        )?;
        assert!(restored.deletion_requested_at.is_none());
        assert!(restored.deletion_scheduled_for.is_none());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test uses ? for setup and assert! for verification"
    )]
    fn group02_invites_upgrade_only_links_cooldown_and_blocklist(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, ws_id, _tok, _rk) = setup_owner(&svc)?;

        // 1. 직접 초대 생성 · 미리보기 · 수정 · 재발송(이전 토큰 무효화) · Upgrade-Only 수락
        let editor_user = svc.signup(SignupInput {
            email: "member@corp.kr".to_string(),
            password: "member-password-123".to_string(),
            display_name: "기존 편집자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let batch1 = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "member@corp.kr".to_string(),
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
        let preview = svc.preview_invite_token(&batch1[0].token)?;
        assert_eq!(preview.role, "editor");
        assert_eq!(preview.status, "pending");

        let resent = svc.resend_invite(&owner_id, &batch1[0].invite.id, None)?;
        assert_ne!(resent.token, batch1[0].token);
        assert!(matches!(
            svc.preview_invite_token(&batch1[0].token),
            Err(ServiceError::Storage(StorageError::NotFound(_)))
        ));

        let acc1 = svc.accept_invite_token(&editor_user.user.id, &resent.token, None)?;
        assert_eq!(acc1.workspace_role, "editor");

        // 낮은 역할(viewer) 초대를 다시 수락해도 editor -> viewer 강등 절대 불가 (Upgrade-Only)
        let lower_batch = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "member@corp.kr".to_string(),
                    plan_id: None,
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
        let acc2 = svc.accept_invite_token(&editor_user.user.id, &lower_batch[0].token, None)?;
        assert_eq!(acc2.workspace_role, "editor");

        // 2. 공용 초대 링크 + 도메인 필터 + 거절 3일 쿨다운 + 영구 차단
        let link_res = svc.upsert_workspace_invite_link(
            &owner_id,
            &ws_id,
            &UpsertInviteLinkInput {
                enabled: true,
                default_role: Some("viewer".to_string()),
                require_approval: Some(true),
                allowed_domains: Some(vec!["corp.kr".to_string()]),
                max_uses: Some(10),
            },
            None,
        )?;
        let old_link_token = link_res.token.ok_or("initial link token missing")?;
        let rotated = svc.rotate_workspace_invite_link(&owner_id, &ws_id, None)?;
        let active_link_token = rotated.token.ok_or("rotated link token missing")?;
        assert!(!svc.preview_invite_link(&old_link_token)?.active);
        assert!(svc.preview_invite_link(&active_link_token)?.active);

        let outsider = svc.signup(SignupInput {
            email: "outsider@other.io".to_string(),
            password: "outsider-password-123".to_string(),
            display_name: "외부인".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        assert!(matches!(
            svc.submit_access_request(
                &outsider.user.id,
                &active_link_token,
                &CreateAccessRequestInput::default(),
                None
            ),
            Err(ServiceError::Forbidden(_))
        ));

        let applicant = svc.signup(SignupInput {
            email: "applicant@corp.kr".to_string(),
            password: "applicant-password-123".to_string(),
            display_name: "신규 지원자".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let req = svc.submit_access_request(
            &applicant.user.id,
            &active_link_token,
            &CreateAccessRequestInput {
                message: Some("합류 요청".to_string()),
            },
            None,
        )?;
        assert_eq!(req.status, "requested");

        // 거절 -> 3일 쿨다운 적용 -> 즉시 재요청 차단
        let rejected = svc.reject_access_request(
            &owner_id,
            &ws_id,
            &req.id,
            &RejectAccessRequestInput {
                reason: Some("부서 확인 필요".to_string()),
                block: false,
                block_scope: None,
            },
            None,
        )?;
        assert!(rejected.cooldown_until.is_some());
        assert!(matches!(
            svc.submit_access_request(
                &applicant.user.id,
                &active_link_token,
                &CreateAccessRequestInput::default(),
                None
            ),
            Err(ServiceError::Forbidden(_))
        ));

        // 승인 케이스
        let approved_user = svc.signup(SignupInput {
            email: "approved@corp.kr".to_string(),
            password: "approved-password-123".to_string(),
            display_name: "승인 대상".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let req2 = svc.submit_access_request(
            &approved_user.user.id,
            &active_link_token,
            &CreateAccessRequestInput::default(),
            None,
        )?;
        let app_res = svc.approve_access_request(
            &owner_id,
            &ws_id,
            &req2.id,
            &ApproveAccessRequestInput {
                role: Some("editor".to_string()),
            },
            None,
        )?;
        assert_eq!(app_res.status, "approved");
        assert_eq!(app_res.assigned_role.as_deref(), Some("editor"));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test uses ? for setup and assert! for verification"
    )]
    fn group02_external_shares_d13_password_6h_dedup_s4_redaction_and_x12(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, ws_id, _tok, _rk) = setup_owner(&svc)?;
        let plan = svc.create_plan(
            &owner_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "대외비 프로젝트".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-05".to_string(),
            },
        )?;

        // S4 재무 예산 데이터 주입
        svc.upsert_finance_budget(
            &plan.id,
            &owner_id,
            &UpsertFinanceBudgetInput {
                currency: Some("KRW".to_string()),
                total_budget: 500_000_000,
                target_labor_cost: 300_000_000,
                target_solution_cost: 100_000_000,
                target_expense_cost: 90_000_000,
                contingency_cost: 10_000_000,
                cost_options: Some(json!({ "secretNote": "극비 예산" })),
            },
        )?;

        // 비밀번호 보호 + maxViews=2 스냅샷 공유 생성
        let created = svc.create_plan_share(
            &owner_id,
            &plan.id,
            &CreatePlanShareInput {
                label: "고객사 보고".to_string(),
                mode: Some("snapshot".to_string()),
                access_mode: Some("password".to_string()),
                password: Some("sec-9988".to_string()),
                permissions: None,
                screens: Some(vec!["overview".to_string(), "schedule".to_string()]),
                expires_at: None,
                max_views: Some(2),
                include_ws_shortcut: true,
            },
            None,
        )?;

        // 비밀번호 누락 / 오입력 -> 401 코드 구분
        assert!(matches!(
            svc.open_public_share(
                &created.share_token,
                &PublicShareOpenInput::default(),
                None,
                Some("203.0.113.10")
            ),
            Err(ServiceError::UnauthorizedCode {
                code: "password_required",
                ..
            })
        ));
        assert!(matches!(
            svc.open_public_share(
                &created.share_token,
                &PublicShareOpenInput {
                    password: Some("wrong-pass".to_string()),
                    session_key: None,
                },
                None,
                Some("203.0.113.10")
            ),
            Err(ServiceError::UnauthorizedCode {
                code: "invalid_password",
                ..
            })
        ));

        // 1회차 정상 열람 + S4 키 완전 제거 + 6시간 동일 IP 중복 제거
        let open1 = svc.open_public_share(
            &created.share_token,
            &PublicShareOpenInput {
                password: Some("sec-9988".to_string()),
                session_key: None,
            },
            None,
            Some("203.0.113.10"),
        )?;
        assert_eq!(open1.view_count, 1);
        let serialized_model = serde_json::to_string(&open1.read_model)?;
        assert!(!serialized_model.contains("500000000"));
        assert!(!serialized_model.contains("totalBudget"));
        assert!(!serialized_model.contains("극비 예산"));

        // 동일 IP 재열람(6h dedup): view_count는 1 유지!
        let open_dedup = svc.open_public_share(
            &created.share_token,
            &PublicShareOpenInput {
                password: Some("sec-9988".to_string()),
                session_key: None,
            },
            None,
            Some("203.0.113.10"),
        )?;
        assert_eq!(open_dedup.view_count, 1);

        // 다른 IP 열람 -> view_count == 2 (max_views 도달)
        let open2 = svc.open_public_share(
            &created.share_token,
            &PublicShareOpenInput {
                password: Some("sec-9988".to_string()),
                session_key: None,
            },
            None,
            Some("203.0.113.11"),
        )?;
        assert_eq!(open2.view_count, 2);

        // D13: max_views 초과 · 미존재 토큰 · 일괄 중지(X12) 모두 동일 410 share_unavailable
        assert!(matches!(
            svc.open_public_share(
                &created.share_token,
                &PublicShareOpenInput {
                    password: Some("sec-9988".to_string()),
                    session_key: None,
                },
                None,
                Some("203.0.113.12")
            ),
            Err(ServiceError::Gone {
                code: "share_unavailable",
                ..
            })
        ));
        assert!(matches!(
            svc.open_public_share(
                "xp_shr_nonexistent_token",
                &PublicShareOpenInput::default(),
                None,
                None
            ),
            Err(ServiceError::Gone {
                code: "share_unavailable",
                ..
            })
        ));

        let live_share = svc.create_plan_share(
            &owner_id,
            &plan.id,
            &CreatePlanShareInput {
                label: "라이브 공유".to_string(),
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
        let bulk = svc.bulk_pause_workspace_shares(&owner_id, &ws_id, None)?;
        assert_eq!(bulk.paused_count, 2);
        assert!(matches!(
            svc.open_public_share(
                &live_share.share_token,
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

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        clippy::too_many_lines,
        reason = "end-to-end test uses ? for setup and assert! for verification"
    )]
    fn group02_members_guest_isolation_x19_break_glass_and_audit_csv(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(true)?;
        let (owner_id, ws_id, _tok, _rk) = setup_owner(&svc)?;

        let guest = svc.signup(SignupInput {
            email: "guest@partner.io".to_string(),
            password: "guest-password-123".to_string(),
            display_name: "외부 게스트".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let invs = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "guest@partner.io".to_string(),
                    plan_id: None,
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
        svc.accept_invite_token(&guest.user.id, &invs[0].token, None)?;

        // Guest 디렉터리 격리: 본인 행 1건만 열람 가능, 소유자는 2명 전부 열람
        let guest_view = svc.list_workspace_members(&guest.user.id, &ws_id)?;
        assert_eq!(guest_view.len(), 1);
        assert_eq!(guest_view[0].user_id, guest.user.id);
        let owner_view = svc.list_workspace_members(&owner_id, &ws_id)?;
        assert_eq!(owner_view.len(), 2);

        // 단독 소유자 탈퇴 및 강등 차단
        assert!(matches!(
            svc.leave_workspace(&owner_id, &ws_id, None),
            Err(ServiceError::Storage(StorageError::Conflict(_)))
        ));
        assert!(matches!(
            svc.patch_workspace_member(
                &owner_id,
                &ws_id,
                &owner_id,
                &PatchWorkspaceMemberInput {
                    role: Some("admin".to_string()),
                    status: None,
                },
                None
            ),
            Err(ServiceError::Storage(StorageError::Conflict(_)))
        ));

        // T2 영향도 조회
        let plan = svc.create_plan(
            &owner_id,
            &CreatePlanInput {
                workspace_id: ws_id.clone(),
                name: "비공개 플랜".to_string(),
                visibility: None,
                start_date: "2026-01-01".to_string(),
                status_date: "2026-01-01".to_string(),
            },
        )?;
        let impact = svc.get_member_impact(&owner_id, &ws_id, &owner_id)?;
        assert_eq!(impact.owned_plans_count, 1);
        assert!(impact.is_sole_workspace_owner);

        // X19 Break-Glass: 빈 사유 차단 + 유효 사유 승인 및 감사 기록
        assert!(matches!(
            svc.grant_plan_break_glass(
                &owner_id,
                &plan.id,
                &BreakGlassInput {
                    reason: "   ".to_string(),
                    duration_hours: Some(24),
                },
                None
            ),
            Err(ServiceError::Validation(_))
        ));
        let bg = svc.grant_plan_break_glass(
            &owner_id,
            &plan.id,
            &BreakGlassInput {
                reason: "긴급 감사 점검".to_string(),
                duration_hours: Some(4),
            },
            Some("10.1.1.9".to_string()),
        )?;
        assert_eq!(bg.reason, "긴급 감사 점검");

        // 감사 로그: 비관리자 403 차단 + 관리자 JSON/CSV 조회
        assert!(matches!(
            svc.query_audit_logs(&guest.user.id, &ws_id, &AuditLogQuery::default()),
            Err(ServiceError::Forbidden(_))
        ));
        let logs = svc.query_audit_logs(
            &owner_id,
            &ws_id,
            &AuditLogQuery {
                action: Some("security.break_glass_granted".to_string()),
                ..Default::default()
            },
        )?;
        assert_eq!(logs.len(), 1);
        let csv = format_audit_logs_csv(&logs);
        assert!(csv.starts_with(
            "id,createdAt,workspaceId,planId,actorUserId,action,ipAddress,detailJson\n"
        ));
        assert!(csv.contains("security.break_glass_granted"));
        assert!(csv.contains("10.1.1.9"));

        // 슬라이딩 윈도우 레이트 리미터 429 검증
        for _ in 0..3 {
            svc.check_rate_limit("test.bucket", "192.0.2.1", 3, 60)?;
        }
        assert!(matches!(
            svc.check_rate_limit("test.bucket", "192.0.2.1", 3, 60),
            Err(ServiceError::RateLimited(_))
        ));

        // FLOW-018 / EDGE-065: 멤버 중지(suspended) 시 해당 멤버의 워크스페이스 활성 공유 일시중지 + PAT 폐기 (타인 공유 무영향, 재활성화 후에도 공유 유지 일시중지)
        let member = svc.signup(SignupInput {
            email: "suspendee@corp.kr".to_string(),
            password: "member-password-123".to_string(),
            display_name: "중지대상".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        })?;
        let mem_invs = svc.create_invites_batch(
            &owner_id,
            &ws_id,
            &CreateInvitesInput {
                invites: vec![CreateInviteItem {
                    email: "suspendee@corp.kr".to_string(),
                    plan_id: Some(plan.id.clone()),
                    role: "editor".to_string(),
                    member_type: Some("member".to_string()),
                    cap_cost_view: false,
                    cap_share_create: true,
                    cap_export: false,
                    cap_baseline_manage: false,
                    expires_in_days: Some(7),
                }],
            },
            None,
        )?;
        svc.accept_invite_token(&member.user.id, &mem_invs[0].token, None)?;
        let member_pat = svc.create_pat(
            &svc.signed_in(&member.user.id)?,
            &CreatePatInput {
                name: "member-cli".to_string(),
                scopes: Some(vec!["read".to_string()]),
                expires_in_days: Some(30),
            },
            None,
        )?;
        let member_share = svc.create_plan_share(
            &member.user.id,
            &plan.id,
            &CreatePlanShareInput {
                label: "멤버 공유".to_string(),
                mode: Some("live".to_string()),
                access_mode: Some("link".to_string()),
                password: None,
                permissions: None,
                screens: None,
                include_ws_shortcut: false,
                max_views: None,
                expires_at: None,
            },
            None,
        )?;
        let owner_share = svc.create_plan_share(
            &owner_id,
            &plan.id,
            &CreatePlanShareInput {
                label: "대표 공유".to_string(),
                mode: Some("live".to_string()),
                access_mode: Some("link".to_string()),
                password: None,
                permissions: None,
                screens: None,
                include_ws_shortcut: false,
                max_views: None,
                expires_at: None,
            },
            None,
        )?;

        // 중지 전에는 멤버 PAT & 양쪽 공유 모두 정상 동작
        assert!(svc.authenticate_bearer(&member_pat.token).is_ok());
        assert!(svc
            .open_public_share(
                &member_share.share_token,
                &PublicShareOpenInput {
                    password: None,
                    session_key: None,
                },
                None,
                None
            )
            .is_ok());

        // 멤버 중지 -> 멤버 PAT 폐기 + 멤버 공유 410 share_unavailable + 대표 공유는 계속 200
        svc.patch_workspace_member(
            &owner_id,
            &ws_id,
            &member.user.id,
            &PatchWorkspaceMemberInput {
                role: None,
                status: Some("suspended".to_string()),
            },
            None,
        )?;
        assert!(svc.authenticate_bearer(&member_pat.token).is_err());
        assert!(matches!(
            svc.open_public_share(
                &member_share.share_token,
                &PublicShareOpenInput {
                    password: None,
                    session_key: None,
                },
                None,
                None
            ),
            Err(ServiceError::Gone {
                code: "share_unavailable",
                ..
            })
        ));
        assert!(svc
            .open_public_share(
                &owner_share.share_token,
                &PublicShareOpenInput {
                    password: None,
                    session_key: None,
                },
                None,
                None
            )
            .is_ok());

        // 재활성화(active) 후에도 중지된 공유는 자동 재개되지 않음 (수동 재개 필요)
        svc.patch_workspace_member(
            &owner_id,
            &ws_id,
            &member.user.id,
            &PatchWorkspaceMemberInput {
                role: None,
                status: Some("active".to_string()),
            },
            None,
        )?;
        assert!(matches!(
            svc.open_public_share(
                &member_share.share_token,
                &PublicShareOpenInput {
                    password: None,
                    session_key: None,
                },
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
