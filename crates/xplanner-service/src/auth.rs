//! 자체 인증 · 회원가입 · 1줄 복구 키(`XPL-...`) · HS256 JWT · 리프레시 토큰 회전.
//!
//! - Google `OAuth`를 제거하고 이메일 + 패스워드 + 시스템 발급 1줄 복구 키(안 B)를 사용한다.
//! - 비밀번호와 복구 키는 모두 `Argon2id` 해시만 DB에 저장하며 원문은 절대 DB에 기록하지 않는다.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use xplanner_domain::{AuditLogEntry, AuthSessionRecord, UserAuthRecord, UserProfile, UserStatus};
use xplanner_storage::{Precondition, StorageError};

use crate::{AppService, ServiceError};

type HmacSha256 = Hmac<Sha256>;

/// 혼동 문자(`0/O`, `1/I/L`)를 제외한 Crockford Base32 문자셋(32자 = 5비트/문자).
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_GROUPS: usize = 5;
const RECOVERY_GROUP_LEN: usize = 5;
const MIN_PASSWORD_LEN: usize = 8;

/// `GET /api/v2/auth/status` 응답 모델.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthStatus {
    pub needs_setup: bool,
    pub allow_self_signup: bool,
    pub auth_providers: Vec<String>,
    pub recovery_method: String,
}

/// 발급된 Access JWT + Refresh 토큰 쌍.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthTokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in_secs: u64,
}

/// 최초 Owner 생성 또는 회원가입 응답 (1줄 복구 키는 이 시점에 단 1회만 원문 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthCreatedResult {
    pub user: UserProfile,
    pub tokens: AuthTokenPair,
    pub recovery_key: String,
    pub default_workspace_id: Option<String>,
}

/// 로그인 또는 토큰 갱신 응답.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthLoginResult {
    pub user: UserProfile,
    pub tokens: AuthTokenPair,
}

/// 비밀번호 복구 / 관리자 재설정 응답 (회전된 새 1줄 복구 키 단 1회 반환).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordRecoveryResult {
    pub user: UserProfile,
    pub new_recovery_key: String,
    pub sessions_revoked: bool,
}

/// 최초 소유자 생성(`/setup` 또는 `xplanner admin create-owner`) 입력.
#[derive(Debug, Clone)]
pub struct SetupOwnerInput {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub workspace_name: Option<String>,
    pub device_label: Option<String>,
    pub ip_address: Option<String>,
}

/// 일반/초대 회원가입 입력.
#[derive(Debug, Clone)]
pub struct SignupInput {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub invite_token: Option<String>,
    pub device_label: Option<String>,
    pub ip_address: Option<String>,
}

/// 이메일·패스워드 로그인 입력.
#[derive(Debug, Clone)]
pub struct LoginInput {
    pub email: String,
    pub password: String,
    pub device_label: Option<String>,
    pub ip_address: Option<String>,
}

/// 이메일 + 1줄 복구 키 기반 비밀번호 재설정 입력.
#[derive(Debug, Clone)]
pub struct RecoverPasswordInput {
    pub email: String,
    pub recovery_key: String,
    pub new_password: String,
    pub ip_address: Option<String>,
}

/// Bearer 인증으로 검증된 액터 정보 (Access JWT 또는 `xp_pat_` PAT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedActor {
    pub user: UserProfile,
    pub session_id: Option<String>,
    pub pat_id: Option<String>,
    pub client_type: Option<String>,
    pub pat_scopes: Option<Vec<String>>,
}

impl AuthenticatedActor {
    /// 이 액터를 인증한 자격. 발급 쓰기는 같은 트랜잭션에서 이 자격이 아직 유효한지 확인한다.
    pub(crate) fn precondition(&self) -> Result<Precondition<'_>, ServiceError> {
        if let Some(id) = &self.session_id {
            Ok(Precondition::SessionActive(id))
        } else if let Some(id) = &self.pat_id {
            Ok(Precondition::PatActive(id))
        } else {
            Err(ServiceError::Unauthorized(
                "인증 자격이 없는 요청입니다".to_string(),
            ))
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct JwtClaims {
    pub(crate) sub: String,
    pub(crate) email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) purpose: Option<String>,
    pub(crate) iat: i64,
    pub(crate) exp: i64,
}

/// 125-bit CSPRNG 엔트로피의 1줄 복구 키(`XPL-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`)를 생성한다.
pub fn generate_recovery_key() -> String {
    let mut raw = [0u8; RECOVERY_GROUPS * RECOVERY_GROUP_LEN];
    rand::thread_rng().fill_bytes(&mut raw);

    let mut out = String::from("XPL");
    for group in 0..RECOVERY_GROUPS {
        out.push('-');
        for offset in 0..RECOVERY_GROUP_LEN {
            let idx = usize::from(raw[group * RECOVERY_GROUP_LEN + offset] & 0x1f);
            out.push(char::from(RECOVERY_ALPHABET[idx]));
        }
    }
    out
}

/// 사용자가 입력한 1줄 복구 키를 공백·하이픈·소문자·유사문자(`O->0`, `I/L->1`) 정규화한다.
pub fn normalize_recovery_key(input: &str) -> Result<String, ServiceError> {
    let raw_compact: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let payload = raw_compact.strip_prefix("XPL").unwrap_or(&raw_compact);
    let compact: String = payload
        .chars()
        .map(|c| match c {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();

    let expected_len = RECOVERY_GROUPS * RECOVERY_GROUP_LEN;
    if compact.len() != expected_len
        || !compact
            .as_bytes()
            .iter()
            .all(|b| RECOVERY_ALPHABET.contains(b))
    {
        return Err(ServiceError::Unauthorized(
            "복구 키 형식이 올바르지 않습니다".to_string(),
        ));
    }

    Ok(compact)
}

pub(crate) fn normalize_email(raw: &str) -> Result<String, ServiceError> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() < 5 || !email.contains('@') || email.starts_with('@') || email.ends_with('@') {
        return Err(invalid_email());
    }
    Ok(email)
}

/// For addresses that create an account or an invite. Lookups keep using `normalize_email`, so
/// accounts stored before this rule can still sign in and be reset.
pub(crate) fn normalize_new_email(raw: &str) -> Result<String, ServiceError> {
    let email = normalize_email(raw)?;
    let well_formed = email.split_once('@').is_some_and(|(_, domain)| {
        !domain.contains('@') && !domain.starts_with('.') && !domain.ends_with('.')
    });
    if !well_formed {
        return Err(invalid_email());
    }
    Ok(email)
}

fn invalid_email() -> ServiceError {
    ServiceError::Validation("올바른 이메일 주소 형식이 아닙니다".to_string())
}

pub(crate) fn validate_password(password: &str) -> Result<(), ServiceError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ServiceError::Validation(format!(
            "비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다"
        )));
    }
    if password.len() > 256 {
        return Err(ServiceError::Validation(
            "비밀번호는 256자를 초과할 수 없습니다".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn hash_argon2id(secret: &str) -> Result<String, ServiceError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ServiceError::Internal(format!("Argon2id 해싱 실패: {e}")))
}

pub(crate) fn verify_argon2id(secret: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok()
}

pub(crate) fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

pub(crate) fn generate_random_token(prefix: &str, num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn generate_refresh_token() -> String {
    generate_random_token("xpl_rt_", 32)
}

pub(crate) fn load_or_create_jwt_secret(
    env_name: &str,
    secret_file: &Path,
) -> Result<Vec<u8>, ServiceError> {
    if let Ok(env_val) = std::env::var(env_name) {
        let trimmed = env_val.trim();
        if trimmed.len() >= 16 {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }

    if secret_file.is_file() {
        let content = fs::read_to_string(secret_file)
            .map_err(|e| ServiceError::Internal(format!("JWT 시크릿 파일 읽기 실패: {e}")))?;
        let trimmed = content.trim();
        if trimmed.len() >= 16 {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }

    if let Some(parent) = secret_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                ServiceError::Internal(format!("JWT 시크릿 디렉터리 생성 실패: {e}"))
            })?;
        }
    }
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let encoded = hex::encode(key);
    match create_owner_only_file(secret_file) {
        Ok(mut file) => {
            file.write_all(encoded.as_bytes())
                .map_err(|e| ServiceError::Internal(format!("JWT 시크릿 파일 생성 실패: {e}")))?;
            Ok(encoded.into_bytes())
        }
        // 동시에 기동한 다른 프로세스가 먼저 만들었다면 그 시크릿을 함께 사용한다.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let content = fs::read_to_string(secret_file)
                .map_err(|e| ServiceError::Internal(format!("JWT 시크릿 파일 읽기 실패: {e}")))?;
            let trimmed = content.trim();
            if trimmed.len() >= 16 {
                Ok(trimmed.as_bytes().to_vec())
            } else {
                Err(ServiceError::Internal(format!(
                    "JWT 시크릿 파일이 비어 있거나 16자 미만입니다 ({}). 파일을 확인하거나 삭제한 뒤 다시 시도해 주세요",
                    secret_file.display()
                )))
            }
        }
        Err(e) => Err(ServiceError::Internal(format!(
            "JWT 시크릿 파일 생성 실패: {e}"
        ))),
    }
}

/// 소유자만 읽고 쓸 수 있는(`0o600`) 새 파일을 만든다. 이미 있으면 `AlreadyExists`를 반환한다.
fn create_owner_only_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn sign_hs256_jwt(
    user: &UserProfile,
    session_id: Option<&str>,
    purpose: Option<&str>,
    ttl_secs: i64,
    secret: &[u8],
) -> Result<String, ServiceError> {
    let header = JwtHeader {
        alg: "HS256".to_string(),
        typ: "JWT".to_string(),
    };
    let now = Utc::now().timestamp();
    let claims = JwtClaims {
        sub: user.id.clone(),
        email: user.email.clone(),
        sid: session_id.map(str::to_string),
        purpose: purpose.map(str::to_string),
        iat: now,
        exp: now + ttl_secs,
    };

    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header)
            .map_err(|e| ServiceError::Internal(format!("JWT 헤더 직렬화 실패: {e}")))?,
    );
    let claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&claims)
            .map_err(|e| ServiceError::Internal(format!("JWT 클레임 직렬화 실패: {e}")))?,
    );
    let signing_input = format!("{header_b64}.{claims_b64}");

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| ServiceError::Internal(format!("HMAC 초기화 실패: {e}")))?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

pub(crate) fn sign_reauth_jwt(
    user: &UserProfile,
    ttl_secs: i64,
    secret: &[u8],
) -> Result<String, ServiceError> {
    sign_hs256_jwt(user, None, Some("reauth"), ttl_secs, secret)
}

pub(crate) fn verify_reauth_jwt(
    token: &str,
    expected_user_id: &str,
    secret: &[u8],
) -> Result<(), ServiceError> {
    let claims = verify_hs256_jwt(token, secret)?;
    if claims.purpose.as_deref() != Some("reauth") {
        return Err(ServiceError::Unauthorized(
            "유효한 T3 재인증 토큰이 아닙니다".to_string(),
        ));
    }
    if claims.sub != expected_user_id {
        return Err(ServiceError::Forbidden(
            "재인증 토큰 소유자가 일치하지 않습니다".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_hs256_jwt(token: &str, secret: &[u8]) -> Result<JwtClaims, ServiceError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(claims_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServiceError::Unauthorized(
            "유효하지 않은 액세스 토큰 형식입니다".to_string(),
        ));
    };

    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ServiceError::Unauthorized("토큰 서명 디코딩 실패".to_string()))?;

    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| ServiceError::Internal(format!("HMAC 초기화 실패: {e}")))?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&signature)
        .map_err(|_| ServiceError::Unauthorized("토큰 서명이 유효하지 않습니다".to_string()))?;

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ServiceError::Unauthorized("토큰 헤더 디코딩 실패".to_string()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ServiceError::Unauthorized("토큰 헤더 파싱 실패".to_string()))?;
    if header.alg != "HS256" {
        return Err(ServiceError::Unauthorized(
            "지원되지 않는 토큰 서명 알고리즘입니다".to_string(),
        ));
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| ServiceError::Unauthorized("토큰 클레임 디코딩 실패".to_string()))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| ServiceError::Unauthorized("토큰 클레임 파싱 실패".to_string()))?;

    if claims.exp <= Utc::now().timestamp() {
        return Err(ServiceError::Unauthorized(
            "액세스 토큰이 만료되었습니다".to_string(),
        ));
    }

    Ok(claims)
}

/// 요청 로케일을 정규화한다 (`en` 또는 `ko`, 기본값 `ko`).
pub fn normalize_user_locale(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) if v.to_ascii_lowercase().starts_with("en") => "en".to_string(),
        _ => "ko".to_string(),
    }
}

/// HTTP `Accept-Language` 헤더의 최우선 언어를 추출한다.
pub fn locale_from_accept_language(header: Option<&str>) -> Option<&'static str> {
    let first = header?.split(',').next()?.split(';').next()?.trim();
    if first.is_empty() {
        return None;
    }
    let lower = first.to_ascii_lowercase();
    if lower.starts_with("en") {
        Some("en")
    } else if lower.starts_with("ko") {
        Some("ko")
    } else {
        None
    }
}

/// 생성 시점 사용자 이름과 로케일에 맞는 초기 워크스페이스 이름을 만든다.
pub fn format_default_workspace_name(display_name: &str, locale: &str) -> String {
    let trimmed = display_name.trim();
    if locale.eq_ignore_ascii_case("en") {
        if trimmed.is_empty() {
            "My Workspace".to_string()
        } else {
            format!("{trimmed}'s Workspace")
        }
    } else if trimmed.is_empty() {
        "내 워크스페이스".to_string()
    } else {
        format!("{trimmed}의 워크스페이스")
    }
}

fn new_active_user_profile(
    id: String,
    email: String,
    display_name: String,
    locale: &str,
    now: &str,
) -> UserProfile {
    UserProfile {
        id,
        email,
        display_name,
        title: None,
        affiliation: None,
        avatar_url: None,
        theme: "system".to_string(),
        locale: locale.to_string(),
        my_tasks_assignee: None,
        status: UserStatus::Active,
        deletion_requested_at: None,
        deletion_scheduled_for: None,
        created_at: now.to_string(),
        updated_at: now.to_string(),
    }
}

impl AppService {
    /// 현재 서버의 인증 설정 상태(초기 `/setup` 필요 여부, 자유 가입 허용 여부 등)를 반환한다.
    pub fn auth_status(&self) -> Result<AuthStatus, ServiceError> {
        let user_count = self.storage.count_users()?;
        Ok(AuthStatus {
            needs_setup: user_count == 0,
            allow_self_signup: self.config.auth.allow_self_signup,
            auth_providers: vec!["password".to_string()],
            recovery_method: "recovery_key".to_string(),
        })
    }

    /// 최초 시스템 소유자(Owner)와 기본 워크스페이스를 생성하고 1줄 복구 키를 발급한다.
    pub fn setup_initial_owner(
        &self,
        input: SetupOwnerInput,
    ) -> Result<AuthCreatedResult, ServiceError> {
        self.setup_initial_owner_with_locale(input, None)
    }

    /// 로케일을 반영해 최초 시스템 소유자(Owner)와 초기 워크스페이스를 생성한다.
    pub fn setup_initial_owner_with_locale(
        &self,
        input: SetupOwnerInput,
        locale: Option<&str>,
    ) -> Result<AuthCreatedResult, ServiceError> {
        let email = normalize_new_email(&input.email)?;
        validate_password(&input.password)?;
        let display_name = input.display_name.trim().to_string();
        if display_name.is_empty() {
            return Err(ServiceError::Validation("이름을 입력해 주세요".to_string()));
        }

        let resolved_locale = normalize_user_locale(locale);
        let recovery_key = generate_recovery_key();
        let recovery_norm = normalize_recovery_key(&recovery_key)?;
        let password_hash = hash_argon2id(&input.password)?;
        let recovery_key_hash = hash_argon2id(&recovery_norm)?;
        let now = Utc::now().to_rfc3339();

        let user_id = Uuid::now_v7().to_string();
        let workspace_id = Uuid::now_v7().to_string();
        let member_id = Uuid::now_v7().to_string();
        let workspace_name = input
            .workspace_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format_default_workspace_name(&display_name, &resolved_locale),
                ToOwned::to_owned,
            );

        let record = UserAuthRecord {
            profile: new_active_user_profile(
                user_id.clone(),
                email.clone(),
                display_name,
                &resolved_locale,
                &now,
            ),
            password_hash: Some(password_hash),
            recovery_key_hash: Some(recovery_key_hash),
            recovery_rotated_at: Some(now.clone()),
        };

        self.storage
            .create_initial_owner(&record, &workspace_id, &workspace_name, &member_id)?;

        let tokens = self.issue_session_tokens(
            &record.profile,
            Precondition::PasswordUnchanged(record.password_hash.as_deref().unwrap_or_default()),
            input.device_label,
            input.ip_address.clone(),
        )?;

        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id: Some(workspace_id.clone()),
            plan_id: None,
            actor_user_id: Some(user_id),
            action: "auth.owner_created".to_string(),
            detail_json: serde_json::json!({ "email": email, "recoveryMethod": "recovery_key" })
                .to_string(),
            ip_address: input.ip_address,
            created_at: now,
        })?;

        Ok(AuthCreatedResult {
            user: record.profile,
            tokens,
            recovery_key,
            default_workspace_id: Some(workspace_id),
        })
    }

    /// 이메일 + 패스워드 회원가입을 처리하고 시스템 생성 1줄 복구 키를 단 1회 반환한다.
    ///
    /// - `auth.allow_self_signup == false`일 때는 유효한 초대 토큰(`invite_token`)이 필수다.
    pub fn signup(&self, input: SignupInput) -> Result<AuthCreatedResult, ServiceError> {
        self.signup_with_locale(input, None)
    }

    /// 로케일을 반영해 회원가입을 처리하고 `users.locale`에 함께 저장한다.
    pub fn signup_with_locale(
        &self,
        input: SignupInput,
        locale: Option<&str>,
    ) -> Result<AuthCreatedResult, ServiceError> {
        let email = normalize_new_email(&input.email)?;
        validate_password(&input.password)?;
        let display_name = input.display_name.trim().to_string();
        if display_name.is_empty() {
            return Err(ServiceError::Validation("이름을 입력해 주세요".to_string()));
        }

        let resolved_locale = normalize_user_locale(locale);
        let now = Utc::now().to_rfc3339();
        let invite = if let Some(raw_token) = input
            .invite_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let hash = sha256_hex(raw_token);
            let found = self
                .storage
                .find_valid_invite_by_token_hash(&hash, &now)?
                .ok_or_else(|| {
                    ServiceError::Forbidden("유효하지 않거나 만료된 초대 토큰입니다".to_string())
                })?;
            if !found.email.eq_ignore_ascii_case(&email) {
                return Err(ServiceError::Forbidden(
                    "초대받은 이메일 주소와 일치하지 않습니다".to_string(),
                ));
            }
            Some(found)
        } else {
            if !self.config.auth.allow_self_signup {
                return Err(ServiceError::Forbidden(
                    "현재 서버는 초대 전용 회원가입 모드입니다 (초대 링크가 필요합니다)"
                        .to_string(),
                ));
            }
            None
        };

        let recovery_key = generate_recovery_key();
        let recovery_norm = normalize_recovery_key(&recovery_key)?;
        let password_hash = hash_argon2id(&input.password)?;
        let recovery_key_hash = hash_argon2id(&recovery_norm)?;
        let user_id = Uuid::now_v7().to_string();

        let record = UserAuthRecord {
            profile: new_active_user_profile(
                user_id.clone(),
                email.clone(),
                display_name,
                &resolved_locale,
                &now,
            ),
            password_hash: Some(password_hash),
            recovery_key_hash: Some(recovery_key_hash),
            recovery_rotated_at: Some(now.clone()),
        };

        let workspace_id = if let Some(ref inv) = invite {
            let ws_member_id = Uuid::now_v7().to_string();
            let plan_member_id = inv.plan_id.as_ref().map(|_| Uuid::now_v7().to_string());
            self.storage.accept_invite_and_create_user(
                inv,
                &record,
                &ws_member_id,
                plan_member_id.as_deref(),
                &now,
            )?;
            Some(inv.workspace_id.clone())
        } else {
            self.storage.create_user(&record)?;
            None
        };

        let tokens = self.issue_session_tokens(
            &record.profile,
            Precondition::PasswordUnchanged(record.password_hash.as_deref().unwrap_or_default()),
            input.device_label,
            input.ip_address.clone(),
        )?;

        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id: workspace_id.clone(),
            plan_id: invite.as_ref().and_then(|i| i.plan_id.clone()),
            actor_user_id: Some(user_id),
            action: "auth.signup".to_string(),
            detail_json: serde_json::json!({
                "email": email,
                "viaInvite": invite.is_some(),
                "recoveryMethod": "recovery_key"
            })
            .to_string(),
            ip_address: input.ip_address,
            created_at: now,
        })?;

        Ok(AuthCreatedResult {
            user: record.profile,
            tokens,
            recovery_key,
            default_workspace_id: workspace_id,
        })
    }

    /// 이메일과 패스워드를 검증해 Access JWT + Refresh 토큰을 발급한다.
    pub fn login(&self, input: LoginInput) -> Result<AuthLoginResult, ServiceError> {
        let email = normalize_email(&input.email)?;
        let Some(record) = self.storage.find_user_by_email(&email)? else {
            return Err(ServiceError::Unauthorized(
                "이메일 또는 비밀번호가 올바르지 않습니다".to_string(),
            ));
        };

        if record.profile.status != UserStatus::Active {
            return Err(ServiceError::Forbidden(
                "비활성화되었거나 삭제된 계정입니다".to_string(),
            ));
        }

        let Some(ref stored_hash) = record.password_hash else {
            return Err(ServiceError::Unauthorized(
                "비밀번호 로그인이 설정되지 않은 계정입니다".to_string(),
            ));
        };

        if !verify_argon2id(&input.password, stored_hash) {
            return Err(ServiceError::Unauthorized(
                "이메일 또는 비밀번호가 올바르지 않습니다".to_string(),
            ));
        }

        let tokens = self.issue_session_tokens(
            &record.profile,
            Precondition::PasswordUnchanged(stored_hash),
            input.device_label,
            input.ip_address,
        )?;

        Ok(AuthLoginResult {
            user: record.profile,
            tokens,
        })
    }

    /// 리프레시 토큰을 검증하고 기존 세션을 폐기한 뒤 새 토큰 쌍을 회전 발급한다.
    pub fn refresh_session(
        &self,
        refresh_token: &str,
        device_label: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthLoginResult, ServiceError> {
        let hash = sha256_hex(refresh_token.trim());
        let Some(session) = self.storage.find_session_by_refresh_hash(&hash)? else {
            return Err(ServiceError::Unauthorized(
                "유효하지 않은 리프레시 토큰입니다".to_string(),
            ));
        };

        let now = Utc::now().to_rfc3339();
        if session.revoked_at.is_some() || session.expires_at <= now {
            return Err(ServiceError::Unauthorized(
                "만료되었거나 이미 폐기된 세션입니다".to_string(),
            ));
        }

        let Some(user) = self.storage.find_user_by_id(&session.user_id)? else {
            return Err(ServiceError::Unauthorized(
                "사용자를 찾을 수 없습니다".to_string(),
            ));
        };
        if user.profile.status != UserStatus::Active {
            return Err(ServiceError::Forbidden(
                "비활성화되었거나 삭제된 계정입니다".to_string(),
            ));
        }

        // 이전 세션 폐기와 새 세션 저장이 한 트랜잭션이다. 동일 refreshToken을 동시에 써도 한 건만
        // 성공하고, 그 사이 커밋된 초기화를 새 세션이 피해 가지 못한다.
        let tokens = self.issue_session_tokens(
            &user.profile,
            Precondition::ReplacesSession(&session.id),
            device_label,
            ip_address,
        )?;

        Ok(AuthLoginResult {
            user: user.profile,
            tokens,
        })
    }

    /// 리프레시 토큰 세션을 폐기(로그아웃)한다.
    pub fn logout(&self, refresh_token: &str) -> Result<bool, ServiceError> {
        let hash = sha256_hex(refresh_token.trim());
        let Some(session) = self.storage.find_session_by_refresh_hash(&hash)? else {
            return Ok(false);
        };
        let now = Utc::now().to_rfc3339();
        Ok(self.storage.revoke_session(&session.id, &now)?)
    }

    /// Bearer `xp_pat_` 토큰을 직접 폐기한다(데스크톱 로그아웃 호환).
    pub fn logout_pat_token(&self, raw_pat: &str) -> Result<bool, ServiceError> {
        let trimmed = raw_pat.trim();
        if !trimmed.starts_with("xp_pat_") {
            return Ok(false);
        }
        let hash = sha256_hex(trimmed);
        let Some(pat) = self.storage.find_pat_by_hash(&hash)? else {
            return Ok(false);
        };
        let now = Utc::now().to_rfc3339();
        Ok(self
            .storage
            .revoke_user_pat(&pat.summary.user_id, &pat.summary.id, &now)?)
    }

    /// `Authorization: Bearer <token>` 헤더의 Access JWT 또는 `xp_pat_` PAT를 검증해 액터 정보를 반환한다.
    pub fn authenticate_bearer(&self, token: &str) -> Result<AuthenticatedActor, ServiceError> {
        let trimmed = token.trim();
        if trimmed.starts_with("xp_pat_") {
            let now = Utc::now().to_rfc3339();
            let hash = sha256_hex(trimmed);
            let Some(pat) = self.storage.find_pat_by_hash(&hash)? else {
                return Err(ServiceError::Unauthorized(
                    "유효하지 않은 PAT 토큰입니다".to_string(),
                ));
            };
            if pat.summary.revoked_at.is_some() {
                return Err(ServiceError::Unauthorized(
                    "이미 폐기된 PAT 토큰입니다".to_string(),
                ));
            }
            if pat
                .summary
                .expires_at
                .as_deref()
                .is_some_and(|exp| exp <= now.as_str())
            {
                return Err(ServiceError::Unauthorized(
                    "만료된 PAT 토큰입니다".to_string(),
                ));
            }
            let Some(record) = self.storage.find_user_by_id(&pat.summary.user_id)? else {
                return Err(ServiceError::Unauthorized(
                    "유효하지 않은 사용자 토큰입니다".to_string(),
                ));
            };
            if record.profile.status != UserStatus::Active {
                return Err(ServiceError::Forbidden(
                    "비활성화되었거나 삭제된 계정입니다".to_string(),
                ));
            }
            let _ = self.storage.touch_pat_last_used(&pat.summary.id, &now);
            return Ok(AuthenticatedActor {
                user: record.profile,
                session_id: None,
                pat_id: Some(pat.summary.id),
                client_type: Some(pat.summary.client_type),
                pat_scopes: Some(pat.summary.scopes),
            });
        }

        let secret = load_or_create_jwt_secret(
            &self.config.auth.jwt_secret_env,
            &self.config.auth.jwt_secret_file,
        )?;
        let claims = verify_hs256_jwt(trimmed, &secret)?;
        if claims.purpose.as_deref() == Some("reauth") {
            return Err(ServiceError::Unauthorized(
                "T3 재인증 전용 토큰은 일반 API 인증에 사용할 수 없습니다".to_string(),
            ));
        }
        let Some(record) = self.storage.find_user_by_id(&claims.sub)? else {
            return Err(ServiceError::Unauthorized(
                "유효하지 않은 사용자 토큰입니다".to_string(),
            ));
        };
        if record.profile.status != UserStatus::Active {
            return Err(ServiceError::Forbidden(
                "비활성화되었거나 삭제된 계정입니다".to_string(),
            ));
        }
        // 일반 API 토큰은 `issue_session_tokens`만 발급하며 항상 `sid`를 담는다. `sid`가 없으면
        // 폐기할 방법이 없으므로 거부한다(`sid` 없이 서명하는 재인증 토큰은 위에서 이미 거부).
        let Some(session_id) = claims.sid else {
            return Err(ServiceError::Unauthorized(
                "세션 정보가 없는 액세스 토큰입니다".to_string(),
            ));
        };
        let now = Utc::now().to_rfc3339();
        if !self
            .storage
            .is_session_active(&session_id, &record.profile.id, &now)?
        {
            return Err(ServiceError::Unauthorized(
                "만료되었거나 폐기된 세션입니다".to_string(),
            ));
        }
        Ok(AuthenticatedActor {
            user: record.profile,
            session_id: Some(session_id),
            pat_id: None,
            client_type: None,
            pat_scopes: None,
        })
    }

    /// `Authorization: Bearer <token>` 헤더의 Access JWT 또는 `xp_pat_` PAT를 검증해 활성 사용자 프로필을 반환한다.
    pub fn verify_access_token(&self, token: &str) -> Result<UserProfile, ServiceError> {
        Ok(self.authenticate_bearer(token)?.user)
    }

    /// 이메일 + 1줄 복구 키로 비밀번호를 셀프 재설정하고 새 복구 키를 회전 발급한다.
    pub fn recover_password(
        &self,
        input: RecoverPasswordInput,
    ) -> Result<PasswordRecoveryResult, ServiceError> {
        let email = normalize_email(&input.email)?;
        validate_password(&input.new_password)?;
        let norm_key = normalize_recovery_key(&input.recovery_key)?;

        let Some(record) = self.storage.find_user_by_email(&email)? else {
            return Err(ServiceError::Unauthorized(
                "이메일 또는 복구 키가 올바르지 않습니다".to_string(),
            ));
        };
        if record.profile.status != UserStatus::Active {
            return Err(ServiceError::Forbidden(
                "비활성화되었거나 삭제된 계정입니다".to_string(),
            ));
        }
        let Some(ref stored_recovery_hash) = record.recovery_key_hash else {
            return Err(ServiceError::Unauthorized(
                "이메일 또는 복구 키가 올바르지 않습니다".to_string(),
            ));
        };
        if !verify_argon2id(&norm_key, stored_recovery_hash) {
            return Err(ServiceError::Unauthorized(
                "이메일 또는 복구 키가 올바르지 않습니다".to_string(),
            ));
        }

        let new_recovery_key = generate_recovery_key();
        let new_recovery_norm = normalize_recovery_key(&new_recovery_key)?;
        let new_password_hash = hash_argon2id(&input.new_password)?;
        let new_recovery_hash = hash_argon2id(&new_recovery_norm)?;
        let now = Utc::now().to_rfc3339();

        self.storage.rotate_password_and_recovery(
            &record.profile.id,
            &new_password_hash,
            &new_recovery_hash,
            &now,
            Some(Precondition::RecoveryKeyUnchanged(stored_recovery_hash)),
        )?;

        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id: None,
            plan_id: None,
            actor_user_id: Some(record.profile.id.clone()),
            action: "auth.password_recovered".to_string(),
            detail_json: serde_json::json!({ "email": email, "recoveryKeyRotated": true })
                .to_string(),
            ip_address: input.ip_address,
            created_at: now,
        })?;

        Ok(PasswordRecoveryResult {
            user: record.profile,
            new_recovery_key,
            sessions_revoked: true,
        })
    }

    /// 관리자 CLI(`xplanner admin reset-password`)용 비밀번호 및 복구 키 강제 재설정.
    pub fn admin_reset_password(
        &self,
        email: &str,
        new_password: &str,
    ) -> Result<PasswordRecoveryResult, ServiceError> {
        let email = normalize_email(email)?;
        validate_password(new_password)?;

        let Some(record) = self.storage.find_user_by_email(&email)? else {
            return Err(ServiceError::Storage(StorageError::NotFound(format!(
                "email={email}"
            ))));
        };

        let new_recovery_key = generate_recovery_key();
        let new_recovery_norm = normalize_recovery_key(&new_recovery_key)?;
        let new_password_hash = hash_argon2id(new_password)?;
        let new_recovery_hash = hash_argon2id(&new_recovery_norm)?;
        let now = Utc::now().to_rfc3339();

        self.storage.rotate_password_and_recovery(
            &record.profile.id,
            &new_password_hash,
            &new_recovery_hash,
            &now,
            None,
        )?;

        self.storage.append_audit_log(&AuditLogEntry {
            id: Uuid::now_v7().to_string(),
            workspace_id: None,
            plan_id: None,
            actor_user_id: Some(record.profile.id.clone()),
            action: "auth.admin_password_reset".to_string(),
            detail_json: serde_json::json!({ "email": email, "via": "cli_admin" }).to_string(),
            ip_address: None,
            created_at: now,
        })?;

        Ok(PasswordRecoveryResult {
            user: record.profile,
            new_recovery_key,
            sessions_revoked: true,
        })
    }

    fn issue_session_tokens(
        &self,
        user: &UserProfile,
        precondition: Precondition<'_>,
        device_label: Option<String>,
        ip_address: Option<String>,
    ) -> Result<AuthTokenPair, ServiceError> {
        let secret = load_or_create_jwt_secret(
            &self.config.auth.jwt_secret_env,
            &self.config.auth.jwt_secret_file,
        )?;
        let session_id = Uuid::now_v7().to_string();
        let ttl_secs = i64::try_from(self.config.auth.access_token_ttl_mins.saturating_mul(60))
            .unwrap_or(3_600);
        let access_token = sign_hs256_jwt(user, Some(&session_id), None, ttl_secs, &secret)?;
        let refresh_token = generate_refresh_token();
        let refresh_hash = sha256_hex(&refresh_token);

        let now = Utc::now();
        let refresh_days = i64::try_from(self.config.auth.refresh_token_ttl_days).unwrap_or(30);
        let expires_at = (now + Duration::days(refresh_days)).to_rfc3339();

        let session = AuthSessionRecord {
            id: session_id,
            user_id: user.id.clone(),
            refresh_hash,
            device_label,
            ip_address,
            expires_at,
            revoked_at: None,
            created_at: now.to_rfc3339(),
        };
        self.storage.create_session(&session, precondition)?;

        Ok(AuthTokenPair {
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in_secs: self.config.auth.access_token_ttl_mins.saturating_mul(60),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppConfig;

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

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn recovery_key_format_and_normalization_work() -> Result<(), Box<dyn std::error::Error>> {
        let key = generate_recovery_key();
        assert!(key.starts_with("XPL-"));
        let norm1 = normalize_recovery_key(&key)?;
        let lower_no_dash = key.to_ascii_lowercase().replace('-', " ");
        let norm2 = normalize_recovery_key(&lower_no_dash)?;
        assert_eq!(norm1, norm2);
        assert_eq!(norm1.len(), 25);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn owner_setup_login_refresh_rotation_and_recovery_flow(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (_dir, svc) = test_service(false)?;

        // 초기 상태: needs_setup == true, Google 없음
        let status = svc.auth_status()?;
        assert!(status.needs_setup);
        assert_eq!(status.auth_providers, vec!["password"]);
        assert_eq!(status.recovery_method, "recovery_key");

        // 1. 최초 Owner 생성
        let created = svc.setup_initial_owner(SetupOwnerInput {
            email: "Owner@Corp.KR".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "대표 관리자".to_string(),
            workspace_name: Some("핵심본부".to_string()),
            device_label: Some("unit-test".to_string()),
            ip_address: Some("127.0.0.1".to_string()),
        })?;
        assert_eq!(created.user.email, "owner@corp.kr");
        assert!(created.recovery_key.starts_with("XPL-"));
        assert!(!svc.auth_status()?.needs_setup);

        // 2. 중복 /setup 차단
        let dup_setup = svc.setup_initial_owner(SetupOwnerInput {
            email: "second@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "두번째".to_string(),
            workspace_name: None,
            device_label: None,
            ip_address: None,
        });
        assert!(matches!(
            dup_setup,
            Err(ServiceError::Storage(StorageError::Conflict(_)))
        ));

        // 3. 초대 전용 모드에서 초대 토큰 없는 가입 차단
        let blocked_signup = svc.signup(SignupInput {
            email: "outsider@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            display_name: "외부인".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        });
        assert!(matches!(blocked_signup, Err(ServiceError::Forbidden(_))));

        // 4. 로그인 + Bearer JWT 검증 + Refresh 회전(재사용 차단)
        let logged_in = svc.login(LoginInput {
            email: "owner@corp.kr".to_string(),
            password: "strong-password-123".to_string(),
            device_label: None,
            ip_address: None,
        })?;
        let me = svc.verify_access_token(&logged_in.tokens.access_token)?;
        assert_eq!(me.id, created.user.id);

        let rotated = svc.refresh_session(&logged_in.tokens.refresh_token, None, None)?;
        let replay = svc.refresh_session(&logged_in.tokens.refresh_token, None, None);
        assert!(matches!(replay, Err(ServiceError::Unauthorized(_))));

        // 5. 1줄 복구 키로 비밀번호 재설정 + 기존 세션 일괄 폐기 + 복구 키 회전 검증
        let recovered = svc.recover_password(RecoverPasswordInput {
            email: "owner@corp.kr".to_string(),
            recovery_key: created.recovery_key.to_ascii_lowercase().replace('-', ""),
            new_password: "brand-new-password-456".to_string(),
            ip_address: Some("127.0.0.1".to_string()),
        })?;
        assert_ne!(recovered.new_recovery_key, created.recovery_key);

        // 이전 세션의 리프레시 토큰은 전부 무효화되어야 함
        assert!(matches!(
            svc.refresh_session(&rotated.tokens.refresh_token, None, None),
            Err(ServiceError::Unauthorized(_))
        ));

        // 이전 비밀번호와 이전 복구 키는 더 이상 작동하지 않아야 함
        assert!(matches!(
            svc.login(LoginInput {
                email: "owner@corp.kr".to_string(),
                password: "strong-password-123".to_string(),
                device_label: None,
                ip_address: None,
            }),
            Err(ServiceError::Unauthorized(_))
        ));
        assert!(matches!(
            svc.recover_password(RecoverPasswordInput {
                email: "owner@corp.kr".to_string(),
                recovery_key: created.recovery_key,
                new_password: "another-password-789".to_string(),
                ip_address: None,
            }),
            Err(ServiceError::Unauthorized(_))
        ));

        // 새 비밀번호로 로그인 성공
        let re_login = svc.login(LoginInput {
            email: "owner@corp.kr".to_string(),
            password: "brand-new-password-456".to_string(),
            device_label: None,
            ip_address: None,
        })?;
        assert_eq!(re_login.user.id, created.user.id);

        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert_eq! for verification"
    )]
    fn setup_and_signup_respect_locale_and_default_workspace_naming(
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            locale_from_accept_language(Some("en-US,en;q=0.9,ko;q=0.8")),
            Some("en")
        );
        assert_eq!(
            locale_from_accept_language(Some("ko-KR,ko;q=0.9")),
            Some("ko")
        );
        assert_eq!(
            format_default_workspace_name("Alex Kim", "en"),
            "Alex Kim's Workspace"
        );
        assert_eq!(format_default_workspace_name("", "en"), "My Workspace");
        assert_eq!(
            format_default_workspace_name("김철수", "ko"),
            "김철수의 워크스페이스"
        );
        assert_eq!(format_default_workspace_name("", "ko"), "내 워크스페이스");

        let (_dir, svc) = test_service(true)?;
        let owner = svc.setup_initial_owner_with_locale(
            SetupOwnerInput {
                email: "alex@acme.io".to_string(),
                password: "strong-password-123".to_string(),
                display_name: "Alex Kim".to_string(),
                workspace_name: None,
                device_label: None,
                ip_address: None,
            },
            Some("en"),
        )?;
        assert_eq!(owner.user.locale, "en");
        let workspaces = svc.list_workspaces(&owner.user.id)?;
        assert_eq!(workspaces.len(), 1);
        assert_eq!(workspaces[0].name, "Alex Kim's Workspace");

        let ko_user = svc.signup_with_locale(
            SignupInput {
                email: "kim@acme.io".to_string(),
                password: "strong-password-123".to_string(),
                display_name: "김철수".to_string(),
                invite_token: None,
                device_label: None,
                ip_address: None,
            },
            Some("ko"),
        )?;
        assert_eq!(ko_user.user.locale, "ko");

        let en_user = svc.signup_with_locale(
            SignupInput {
                email: "jane@acme.io".to_string(),
                password: "strong-password-123".to_string(),
                display_name: "Jane Doe".to_string(),
                invite_token: None,
                device_label: None,
                ip_address: None,
            },
            Some("en-US"),
        )?;
        assert_eq!(en_user.user.locale, "en");

        Ok(())
    }
}
