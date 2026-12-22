//! An access JWT stops working as soon as its login session is revoked or expires (`BL-QA-008`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "tests use ? for setup and assert! for verification"
)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use xplanner_domain::ChangePasswordInput;
use xplanner_service::{
    AppConfig, AppService, AuthTokenPair, LoginInput, RecoverPasswordInput, ServiceError,
    SetupOwnerInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const EMAIL: &str = "owner@corp.kr";
const PASSWORD: &str = "owner-password-123";
const NEW_PASSWORD: &str = "replacement-password-456";

struct Fixture {
    dir: tempfile::TempDir,
    svc: AppService,
    owner_id: String,
    recovery_key: String,
    tokens: AuthTokenPair,
}

fn fixture() -> TestResult<Fixture> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.auth.jwt_secret_file = dir.path().join("secrets").join("jwt.key");
    cfg.auth.jwt_secret_env = "XPLAN_TEST_UNSET_JWT_SECRET_ENV".to_string();
    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;
    let owner = svc.setup_initial_owner(SetupOwnerInput {
        email: EMAIL.to_string(),
        password: PASSWORD.to_string(),
        display_name: "Owner".to_string(),
        workspace_name: Some("WS".to_string()),
        device_label: None,
        ip_address: None,
    })?;
    Ok(Fixture {
        dir,
        svc,
        owner_id: owner.user.id,
        recovery_key: owner.recovery_key,
        tokens: owner.tokens,
    })
}

fn login(f: &Fixture) -> TestResult<AuthTokenPair> {
    Ok(f.svc
        .login(LoginInput {
            email: EMAIL.to_string(),
            password: PASSWORD.to_string(),
            device_label: None,
            ip_address: None,
        })?
        .tokens)
}

fn session_id(f: &Fixture, access_token: &str) -> TestResult<String> {
    Ok(f.svc
        .authenticate_bearer(access_token)?
        .session_id
        .ok_or("access token has no session id")?)
}

fn assert_rejected(f: &Fixture, access_token: &str, after_what: &str) {
    let result = f.svc.authenticate_bearer(access_token);
    assert!(
        matches!(result, Err(ServiceError::Unauthorized(_))),
        "access token still accepted after {after_what}: {result:?}"
    );
}

/// Signs `claims` with the server secret, bypassing the issuing code.
fn forge_jwt(f: &Fixture, claims: &serde_json::Value) -> TestResult<String> {
    let secret = std::fs::read_to_string(f.dir.path().join("secrets").join("jwt.key"))?;
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{header}.{body}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.trim().as_bytes())?;
    mac.update(signing_input.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{signature}"))
}

fn claims(sub: &str, sid: Option<&str>) -> serde_json::Value {
    let mut value = serde_json::json!({
        "sub": sub,
        "email": EMAIL,
        "iat": 0,
        "exp": 4_102_444_800_i64,
    });
    if let Some(sid) = sid {
        value["sid"] = serde_json::Value::from(sid);
    }
    value
}

#[test]
fn logout_rejects_that_sessions_access_token_only() -> TestResult {
    let f = fixture()?;
    let other = login(&f)?;
    f.svc.authenticate_bearer(&f.tokens.access_token)?;

    assert!(f.svc.logout(&f.tokens.refresh_token)?);

    assert_rejected(&f, &f.tokens.access_token, "logout");
    f.svc.authenticate_bearer(&other.access_token)?;
    Ok(())
}

#[test]
fn revoking_a_listed_session_rejects_its_access_token() -> TestResult {
    let f = fixture()?;
    let other = login(&f)?;
    let other_id = session_id(&f, &other.access_token)?;

    assert!(f.svc.revoke_session(&f.owner_id, &other_id, None)?);

    assert_rejected(&f, &other.access_token, "session revocation");
    f.svc.authenticate_bearer(&f.tokens.access_token)?;
    Ok(())
}

#[test]
fn password_recovery_rejects_previous_access_tokens() -> TestResult {
    let f = fixture()?;
    f.svc.authenticate_bearer(&f.tokens.access_token)?;

    f.svc.recover_password(RecoverPasswordInput {
        email: EMAIL.to_string(),
        recovery_key: f.recovery_key.clone(),
        new_password: NEW_PASSWORD.to_string(),
        ip_address: None,
    })?;

    assert_rejected(&f, &f.tokens.access_token, "password recovery");
    Ok(())
}

#[test]
fn admin_reset_rejects_previous_access_tokens() -> TestResult {
    let f = fixture()?;
    f.svc.authenticate_bearer(&f.tokens.access_token)?;

    f.svc.admin_reset_password(EMAIL, NEW_PASSWORD)?;

    assert_rejected(&f, &f.tokens.access_token, "admin reset");
    Ok(())
}

#[test]
fn password_change_rejects_other_access_tokens_and_keeps_the_current_one() -> TestResult {
    let f = fixture()?;
    let other = login(&f)?;
    let current_id = session_id(&f, &f.tokens.access_token)?;
    f.svc.authenticate_bearer(&other.access_token)?;

    f.svc.change_password(
        &f.owner_id,
        Some(&current_id),
        &ChangePasswordInput {
            current_password: PASSWORD.to_string(),
            new_password: NEW_PASSWORD.to_string(),
        },
        None,
    )?;

    assert_rejected(&f, &other.access_token, "password change");
    f.svc.authenticate_bearer(&f.tokens.access_token)?;
    Ok(())
}

#[test]
fn refresh_rotation_rejects_the_replaced_access_token() -> TestResult {
    let f = fixture()?;

    let rotated = f.svc.refresh_session(&f.tokens.refresh_token, None, None)?;

    assert_rejected(&f, &f.tokens.access_token, "refresh rotation");
    f.svc.authenticate_bearer(&rotated.tokens.access_token)?;
    Ok(())
}

#[test]
fn an_expired_session_rejects_its_access_token() -> TestResult {
    let f = fixture()?;
    let conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    conn.execute(
        "UPDATE auth_sessions SET expires_at = '2000-01-01T00:00:00+00:00'",
        [],
    )?;

    assert_rejected(&f, &f.tokens.access_token, "session expiry");
    Ok(())
}

#[test]
fn a_token_without_a_session_id_is_rejected() -> TestResult {
    let f = fixture()?;
    let token = forge_jwt(&f, &claims(&f.owner_id, None))?;

    assert_rejected(&f, &token, "issue without sid");
    Ok(())
}

#[test]
fn a_session_id_only_authenticates_its_own_user() -> TestResult {
    let f = fixture()?;
    let own_id = session_id(&f, &f.tokens.access_token)?;
    let conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    conn.execute(
        "INSERT INTO users (id, email, display_name, created_at, updated_at)
         VALUES ('other-user', 'other@corp.kr', 'Other', '2026-12-01', '2026-12-01')",
        [],
    )?;

    f.svc
        .authenticate_bearer(&forge_jwt(&f, &claims(&f.owner_id, Some(&own_id)))?)?;
    let token = forge_jwt(&f, &claims("other-user", Some(&own_id)))?;

    assert_rejected(&f, &token, "sub and session owner mismatch");
    Ok(())
}
