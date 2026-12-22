//! Credential reset must cut off every long-lived credential (`BL-QA-014`), and account entry
//! points must reject ambiguous emails without revealing recovery-key state (`BL-QA-015`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "tests use ? for setup and assert! for verification"
)]

use xplanner_domain::{
    ChangePasswordInput, CreatePatInput, DeviceApproveInput, DeviceInitInput, DevicePollInput,
};
use xplanner_service::{
    AppConfig, AppService, AuthenticatedActor, LoginInput, RecoverPasswordInput, ServiceError,
    SetupOwnerInput, SignupInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const EMAIL: &str = "owner@corp.kr";

struct Fixture {
    dir: tempfile::TempDir,
    svc: AppService,
    owner_id: String,
    recovery_key: String,
}

fn fixture() -> TestResult<Fixture> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.auth.jwt_secret_file = dir.path().join("secrets").join("jwt.key");
    cfg.auth.jwt_secret_env = "XPLAN_TEST_UNSET_JWT_SECRET_ENV".to_string();
    cfg.auth.allow_self_signup = true;
    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;
    let owner = svc.setup_initial_owner(SetupOwnerInput {
        email: EMAIL.to_string(),
        password: "owner-password-123".to_string(),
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
    })
}

fn signed_in(f: &Fixture) -> TestResult<AuthenticatedActor> {
    let login = f.svc.login(LoginInput {
        email: EMAIL.to_string(),
        password: "owner-password-123".to_string(),
        device_label: None,
        ip_address: None,
    })?;
    Ok(f.svc.authenticate_bearer(&login.tokens.access_token)?)
}

fn issue_pat(f: &Fixture) -> TestResult<String> {
    let pat = f.svc.create_pat(
        &signed_in(f)?,
        &CreatePatInput {
            name: "ci".to_string(),
            scopes: None,
            expires_in_days: None,
        },
        None,
    )?;
    Ok(pat.token)
}

fn recover_input(recovery_key: &str) -> RecoverPasswordInput {
    RecoverPasswordInput {
        email: EMAIL.to_string(),
        recovery_key: recovery_key.to_string(),
        new_password: "replacement-password-456".to_string(),
        ip_address: None,
    }
}

#[test]
fn password_recovery_revokes_personal_access_tokens() -> TestResult {
    let f = fixture()?;
    let token = issue_pat(&f)?;
    f.svc.authenticate_bearer(&token)?;

    f.svc.recover_password(recover_input(&f.recovery_key))?;

    let after = f.svc.authenticate_bearer(&token);
    assert!(
        matches!(after, Err(ServiceError::Unauthorized(_))),
        "PAT still accepted after recovery: {after:?}"
    );
    Ok(())
}

#[test]
fn admin_reset_revokes_personal_access_tokens() -> TestResult {
    let f = fixture()?;
    let token = issue_pat(&f)?;

    f.svc
        .admin_reset_password(EMAIL, "replacement-password-456")?;

    let after = f.svc.authenticate_bearer(&token);
    assert!(
        matches!(after, Err(ServiceError::Unauthorized(_))),
        "PAT still accepted after admin reset: {after:?}"
    );
    Ok(())
}

#[test]
fn reset_denies_an_approved_device_that_has_not_collected_its_token() -> TestResult {
    let f = fixture()?;
    let init = f.svc.device_auth_init(&DeviceInitInput {
        device_name: Some("Laptop".to_string()),
        client_type: Some("cli".to_string()),
        requested_scopes: None,
    })?;
    f.svc.device_auth_approve(
        &signed_in(&f)?,
        &DeviceApproveInput {
            numeric_code: init.numeric_code,
            connect_token: Some(init.connect_token.clone()),
        },
        None,
    )?;

    f.svc
        .admin_reset_password(EMAIL, "replacement-password-456")?;

    let polled = f.svc.device_auth_poll(&DevicePollInput {
        connect_token: init.connect_token,
    })?;
    assert_eq!(polled.status, "denied");
    assert_eq!(polled.pat_token, None);
    Ok(())
}

#[test]
fn signup_rejects_ambiguous_email_addresses() -> TestResult {
    let f = fixture()?;
    for email in [
        "x@corp.kr@evil.com",
        "x@evil.com@corp.kr",
        "x@corp.kr.",
        "x@.corp.kr",
    ] {
        let result = f.svc.signup(SignupInput {
            email: email.to_string(),
            password: "signup-password-123".to_string(),
            display_name: "X".to_string(),
            invite_token: None,
            device_label: None,
            ip_address: None,
        });
        assert!(
            matches!(result, Err(ServiceError::Validation(_))),
            "{email} was not rejected"
        );
    }
    Ok(())
}

#[test]
fn recovery_does_not_reveal_that_an_account_has_no_recovery_key() -> TestResult {
    let f = fixture()?;
    let wrong_key = "XPL-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA";
    let message = |result: Result<_, ServiceError>| result.err().map(|e| e.to_string());
    let with_key = message(f.svc.recover_password(recover_input(wrong_key)));

    let conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    conn.execute("UPDATE users SET recovery_key_hash = NULL", [])?;
    let without_key = message(f.svc.recover_password(recover_input(wrong_key)));

    assert!(with_key.is_some());
    assert_eq!(without_key, with_key);
    Ok(())
}

#[test]
fn an_account_stored_with_a_now_rejected_address_can_still_be_reset_and_log_in() -> TestResult {
    let f = fixture()?;
    let conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    conn.execute("UPDATE users SET email = 'owner@corp.kr.'", [])?;

    f.svc
        .admin_reset_password("owner@corp.kr.", "replacement-password-456")?;
    f.svc.login(LoginInput {
        email: "owner@corp.kr.".to_string(),
        password: "replacement-password-456".to_string(),
        device_label: None,
        ip_address: None,
    })?;
    Ok(())
}

#[test]
fn password_change_revokes_tokens_and_devices_but_keeps_the_current_session() -> TestResult {
    let f = fixture()?;
    let session = f.svc.login(LoginInput {
        email: EMAIL.to_string(),
        password: "owner-password-123".to_string(),
        device_label: None,
        ip_address: None,
    })?;
    let token = issue_pat(&f)?;
    let init = f.svc.device_auth_init(&DeviceInitInput {
        device_name: Some("Laptop".to_string()),
        client_type: Some("cli".to_string()),
        requested_scopes: None,
    })?;
    f.svc.device_auth_approve(
        &signed_in(&f)?,
        &DeviceApproveInput {
            numeric_code: init.numeric_code,
            connect_token: Some(init.connect_token.clone()),
        },
        None,
    )?;
    let current = f.svc.authenticate_bearer(&session.tokens.access_token)?;

    f.svc.change_password(
        &f.owner_id,
        current.session_id.as_deref(),
        &ChangePasswordInput {
            current_password: "owner-password-123".to_string(),
            new_password: "replacement-password-456".to_string(),
        },
        None,
    )?;

    let after = f.svc.authenticate_bearer(&token);
    assert!(
        matches!(after, Err(ServiceError::Unauthorized(_))),
        "PAT still accepted after password change: {after:?}"
    );
    let polled = f.svc.device_auth_poll(&DevicePollInput {
        connect_token: init.connect_token,
    })?;
    assert_eq!(polled.status, "denied");
    f.svc
        .refresh_session(&session.tokens.refresh_token, None, None)?;
    Ok(())
}
