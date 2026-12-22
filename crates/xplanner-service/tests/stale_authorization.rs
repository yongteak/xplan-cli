//! A credential write that was authorized before a password reset must not land after it (`BL-QA-016`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "tests use ? for setup and assert! for verification"
)]

use std::thread;
use std::time::Duration;

use rusqlite::TransactionBehavior;
use xplanner_domain::{
    ChangePasswordInput, CreatePatInput, DeviceApproveInput, DeviceInitInput,
    RotateRecoveryKeyInput,
};
use xplanner_service::{
    AppConfig, AppService, AuthenticatedActor, LoginInput, RecoverPasswordInput, ServiceError,
    SetupOwnerInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const EMAIL: &str = "owner@corp.kr";
const PASSWORD: &str = "owner-password-123";

struct Fixture {
    dir: tempfile::TempDir,
    svc: AppService,
    owner_id: String,
    recovery_key: String,
    access_token: String,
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
        access_token: owner.tokens.access_token,
    })
}

/// Commits `reset_sql` after `request` has read the old state and is waiting for the write lock,
/// the way a reset from another process lands in the middle of a request.
fn commit_during<T: Send>(
    f: &Fixture,
    reset_sql: &str,
    request: impl FnOnce() -> T + Send,
) -> TestResult<T> {
    let mut conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(reset_sql, [])?;
    thread::scope(|scope| {
        let pending = scope.spawn(request);
        thread::sleep(Duration::from_millis(1500));
        tx.commit()?;
        Ok(pending.join().map_err(|_| "request thread panicked")?)
    })
}

const RESET_PASSWORD_SQL: &str = "UPDATE users SET password_hash = 'replaced-by-reset'";

fn count(f: &Fixture, sql: &str) -> TestResult<i64> {
    let conn = rusqlite::Connection::open(f.dir.path().join("xplanflow.db"))?;
    Ok(conn.query_row(sql, [], |row| row.get(0))?)
}

fn actor_then_reset(f: &Fixture) -> TestResult<AuthenticatedActor> {
    let actor = f.svc.authenticate_bearer(&f.access_token)?;
    f.svc.admin_reset_password(EMAIL, "operator-password-789")?;
    Ok(actor)
}

fn is_unauthorized(result: &Result<impl Sized, ServiceError>) -> bool {
    matches!(result, Err(ServiceError::Unauthorized(_)))
}

#[test]
fn a_reset_between_authentication_and_pat_issue_leaves_no_token() -> TestResult {
    let f = fixture()?;
    let actor = actor_then_reset(&f)?;

    let issued = f.svc.create_pat(
        &actor,
        &CreatePatInput {
            name: "late".to_string(),
            scopes: None,
            expires_in_days: None,
        },
        None,
    );

    assert!(is_unauthorized(&issued), "PAT issued after reset");
    assert_eq!(count(&f, "SELECT COUNT(*) FROM personal_access_tokens")?, 0);
    Ok(())
}

#[test]
fn a_reset_between_authentication_and_device_approval_leaves_no_token() -> TestResult {
    let f = fixture()?;
    let init = f.svc.device_auth_init(&DeviceInitInput {
        device_name: Some("Laptop".to_string()),
        client_type: Some("cli".to_string()),
        requested_scopes: None,
    })?;
    let actor = actor_then_reset(&f)?;

    let approved = f.svc.device_auth_approve(
        &actor,
        &DeviceApproveInput {
            numeric_code: init.numeric_code,
            connect_token: Some(init.connect_token),
        },
        None,
    );

    assert!(is_unauthorized(&approved), "device approved after reset");
    assert_eq!(count(&f, "SELECT COUNT(*) FROM personal_access_tokens")?, 0);
    Ok(())
}

#[test]
fn a_login_that_verified_the_old_password_gets_no_session() -> TestResult {
    let f = fixture()?;
    let before = count(&f, "SELECT COUNT(*) FROM auth_sessions")?;

    let login = commit_during(&f, RESET_PASSWORD_SQL, || {
        f.svc.login(LoginInput {
            email: EMAIL.to_string(),
            password: PASSWORD.to_string(),
            device_label: None,
            ip_address: None,
        })
    })?;

    assert!(is_unauthorized(&login), "session issued after reset");
    assert_eq!(count(&f, "SELECT COUNT(*) FROM auth_sessions")?, before);
    Ok(())
}

#[test]
fn a_password_change_cannot_overwrite_a_reset() -> TestResult {
    let f = fixture()?;

    let changed = commit_during(&f, RESET_PASSWORD_SQL, || {
        f.svc.change_password(
            &f.owner_id,
            None,
            &ChangePasswordInput {
                current_password: PASSWORD.to_string(),
                new_password: "attacker-password-123".to_string(),
            },
            None,
        )
    })?;

    assert!(is_unauthorized(&changed), "reset was overwritten");
    assert_eq!(
        count(
            &f,
            "SELECT COUNT(*) FROM users WHERE password_hash = 'replaced-by-reset'"
        )?,
        1
    );
    Ok(())
}

#[test]
fn a_recovery_key_rotation_cannot_land_after_a_reset() -> TestResult {
    let f = fixture()?;

    let rotated = commit_during(&f, RESET_PASSWORD_SQL, || {
        f.svc.rotate_recovery_key(
            &f.owner_id,
            &RotateRecoveryKeyInput {
                current_password: PASSWORD.to_string(),
            },
            None,
        )
    })?;

    assert!(is_unauthorized(&rotated), "recovery key issued after reset");
    Ok(())
}

#[test]
fn a_recovery_with_the_replaced_key_cannot_overwrite_a_reset() -> TestResult {
    let f = fixture()?;

    let recovered = commit_during(
        &f,
        "UPDATE users SET password_hash = 'replaced-by-reset', recovery_key_hash = 'replaced'",
        || {
            f.svc.recover_password(RecoverPasswordInput {
                email: EMAIL.to_string(),
                recovery_key: f.recovery_key.clone(),
                new_password: "attacker-password-123".to_string(),
                ip_address: None,
            })
        },
    )?;

    assert!(is_unauthorized(&recovered), "reset was overwritten");
    Ok(())
}
