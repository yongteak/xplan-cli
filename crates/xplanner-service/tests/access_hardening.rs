//! Regression tests for share gates, share expiry, plan owner protection, device approval
//! scope escalation, and JWT secret file permissions.

use std::path::Path;

use chrono::{Duration, FixedOffset, Utc};

use xplanner_domain::{
    CreateInviteItem, CreateInvitesInput, CreatePlanShareInput, DeviceApproveInput,
    DeviceInitInput, DevicePollInput, PatchPlanShareInput, PublicShareOpenInput,
    UpsertPlanMemberInput,
};
use xplanner_service::{
    AppConfig, AppService, AuthenticatedActor, CreatePlanInput, LoginInput, ServiceError,
    SetupOwnerInput, SignupInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    dir: tempfile::TempDir,
    svc: AppService,
    owner_id: String,
    ws_id: String,
    plan_id: String,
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
        email: "owner@corp.kr".to_string(),
        password: "owner-password-123".to_string(),
        display_name: "Owner".to_string(),
        workspace_name: Some("WS".to_string()),
        device_label: None,
        ip_address: None,
    })?;
    let ws_id = owner.default_workspace_id.ok_or("missing ws")?;
    let plan = svc.create_plan(
        &owner.user.id,
        &CreatePlanInput {
            workspace_id: ws_id.clone(),
            name: "Plan".to_string(),
            visibility: Some("workspace".to_string()),
            start_date: "2026-12-17".to_string(),
            status_date: "2026-12-17".to_string(),
        },
    )?;
    Ok(Fixture {
        dir,
        svc,
        owner_id: owner.user.id,
        ws_id,
        plan_id: plan.id,
    })
}

fn share_input(access_mode: &str, expires_at: Option<&str>) -> CreatePlanShareInput {
    CreatePlanShareInput {
        label: "share".to_string(),
        mode: Some("live".to_string()),
        access_mode: Some(access_mode.to_string()),
        password: None,
        permissions: None,
        screens: None,
        expires_at: expires_at.map(str::to_string),
        max_views: None,
        include_ws_shortcut: false,
    }
}

fn set_share_column(db: &Path, share_id: &str, column: &str, value: &str) -> TestResult {
    let conn = rusqlite::Connection::open(db)?;
    conn.execute(
        &format!("UPDATE plan_shares SET {column} = ?1 WHERE id = ?2"),
        rusqlite::params![value, share_id],
    )?;
    Ok(())
}

fn is_unavailable(result: &Result<impl Sized, ServiceError>) -> bool {
    matches!(
        result,
        Err(ServiceError::Gone {
            code: "share_unavailable",
            ..
        })
    )
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test uses ? for setup and assert! for verification"
)]
fn email_code_shares_are_rejected_and_legacy_rows_fail_closed() -> TestResult {
    let fx = fixture()?;
    assert!(matches!(
        fx.svc.create_plan_share(
            &fx.owner_id,
            &fx.plan_id,
            &share_input("email_code", None),
            None
        ),
        Err(ServiceError::Validation(_))
    ));

    let share =
        fx.svc
            .create_plan_share(&fx.owner_id, &fx.plan_id, &share_input("link", None), None)?;
    let open = PublicShareOpenInput::default();
    fx.svc
        .open_public_share(&share.share_token, &open, None, None)?;

    set_share_column(
        &fx.dir.path().join("xplanflow.db"),
        &share.share.id,
        "access_mode",
        "email_code",
    )?;
    assert!(is_unavailable(&fx.svc.open_public_share(
        &share.share_token,
        &open,
        None,
        None
    )));
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test uses ? for setup and assert! for verification"
)]
fn share_expiry_is_parsed_and_normalized_to_utc() -> TestResult {
    let fx = fixture()?;
    assert!(matches!(
        fx.svc.create_plan_share(
            &fx.owner_id,
            &fx.plan_id,
            &share_input("link", Some("next tuesday")),
            None
        ),
        Err(ServiceError::Validation(_))
    ));

    let web_client = fx.svc.create_plan_share(
        &fx.owner_id,
        &fx.plan_id,
        &share_input("link", Some("2099-12-31T23:59:59Z")),
        None,
    )?;
    assert_eq!(
        web_client.share.expires_at.as_deref(),
        Some("2099-12-31T23:59:59Z")
    );

    let offset = fx.svc.create_plan_share(
        &fx.owner_id,
        &fx.plan_id,
        &share_input("link", Some("2099-01-01T09:00:00+09:00")),
        None,
    )?;
    assert_eq!(
        offset.share.expires_at.as_deref(),
        Some("2099-01-01T00:00:00Z")
    );

    let patched = fx.svc.patch_plan_share(
        &fx.owner_id,
        &offset.share.id,
        &PatchPlanShareInput {
            expires_at: Some(Some("2099-06-01T12:00:00-03:00".to_string())),
            ..PatchPlanShareInput::default()
        },
        None,
    )?;
    assert_eq!(patched.expires_at.as_deref(), Some("2099-06-01T15:00:00Z"));
    assert!(matches!(
        fx.svc.patch_plan_share(
            &fx.owner_id,
            &offset.share.id,
            &PatchPlanShareInput {
                expires_at: Some(Some("garbage".to_string())),
                ..PatchPlanShareInput::default()
            },
            None,
        ),
        Err(ServiceError::Validation(_))
    ));

    // Rows stored before normalization: an offset that sorts after "now" as text but is already
    // past, and an unparseable value, must both read as expired.
    let open = PublicShareOpenInput::default();
    let db = fx.dir.path().join("xplanflow.db");
    let past_with_offset = (Utc::now() - Duration::hours(1))
        .with_timezone(&FixedOffset::east_opt(2 * 3600).ok_or("offset")?)
        .to_rfc3339();
    assert!(past_with_offset > Utc::now().to_rfc3339());
    set_share_column(&db, &web_client.share.id, "expires_at", &past_with_offset)?;
    assert!(is_unavailable(&fx.svc.open_public_share(
        &web_client.share_token,
        &open,
        None,
        None
    )));
    set_share_column(&db, &offset.share.id, "expires_at", "garbage")?;
    assert!(is_unavailable(&fx.svc.open_public_share(
        &offset.share_token,
        &open,
        None,
        None
    )));
    Ok(())
}

fn join_workspace(fx: &Fixture, email: &str) -> TestResult<String> {
    let user = fx.svc.signup(SignupInput {
        email: email.to_string(),
        password: "member-password-123".to_string(),
        display_name: email.to_string(),
        invite_token: None,
        device_label: None,
        ip_address: None,
    })?;
    let invites = fx.svc.create_invites_batch(
        &fx.owner_id,
        &fx.ws_id,
        &CreateInvitesInput {
            invites: vec![CreateInviteItem {
                email: email.to_string(),
                plan_id: None,
                role: "editor".to_string(),
                member_type: None,
                cap_cost_view: false,
                cap_share_create: false,
                cap_export: false,
                cap_baseline_manage: false,
                expires_in_days: Some(7),
            }],
        },
        None,
    )?;
    let token = &invites.first().ok_or("missing invite")?.token;
    fx.svc.accept_invite_token(&user.user.id, token, None)?;
    Ok(user.user.id)
}

fn role(role: &str) -> UpsertPlanMemberInput {
    UpsertPlanMemberInput {
        role: Some(role.to_string()),
        ..UpsertPlanMemberInput::default()
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test uses ? for setup and assert! for verification"
)]
fn plan_admin_cannot_demote_or_remove_plan_owner() -> TestResult {
    let fx = fixture()?;
    let co_owner = join_workspace(&fx, "co-owner@corp.kr")?;
    let admin = join_workspace(&fx, "admin@corp.kr")?;
    fx.svc
        .upsert_plan_member(&fx.owner_id, &fx.plan_id, &co_owner, &role("owner"), None)?;
    fx.svc
        .upsert_plan_member(&fx.owner_id, &fx.plan_id, &admin, &role("admin"), None)?;

    assert!(matches!(
        fx.svc
            .upsert_plan_member(&admin, &fx.plan_id, &co_owner, &role("viewer"), None),
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        fx.svc
            .delete_plan_member(&admin, &fx.plan_id, &co_owner, None),
        Err(ServiceError::Forbidden(_))
    ));

    let demoted =
        fx.svc
            .upsert_plan_member(&fx.owner_id, &fx.plan_id, &co_owner, &role("editor"), None)?;
    assert_eq!(demoted.role, "editor");
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test uses ? for setup and assert! for verification"
)]
fn pat_approver_cannot_grant_scopes_beyond_its_own() -> TestResult {
    let fx = fixture()?;
    let init = fx.svc.device_auth_init(&DeviceInitInput {
        device_name: Some("Laptop".to_string()),
        client_type: Some("cli".to_string()),
        requested_scopes: Some(vec!["read".to_string(), "admin".to_string()]),
    })?;
    let approve = DeviceApproveInput {
        numeric_code: init.numeric_code.clone(),
        connect_token: Some(init.connect_token.clone()),
    };
    let login = fx.svc.login(LoginInput {
        email: "owner@corp.kr".to_string(),
        password: "owner-password-123".to_string(),
        device_label: None,
        ip_address: None,
    })?;
    let session = fx.svc.authenticate_bearer(&login.tokens.access_token)?;
    let write_pat = AuthenticatedActor {
        pat_scopes: Some(vec!["read".to_string(), "write".to_string()]),
        ..session.clone()
    };
    assert!(matches!(
        fx.svc.device_auth_approve(&write_pat, &approve, None),
        Err(ServiceError::Forbidden(_))
    ));
    let poll = DevicePollInput {
        connect_token: init.connect_token.clone(),
    };
    assert_eq!(fx.svc.device_auth_poll(&poll)?.status, "pending");

    let admin_pat = AuthenticatedActor {
        pat_scopes: Some(vec!["admin".to_string()]),
        ..session
    };
    assert!(
        fx.svc
            .device_auth_approve(&admin_pat, &approve, None)?
            .approved
    );
    Ok(())
}

#[cfg(unix)]
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "test uses ? for setup and assert! for verification"
)]
fn generated_jwt_secret_file_is_owner_only() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture()?;
    let mode = std::fs::metadata(fx.dir.path().join("secrets").join("jwt.key"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "JWT secret must not be group or world readable"
    );
    Ok(())
}
