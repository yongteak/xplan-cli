//! A credential reset also shuts the doors the account opened for others (`BL-QA-017`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "tests use ? for setup and assert! for verification"
)]

use xplanner_domain::{
    ChangePasswordInput, CreateInviteItem, CreateInvitesInput, CreatePlanShareInput,
    PatchPlanShareInput, PublicShareOpenInput, UpsertInviteLinkInput,
};
use xplanner_service::{
    AppConfig, AppService, CreatePlanInput, RecoverPasswordInput, SetupOwnerInput, SignupInput,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OWNER: &str = "owner@corp.kr";
const MEMBER: &str = "member@corp.kr";

/// What the owner opened to others, next to one share a colleague opened.
struct Fixture {
    _dir: tempfile::TempDir,
    svc: AppService,
    owner_id: String,
    member_id: String,
    recovery_key: String,
    owner_share_id: String,
    owner_share: String,
    member_share: String,
    owner_invite: String,
    owner_link: String,
}

fn invite(email: &str, plan_id: &str, cap_share_create: bool) -> CreateInvitesInput {
    CreateInvitesInput {
        invites: vec![CreateInviteItem {
            email: email.to_string(),
            plan_id: Some(plan_id.to_string()),
            role: "editor".to_string(),
            member_type: Some("member".to_string()),
            cap_cost_view: false,
            cap_share_create,
            cap_export: false,
            cap_baseline_manage: false,
            expires_in_days: Some(7),
        }],
    }
}

fn share() -> CreatePlanShareInput {
    CreatePlanShareInput {
        label: "share".to_string(),
        mode: Some("live".to_string()),
        access_mode: Some("link".to_string()),
        password: None,
        permissions: None,
        screens: None,
        expires_at: None,
        max_views: None,
        include_ws_shortcut: false,
    }
}

fn signup(svc: &AppService, email: &str, invite_token: Option<String>) -> TestResult<String> {
    let joined = svc.signup(SignupInput {
        email: email.to_string(),
        password: "member-password-123".to_string(),
        display_name: "Member".to_string(),
        invite_token,
        device_label: None,
        ip_address: None,
    })?;
    Ok(joined.user.id)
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
        email: OWNER.to_string(),
        password: "owner-password-123".to_string(),
        display_name: "Owner".to_string(),
        workspace_name: Some("WS".to_string()),
        device_label: None,
        ip_address: None,
    })?;
    let owner_id = owner.user.id;
    let ws_id = owner.default_workspace_id.ok_or("missing workspace")?;
    let plan = svc.create_plan(
        &owner_id,
        &CreatePlanInput {
            workspace_id: ws_id.clone(),
            name: "Plan".to_string(),
            visibility: Some("workspace".to_string()),
            start_date: "2026-12-17".to_string(),
            status_date: "2026-12-17".to_string(),
        },
    )?;

    let joining =
        svc.create_invites_batch(&owner_id, &ws_id, &invite(MEMBER, &plan.id, true), None)?;
    let member_id = signup(&svc, MEMBER, Some(joining[0].token.clone()))?;

    let owner_share = svc.create_plan_share(&owner_id, &plan.id, &share(), None)?;
    let member_share = svc.create_plan_share(&member_id, &plan.id, &share(), None)?;
    let pending = svc.create_invites_batch(
        &owner_id,
        &ws_id,
        &invite("outsider@else.kr", &plan.id, false),
        None,
    )?;
    let link = svc.upsert_workspace_invite_link(
        &owner_id,
        &ws_id,
        &UpsertInviteLinkInput {
            enabled: true,
            default_role: None,
            require_approval: None,
            allowed_domains: None,
            max_uses: None,
        },
        None,
    )?;

    Ok(Fixture {
        _dir: dir,
        svc,
        owner_id,
        member_id,
        recovery_key: owner.recovery_key,
        owner_share_id: owner_share.share.id,
        owner_share: owner_share.token,
        member_share: member_share.token,
        owner_invite: pending[0].token.clone(),
        owner_link: link.token.ok_or("missing link token")?,
    })
}

fn opens(f: &Fixture, share_token: &str) -> bool {
    f.svc
        .open_public_share(share_token, &PublicShareOpenInput::default(), None, None)
        .is_ok()
}

fn assert_doors_closed(f: &Fixture) -> TestResult {
    assert!(!opens(f, &f.owner_share), "share still open");
    assert!(opens(f, &f.member_share), "a colleague's share was touched");
    assert!(
        !f.svc.preview_invite_link(&f.owner_link)?.active,
        "invite link still active"
    );
    let redeemed = signup(&f.svc, "outsider@else.kr", Some(f.owner_invite.clone()));
    assert!(redeemed.is_err(), "pending invite still redeemable");
    Ok(())
}

#[test]
fn admin_reset_pauses_shares_and_revokes_invites() -> TestResult {
    let f = fixture()?;

    f.svc.admin_reset_password(OWNER, "operator-password-789")?;

    assert_doors_closed(&f)
}

#[test]
fn key_recovery_pauses_shares_and_revokes_invites() -> TestResult {
    let f = fixture()?;

    f.svc.recover_password(RecoverPasswordInput {
        email: OWNER.to_string(),
        recovery_key: f.recovery_key.clone(),
        new_password: "replacement-password-456".to_string(),
        ip_address: None,
    })?;

    assert_doors_closed(&f)
}

#[test]
fn a_paused_share_can_be_resumed_by_its_owner() -> TestResult {
    let f = fixture()?;
    f.svc.admin_reset_password(OWNER, "operator-password-789")?;

    f.svc.patch_plan_share(
        &f.owner_id,
        &f.owner_share_id,
        &PatchPlanShareInput {
            paused: Some(false),
            ..Default::default()
        },
        None,
    )?;

    assert!(opens(&f, &f.owner_share));
    Ok(())
}

#[test]
fn a_routine_password_change_leaves_shares_and_invites_alone() -> TestResult {
    let f = fixture()?;

    f.svc.change_password(
        &f.member_id,
        None,
        &ChangePasswordInput {
            current_password: "member-password-123".to_string(),
            new_password: "replacement-password-456".to_string(),
        },
        None,
    )?;
    f.svc.change_password(
        &f.owner_id,
        None,
        &ChangePasswordInput {
            current_password: "owner-password-123".to_string(),
            new_password: "replacement-password-456".to_string(),
        },
        None,
    )?;

    assert!(opens(&f, &f.owner_share));
    assert!(f.svc.preview_invite_link(&f.owner_link)?.active);
    signup(&f.svc, "outsider@else.kr", Some(f.owner_invite.clone()))?;
    Ok(())
}
