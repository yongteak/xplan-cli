//! A plan WebSocket stays open only while the same credential could open it again (`BL-QA-016`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "tests use ? for setup and assert! for verification"
)]

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use xplanner_api::build_router;
use xplanner_domain::{
    CreateInviteItem, CreateInvitesInput, CreatePatInput, CreateStakeholderInput,
};
use xplanner_service::{AppConfig, AppService, CreatePlanInput, SetupOwnerInput, SignupInput};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

const EMAIL: &str = "owner@corp.kr";

struct Fixture {
    dir: tempfile::TempDir,
    svc: AppService,
    addr: SocketAddr,
    owner_id: String,
    workspace_id: String,
    plan_id: String,
    access_token: String,
    refresh_token: String,
}

async fn fixture() -> TestResult<Fixture> {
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
    let workspace_id = owner.default_workspace_id.ok_or("missing workspace")?;
    let plan = svc.create_plan(
        &owner.user.id,
        &CreatePlanInput {
            workspace_id: workspace_id.clone(),
            name: "Plan".to_string(),
            visibility: Some("workspace".to_string()),
            start_date: "2026-12-17".to_string(),
            status_date: "2026-12-17".to_string(),
        },
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(svc.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok(Fixture {
        dir,
        svc,
        addr,
        owner_id: owner.user.id,
        workspace_id,
        plan_id: plan.id,
        access_token: owner.tokens.access_token,
        refresh_token: owner.tokens.refresh_token,
    })
}

async fn connect(f: &Fixture, token: &str) -> TestResult<Socket> {
    let url = format!(
        "ws://{}/api/v2/plans/{}/ws?token={token}",
        f.addr, f.plan_id
    );
    let (mut socket, _) = connect_async(url).await?;
    // The pong proves that the server loop, and so its event subscription, is running.
    socket.send(Message::Ping("ready".into())).await?;
    assert!(matches!(next(&mut socket).await?, Message::Pong(_)));
    Ok(socket)
}

async fn next(socket: &mut Socket) -> TestResult<Message> {
    let message = tokio::time::timeout(Duration::from_secs(600), socket.next()).await?;
    Ok(message.ok_or("socket ended without a close frame")??)
}

fn publish(f: &Fixture) -> TestResult {
    f.svc.create_stakeholder(
        &f.plan_id,
        &f.owner_id,
        &CreateStakeholderInput {
            id: None,
            name: "Stakeholder".to_string(),
            org: String::new(),
            role: String::new(),
            interest: None,
            influence: None,
            email: None,
            memo: None,
        },
    )?;
    Ok(())
}

async fn assert_closed_without_the_event(f: &Fixture, mut socket: Socket) -> TestResult {
    publish(f)?;
    let message = next(&mut socket).await?;
    assert!(
        matches!(message, Message::Close(_)),
        "revoked socket received {message:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_valid_socket_receives_events_and_a_logged_out_one_is_closed() -> TestResult {
    let f = fixture().await?;
    let mut socket = connect(&f, &f.access_token).await?;
    publish(&f)?;
    assert!(matches!(next(&mut socket).await?, Message::Text(_)));

    f.svc.logout(&f.refresh_token)?;

    assert_closed_without_the_event(&f, socket).await
}

#[tokio::test]
async fn revoking_a_pat_closes_its_socket() -> TestResult {
    let f = fixture().await?;
    let pat = f.svc.create_pat(
        &f.svc.authenticate_bearer(&f.access_token)?,
        &CreatePatInput {
            name: "watcher".to_string(),
            scopes: None,
            expires_in_days: None,
        },
        None,
    )?;
    let socket = connect(&f, &pat.token).await?;

    f.svc.revoke_pat(&f.owner_id, &pat.pat.id, None)?;

    assert_closed_without_the_event(&f, socket).await
}

#[tokio::test]
async fn removing_the_member_closes_their_socket() -> TestResult {
    let f = fixture().await?;
    let member = f.svc.signup(SignupInput {
        email: "member@corp.kr".to_string(),
        password: "member-password-123".to_string(),
        display_name: "Member".to_string(),
        invite_token: None,
        device_label: None,
        ip_address: None,
    })?;
    let invites = f.svc.create_invites_batch(
        &f.owner_id,
        &f.workspace_id,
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
    f.svc
        .accept_invite_token(&member.user.id, &invites[0].token, None)?;
    let socket = connect(&f, &member.tokens.access_token).await?;

    f.svc
        .remove_workspace_member(&f.owner_id, &f.workspace_id, &member.user.id, None)?;

    assert_closed_without_the_event(&f, socket).await
}

#[tokio::test]
async fn a_failed_check_closes_the_socket_without_claiming_revocation() -> TestResult {
    let f = fixture().await?;
    let mut socket = connect(&f, &f.access_token).await?;

    // Not UTF-8, so loading the signing secret fails.
    std::fs::write(f.dir.path().join("secrets").join("jwt.key"), [0xff_u8; 32])?;
    publish(&f)?;

    let message = next(&mut socket).await?;
    assert!(
        matches!(&message, Message::Close(Some(frame)) if frame.code == CloseCode::Error),
        "socket received {message:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_password_reset_closes_an_idle_socket() -> TestResult {
    let f = fixture().await?;
    let mut socket = connect(&f, &f.access_token).await?;
    // Several re-checks pass while the clock runs, and the socket must survive all of them.
    tokio::time::sleep(Duration::from_secs(60)).await;
    publish(&f)?;
    assert!(matches!(next(&mut socket).await?, Message::Text(_)));

    f.svc.admin_reset_password(EMAIL, "operator-password-789")?;

    let message = next(&mut socket).await?;
    assert!(
        matches!(message, Message::Close(_)),
        "idle socket received {message:?}"
    );
    Ok(())
}
