//! Live HTTP regression tests for rate-limit keys, PAT scope escalation, and upload body limits.

use std::fmt::Write as _;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xplanner_api::build_router;
use xplanner_domain::CreatePatInput;
use xplanner_service::{AppConfig, AppService, CreatePlanInput, SetupOwnerInput};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    _dir: tempfile::TempDir,
    addr: SocketAddr,
    owner_bearer: String,
    write_pat_bearer: String,
    workspace_id: String,
    plan_id: String,
    server: tokio::task::JoinHandle<()>,
}

async fn spawn_server(max_file_size_mb: u64) -> TestResult<Fixture> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".to_string();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.storage.local.thumb_cache_dir = dir.path().join("thumbs");
    cfg.storage.media.public_base_url.clear();
    cfg.storage.max_file_size_mb = max_file_size_mb;
    cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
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
    let workspace_id = owner.default_workspace_id.clone().ok_or("missing ws")?;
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
    let write_pat = svc.create_pat(
        &svc.authenticate_bearer(&owner.tokens.access_token)?,
        &CreatePatInput {
            name: "readwrite".to_string(),
            scopes: Some(vec!["read".to_string(), "write".to_string()]),
            expires_in_days: Some(30),
        },
        None,
    )?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(svc);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok(Fixture {
        _dir: dir,
        addr,
        owner_bearer: format!("Bearer {}", owner.tokens.access_token),
        write_pat_bearer: format!("Bearer {}", write_pat.token),
        workspace_id,
        plan_id: plan.id,
        server,
    })
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) -> TestResult<(u16, String)> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(
        head,
        "Content-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    // The server may answer and close before reading an oversized body.
    let _ = stream.write_all(body).await;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (resp_head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = resp_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_string()))
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> TestResult<(u16, String)> {
    send(
        addr,
        method,
        path,
        headers,
        "application/json",
        body.as_bytes(),
    )
    .await
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP integration test uses assertions to verify rate limiting"
)]
async fn rotating_x_forwarded_for_does_not_bypass_login_rate_limit() -> TestResult {
    let fx = spawn_server(50).await?;
    let body = r#"{"email":"owner@corp.kr","password":"wrong-password"}"#;
    let mut statuses = Vec::new();
    for i in 0..21 {
        let spoofed = format!("203.0.113.{i}");
        let (status, _) = send_json(
            fx.addr,
            "POST",
            "/api/v2/auth/login",
            &[("X-Forwarded-For", &spoofed), ("X-Real-IP", &spoofed)],
            body,
        )
        .await?;
        statuses.push(status);
    }
    assert!(statuses[..20].iter().all(|&s| s == 401), "{statuses:?}");
    assert_eq!(statuses[20], 429, "{statuses:?}");
    fx.server.abort();
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP integration test uses assertions to verify rate limiting"
)]
async fn account_delete_cancel_password_check_is_rate_limited() -> TestResult {
    let fx = spawn_server(50).await?;
    let body = r#"{"email":"owner@corp.kr","password":"wrong-password"}"#;
    let mut statuses = Vec::new();
    for _ in 0..21 {
        let (status, _) = send_json(
            fx.addr,
            "POST",
            "/api/v2/auth/account/delete-cancel",
            &[],
            body,
        )
        .await?;
        statuses.push(status);
    }
    assert!(statuses[..20].iter().all(|&s| s == 401), "{statuses:?}");
    assert_eq!(statuses[20], 429, "{statuses:?}");
    fx.server.abort();
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP integration test uses assertions to verify PAT scopes"
)]
async fn write_pat_cannot_issue_invites_or_approve_devices_but_session_can() -> TestResult {
    let fx = spawn_server(50).await?;
    let invites_path = format!("/api/v2/workspaces/{}/invites", fx.workspace_id);
    let invite_body = r#"{"invites":[{"email":"new-admin@corp.kr","role":"admin"}]}"#;

    let (pat_invite, _) = send_json(
        fx.addr,
        "POST",
        &invites_path,
        &[("Authorization", &fx.write_pat_bearer)],
        invite_body,
    )
    .await?;
    assert_eq!(pat_invite, 403);

    let (pat_approve, _) = send_json(
        fx.addr,
        "POST",
        "/api/v2/auth/device/approve",
        &[("Authorization", &fx.write_pat_bearer)],
        r#"{"numericCode":"123456"}"#,
    )
    .await?;
    assert_eq!(pat_approve, 403);

    let (pat_link, _) = send_json(
        fx.addr,
        "PUT",
        &format!("/api/v2/workspaces/{}/invite-link", fx.workspace_id),
        &[("Authorization", &fx.write_pat_bearer)],
        r#"{"enabled":true,"defaultRole":"admin"}"#,
    )
    .await?;
    assert_eq!(pat_link, 403);

    let (session_invite, body) = send_json(
        fx.addr,
        "POST",
        &invites_path,
        &[("Authorization", &fx.owner_bearer)],
        invite_body,
    )
    .await?;
    assert_eq!(session_invite, 201, "{body}");
    fx.server.abort();
    Ok(())
}

fn multipart_upload(boundary: &str, file_len: usize) -> Vec<u8> {
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.pdf\"\r\nContent-Type: application/pdf\r\n\r\n"
    )
    .into_bytes();
    body.extend(std::iter::repeat_n(b'a', file_len));
    body.extend(format!("\r\n--{boundary}--\r\n").into_bytes());
    body
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP integration test uses assertions to verify upload body limits"
)]
async fn attachment_upload_body_limit_follows_configured_max_file_size() -> TestResult {
    let fx = spawn_server(4).await?;
    let path = format!("/api/v2/plans/{}/attachments", fx.plan_id);
    let boundary = "xplanflowboundary";
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let auth = [("Authorization", fx.owner_bearer.as_str())];

    let (above_axum_default, body) = send(
        fx.addr,
        "POST",
        &path,
        &auth,
        &content_type,
        &multipart_upload(boundary, 3 * 1024 * 1024),
    )
    .await?;
    assert_eq!(above_axum_default, 201, "{body}");

    let (above_configured_max, body) = send(
        fx.addr,
        "POST",
        &path,
        &auth,
        &content_type,
        &multipart_upload(boundary, 6 * 1024 * 1024),
    )
    .await?;
    assert_eq!(above_configured_max, 413, "{body}");
    fx.server.abort();
    Ok(())
}
