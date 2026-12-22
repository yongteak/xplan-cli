use std::fmt::Write as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xplanner_api::build_router;
use xplanner_service::{AppConfig, AppService};

async fn raw_http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), Box<dyn std::error::Error>> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        let _ = write!(req, "Content-Length: {}\r\n", payload.len());
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (head, body_part) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body_part.to_string()))
}

async fn request_json(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    expected_status: u16,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let (status, raw) = raw_http_request(addr, method, path, extra_headers, body).await?;
    if status != expected_status {
        return Err(
            format!("{method} {path} expected {expected_status}, got {status}: {raw}").into(),
        );
    }
    Ok(serde_json::from_str(&raw)?)
}

async fn assert_signup_locale(
    addr: std::net::SocketAddr,
    accept_language: &str,
    body: &str,
    expected_locale: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let signup_json = request_json(
        addr,
        "POST",
        "/api/v2/auth/signup",
        &[("Accept-Language", accept_language)],
        Some(body),
        201,
    )
    .await?;
    if signup_json["user"]["locale"] != expected_locale {
        return Err(format!("expected user locale {expected_locale}, got {signup_json}").into());
    }
    if !signup_json["defaultWorkspaceId"].is_null() {
        return Err(format!("expected null defaultWorkspaceId, got {signup_json}").into());
    }
    let auth = format!(
        "Bearer {}",
        signup_json["tokens"]["accessToken"]
            .as_str()
            .ok_or("signup token missing")?
    );
    let me = request_json(
        addr,
        "GET",
        "/api/v2/auth/me",
        &[("Authorization", &auth)],
        None,
        200,
    )
    .await?;
    if me["locale"] != expected_locale {
        return Err(format!("expected /auth/me locale {expected_locale}, got {me}").into());
    }
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP integration test uses assertions to verify locale-aware workspace naming"
)]
async fn http_setup_and_signup_localize_default_workspace_and_allow_rename(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".to_string();
    cfg.database.sqlite.path = dir.path().join("xplanner.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
    cfg.auth.allow_self_signup = true;
    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(svc);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. POST /api/v2/auth/setup falls back to Accept-Language when body locale is omitted
    let setup_json = request_json(
        addr,
        "POST",
        "/api/v2/auth/setup",
        &[("Accept-Language", "en-US,en;q=0.9")],
        Some(r#"{"email":"owner@example.com","password":"Password123!","displayName":"Alice Owner"}"#),
        201,
    )
    .await?;
    assert_eq!(setup_json["user"]["locale"], "en");
    let owner_auth = format!(
        "Bearer {}",
        setup_json["tokens"]["accessToken"]
            .as_str()
            .ok_or("owner token missing")?
    );
    let owner_ws_id = setup_json["defaultWorkspaceId"]
        .as_str()
        .ok_or("owner ws missing")?;

    let ws_list = request_json(
        addr,
        "GET",
        "/api/v2/workspaces",
        &[("Authorization", &owner_auth)],
        None,
        200,
    )
    .await?;
    assert_eq!(ws_list[0]["name"], "Alice Owner's Workspace");

    // Verify created default workspace remains a normal renamable workspace
    let patched_ws = request_json(
        addr,
        "PATCH",
        &format!("/api/v2/workspaces/{owner_ws_id}"),
        &[("Authorization", &owner_auth)],
        Some(r#"{"name":"Platform Delivery"}"#),
        200,
    )
    .await?;
    assert_eq!(patched_ws["name"], "Platform Delivery");

    // 2. Explicit body locale overrides Accept-Language and persists users.locale
    assert_signup_locale(
        addr,
        "ko-KR,ko;q=0.9",
        r#"{"email":"bob@example.com","password":"Password123!","displayName":"Bob En","locale":"en"}"#,
        "en",
    )
    .await?;

    // 3. Explicit Korean locale overrides Accept-Language: en-US
    assert_signup_locale(
        addr,
        "en-US",
        r#"{"email":"chulsoo@example.com","password":"Password123!","displayName":"김철수","locale":"ko"}"#,
        "ko",
    )
    .await?;

    // 4. Fallback to Accept-Language when body locale is omitted
    assert_signup_locale(
        addr,
        "en-GB,en;q=0.8",
        r#"{"email":"claire@example.com","password":"Password123!","displayName":"Claire"}"#,
        "en",
    )
    .await?;

    server_task.abort();
    Ok(())
}
