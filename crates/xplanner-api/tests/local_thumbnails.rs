//! Live HTTP integration tests for pure-Rust local thumbnails (`BL-CLI-030`).

use std::io::Cursor;

use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, ImageReader, Rgba, RgbaImage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xplanner_api::build_router;
use xplanner_domain::AttachmentEntityType;
use xplanner_service::{
    AppConfig, AppService, CreatePlanInput, SetupOwnerInput, UploadAttachmentInput,
};

struct RawHttpResponse {
    status: u16,
    headers_lower: String,
    body: Vec<u8>,
}

async fn raw_get(
    addr: std::net::SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<RawHttpResponse, Box<dyn std::error::Error>> {
    use std::fmt::Write;
    let mut stream = TcpStream::connect(addr).await?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;

    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response without header separator")?;
    let head = String::from_utf8_lossy(&buf[..split_pos]).into_owned();
    let body = buf[split_pos + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(RawHttpResponse {
        status,
        headers_lower: head.to_ascii_lowercase(),
        body,
    })
}

fn header_value<'a>(headers_lower: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("{name}:");
    headers_lower
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::trim))
}

fn make_png(width: u32, height: u32, alpha: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let img = RgbaImage::from_fn(width, height, |x, y| {
        let r = u8::try_from((x * 255) / width.max(1)).unwrap_or(0);
        let g = u8::try_from((y * 255) / height.max(1)).unwrap_or(0);
        Rgba([r, g, 96, alpha])
    });
    let mut out = Vec::new();
    PngEncoder::new(&mut out).write_image(img.as_raw(), width, height, ColorType::Rgba8.into())?;
    Ok(out)
}

struct TestServerFixture {
    _dir: tempfile::TempDir,
    addr: std::net::SocketAddr,
    auth_header: String,
    plan_id: String,
    png_id: String,
    svg_id: String,
    server_handle: tokio::task::JoinHandle<()>,
}

async fn spawn_local_thumb_server() -> Result<TestServerFixture, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".to_string();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.storage.local.thumb_cache_dir = dir.path().join("thumbs");
    cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
    cfg.storage.media.public_base_url.clear();

    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;

    let owner = svc.setup_initial_owner(SetupOwnerInput {
        email: "owner@local.test".to_string(),
        password: "StrongPassword123!".to_string(),
        display_name: "Owner".to_string(),
        workspace_name: Some("Local WS".to_string()),
        device_label: None,
        ip_address: None,
    })?;
    let workspace_id = owner
        .default_workspace_id
        .clone()
        .ok_or("missing default workspace id")?;
    let plan = svc.create_plan(
        &owner.user.id,
        &CreatePlanInput {
            workspace_id,
            name: "Thumb Plan".to_string(),
            visibility: Some("workspace".to_string()),
            start_date: "2026-12-17".to_string(),
            status_date: "2026-12-17".to_string(),
        },
    )?;

    let png_bytes = make_png(1000, 500, 255)?;
    let png_meta = svc.upload_plan_attachment(
        &owner.user.id,
        UploadAttachmentInput {
            plan_id: plan.id.clone(),
            entity_type: AttachmentEntityType::Plan,
            entity_id: plan.id.clone(),
            original_name: "hero.png".to_string(),
            mime_type: "image/png".to_string(),
            uploaded_by: Some(owner.user.id.clone()),
            updated_seq: 0,
        },
        &png_bytes,
    )?;

    let svg_meta = svc.upload_plan_attachment(
        &owner.user.id,
        UploadAttachmentInput {
            plan_id: plan.id.clone(),
            entity_type: AttachmentEntityType::Plan,
            entity_id: plan.id.clone(),
            original_name: "diagram.svg".to_string(),
            mime_type: "image/svg+xml".to_string(),
            uploaded_by: Some(owner.user.id.clone()),
            updated_seq: 0,
        },
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = build_router(svc);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok(TestServerFixture {
        _dir: dir,
        addr,
        auth_header: format!("Bearer {}", owner.tokens.access_token),
        plan_id: plan.id,
        png_id: png_meta.id,
        svg_id: svg_meta.id,
        server_handle,
    })
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "HTTP E2E integration test uses ? for setup and assert_eq! for contract verification"
)]
async fn local_thumbnail_endpoint_resizes_caches_returns_304_and_blocks_svg_and_invalid_width(
) -> Result<(), Box<dyn std::error::Error>> {
    let fx = spawn_local_thumb_server().await?;
    let thumb_path = format!(
        "/api/v2/plans/{}/attachments/{}/download?variant=thumb&w=320&fit=scale-down",
        fx.plan_id, fx.png_id
    );

    // 1. First request generates thumbnail and caches on disk
    let first = raw_get(fx.addr, &thumb_path, &[("Authorization", &fx.auth_header)]).await?;
    assert_eq!(first.status, 200);
    assert_eq!(
        header_value(&first.headers_lower, "content-type"),
        Some("image/jpeg")
    );
    assert_eq!(
        header_value(&first.headers_lower, "x-xplanflow-transform"),
        Some("local-rust:320:scale-down:gen")
    );
    assert_eq!(
        header_value(&first.headers_lower, "x-content-type-options"),
        Some("nosniff")
    );
    let etag = header_value(&first.headers_lower, "etag")
        .ok_or("missing etag header")?
        .to_string();
    let decoded = ImageReader::new(Cursor::new(&first.body))
        .with_guessed_format()?
        .decode()?;
    assert_eq!((decoded.width(), decoded.height()), (320, 160));

    // 2. Second request serves from disk cache
    let second = raw_get(fx.addr, &thumb_path, &[("Authorization", &fx.auth_header)]).await?;
    assert_eq!(second.status, 200);
    assert_eq!(
        header_value(&second.headers_lower, "x-xplanflow-transform"),
        Some("local-rust:320:scale-down:hit")
    );
    assert_eq!(second.body, first.body);

    // 3. Conditional GET with matching ETag returns 304 Not Modified
    let not_modified = raw_get(
        fx.addr,
        &thumb_path,
        &[("Authorization", &fx.auth_header), ("If-None-Match", &etag)],
    )
    .await?;
    assert_eq!(not_modified.status, 304);
    assert!(not_modified.body.is_empty());

    // 4. Disallowed width is rejected with 400
    let bad_width_path = format!(
        "/api/v2/plans/{}/attachments/{}/download?variant=thumb&w=481",
        fx.plan_id, fx.png_id
    );
    let bad_width = raw_get(
        fx.addr,
        &bad_width_path,
        &[("Authorization", &fx.auth_header)],
    )
    .await?;
    assert_eq!(bad_width.status, 400);

    // 5. SVG thumbnail is rejected with 400 while original download succeeds as attachment
    let svg_thumb_path = format!(
        "/api/v2/plans/{}/attachments/{}/download?variant=thumb&w=320",
        fx.plan_id, fx.svg_id
    );
    let svg_thumb = raw_get(
        fx.addr,
        &svg_thumb_path,
        &[("Authorization", &fx.auth_header)],
    )
    .await?;
    assert_eq!(svg_thumb.status, 400);

    let svg_orig_path = format!(
        "/api/v2/plans/{}/attachments/{}/download",
        fx.plan_id, fx.svg_id
    );
    let svg_orig = raw_get(
        fx.addr,
        &svg_orig_path,
        &[("Authorization", &fx.auth_header)],
    )
    .await?;
    assert_eq!(svg_orig.status, 200);
    assert!(header_value(&svg_orig.headers_lower, "content-disposition")
        .is_some_and(|v| v.starts_with("attachment;")));

    fx.server_handle.abort();
    Ok(())
}
