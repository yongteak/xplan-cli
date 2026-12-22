//! End-to-end HTTP integration tests for backend self-improvements (`BL-CLI-032`):
//! - Improvement ②: Structured validation error `details` (`field`, `allowedValues`, `reason`) + B5 canonical enums
//! - Improvement ③ + B1/B2: Baseline snapshot auto-capture & `activeBaselineId` persistence
//! - Improvement ④: Unified WBS key resolution (raw ID, customCode, outline) + security guards
//! - Improvement ⑦ + B3/B4: Live weekly draft generator + `INV-CLI-05` 0-byte S4 redaction + weekly/close envelope + global task assignees

use std::fmt::Write as _;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xplanner_api::build_router;
use xplanner_domain::{CreateInviteItem, CreateInvitesInput};
use xplanner_service::{AppConfig, AppService, CreatePlanInput, SetupOwnerInput, SignupInput};

struct HttpResp {
    status: u16,
    json: Value,
    raw_body: String,
}

async fn http_json(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&Value>,
) -> Result<HttpResp, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr).await?;
    let body_bytes = body.map_or_else(Vec::new, |v| v.to_string().into_bytes());
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        );
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await?;
    }

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("missing HTTP header separator")?;
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let raw_body = decode_body(&head, &buf[split + 4..]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    Ok(HttpResp {
        status,
        json: parsed,
        raw_body,
    })
}

fn decode_body(head: &str, raw: &[u8]) -> String {
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut idx = 0;
        while idx < raw.len() {
            let Some(rel_crlf) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let len_str = String::from_utf8_lossy(&raw[idx..idx + rel_crlf]);
            let chunk_len = usize::from_str_radix(len_str.trim(), 16).unwrap_or(0);
            idx += rel_crlf + 2;
            if chunk_len == 0 || idx + chunk_len > raw.len() {
                break;
            }
            out.extend_from_slice(&raw[idx..idx + chunk_len]);
            idx += chunk_len + 2;
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    addr: std::net::SocketAddr,
    ws_id: String,
    plan_id: String,
    owner_auth: String,
    editor_auth: String,
    handle: tokio::task::JoinHandle<()>,
}

async fn spawn_fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.server.host = "127.0.0.1".to_string();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.storage.local.thumb_cache_dir = dir.path().join("thumbs");
    cfg.auth.jwt_secret_file = dir.path().join("jwt.key");
    cfg.auth.allow_self_signup = true;

    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;

    let owner = svc.setup_initial_owner(SetupOwnerInput {
        email: "owner@xplan.test".to_string(),
        password: "strong-password-123".to_string(),
        display_name: "Alice PM".to_string(),
        workspace_name: Some("Engineering".to_string()),
        device_label: Some("test".to_string()),
        ip_address: None,
    })?;
    let ws_id = owner.default_workspace_id.ok_or("missing default ws")?;
    let plan = svc.create_plan(
        &owner.user.id,
        &CreatePlanInput {
            workspace_id: ws_id.clone(),
            name: "XPlanFlow GA".to_string(),
            visibility: Some("workspace".to_string()),
            start_date: "2026-12-01".to_string(),
            status_date: "2026-12-17".to_string(),
        },
    )?;

    // Non-S4 editor (`cap_cost_view: false`) for INV-CLI-05 redaction proof
    let editor = svc.signup(SignupInput {
        email: "editor@xplan.test".to_string(),
        password: "editor-password-123".to_string(),
        display_name: "Bob Editor".to_string(),
        invite_token: None,
        device_label: Some("test".to_string()),
        ip_address: None,
    })?;
    let invs = svc.create_invites_batch(
        &owner.user.id,
        &ws_id,
        &CreateInvitesInput {
            invites: vec![CreateInviteItem {
                email: "editor@xplan.test".to_string(),
                plan_id: Some(plan.id.clone()),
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
    svc.accept_invite_token(&editor.user.id, &invs[0].token, None)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(svc);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    Ok(Fixture {
        _dir: dir,
        addr,
        ws_id,
        plan_id: plan.id,
        owner_auth: format!("Bearer {}", owner.tokens.access_token),
        editor_auth: format!("Bearer {}", editor.tokens.access_token),
        handle,
    })
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    clippy::too_many_lines,
    reason = "integration test uses ? for setup and assert! for HTTP contract verification"
)]
async fn structured_validation_details_and_canonical_enums(
) -> Result<(), Box<dyn std::error::Error>> {
    let fx = spawn_fixture().await?;

    // 1. Invalid employmentType -> 400 with details { field, allowedValues, reason }
    let r = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/workspaces/{}/resources", fx.ws_id),
        &fx.owner_auth,
        Some(&json!({ "displayName": "Dev", "employmentType": "contractor" })),
    )
    .await?;
    assert_eq!(r.status, 400);
    assert_eq!(r.json["code"], "validation_error");
    assert_eq!(r.json["details"]["field"], "employmentType");
    assert_eq!(r.json["details"]["reason"], "invalid_enum_value");
    assert!(r.json["details"]["allowedValues"]
        .as_array()
        .is_some_and(|a| a.contains(&json!("contract"))));

    // 2. Grade case-insensitive normalization ("Principal" -> "principal") & invalid ("Staff" -> 400)
    let ok_res = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/workspaces/{}/resources", fx.ws_id),
        &fx.owner_auth,
        Some(&json!({ "displayName": "Lead", "grade": "Principal", "employmentType": "contract" })),
    )
    .await?;
    assert_eq!(ok_res.status, 201);
    assert_eq!(ok_res.json["grade"], "principal");
    let res_id = ok_res.json["id"]
        .as_str()
        .ok_or("missing res id")?
        .to_string();

    let bad_grade = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/workspaces/{}/resources", fx.ws_id),
        &fx.owner_auth,
        Some(&json!({ "displayName": "Bad", "grade": "Staff" })),
    )
    .await?;
    assert_eq!(bad_grade.status, 400);
    assert_eq!(bad_grade.json["details"]["field"], "grade");

    // 3. Invalid plan visibility, solution enums, assignment accessRole, snapshot kind, task status
    let bad_vis = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/workspaces/{}/plans", fx.ws_id),
        &fx.owner_auth,
        Some(&json!({ "name": "P", "visibility": "public", "startDate": "2026-12-01", "statusDate": "2026-12-17" })),
    )
    .await?;
    assert_eq!(bad_vis.status, 400);
    assert_eq!(bad_vis.json["details"]["field"], "visibility");

    let bad_sol = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/finance/solutions", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "name": "Cloud", "category": "service", "billingCycle": "annual" })),
    )
    .await?;
    assert_eq!(bad_sol.status, 400);
    assert_eq!(bad_sol.json["details"]["field"], "category");

    let ok_sol = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/finance/solutions", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "name": "Figma", "category": "SaaS", "billingCycle": "one_time", "unitCost": 1000, "quantity": 1.0, "totalCost": 1000 })),
    )
    .await?;
    assert_eq!(ok_sol.status, 201);
    assert_eq!(ok_sol.json["category"], "saas");
    assert_eq!(ok_sol.json["billingCycle"], "once");

    let bad_role = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/resource-assignments", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({
            "resourceId": res_id,
            "projectRole": "BE",
            "accessRole": "editor",
            "startDate": "2026-12-01",
            "endDate": "2026-12-31"
        })),
    )
    .await?;
    assert_eq!(bad_role.status, 400);
    assert_eq!(bad_role.json["details"]["field"], "accessRole");

    // Thumbnail query validation: invalid fit & invalid width (both `w=` and alias `width=`)
    let bad_fit = http_json(
        fx.addr,
        "GET",
        &format!(
            "/api/v2/plans/{}/attachments/dummy/download?variant=thumb&fit=stretch",
            fx.plan_id
        ),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(bad_fit.status, 400);
    assert_eq!(bad_fit.json["details"]["field"], "fit");

    let bad_width = http_json(
        fx.addr,
        "GET",
        &format!(
            "/api/v2/plans/{}/attachments/dummy/download?variant=thumb&width=999",
            fx.plan_id
        ),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(bad_width.status, 400);
    assert_eq!(bad_width.json["details"]["field"], "width");

    let bad_snap = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/snapshots", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "kind": "unknown_kind", "name": "S", "payload": {} })),
    )
    .await?;
    assert_eq!(bad_snap.status, 400);
    assert_eq!(bad_snap.json["details"]["field"], "kind");

    let bad_task = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/execution-tasks", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "title": "T", "status": "todo", "rank": "a0" })),
    )
    .await?;
    assert_eq!(bad_task.status, 400);
    assert_eq!(bad_task.json["details"]["field"], "status");

    fx.handle.abort();
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    clippy::too_many_lines,
    reason = "integration test uses ? for setup and assert! for HTTP contract verification"
)]
async fn baseline_auto_capture_active_baseline_and_unified_wbs_keys(
) -> Result<(), Box<dyn std::error::Error>> {
    let fx = spawn_fixture().await?;

    // Seed WBS tasks (phase + child with raw id `wbs-ms-05` & customCode `MS-05` + digit-prefixed UUID)
    let uuid_task = "0196a3b0-1234-7def-8000-0123456789ab";
    let mut_resp = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/mutations", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({
            "txId": "tx-seed",
            "baseSeq": 0,
            "commands": [
                { "op": "wbs_task_create", "task_id": "phase-1", "parent_id": null, "rank": "a0", "name": "Phase 1", "duration": 1 },
                { "op": "wbs_task_create", "task_id": "wbs-ms-05", "parent_id": "phase-1", "rank": "a0", "name": "API Spec", "duration": 5, "custom_code": "MS-05" },
                { "op": "wbs_task_create", "task_id": uuid_task, "parent_id": "phase-1", "rank": "a1", "name": "GA Launch", "duration": 0 },
                { "op": "wbs_dep_add", "dependency_id": "dep-1", "predecessor_id": "MS-05", "successor_id": uuid_task, "dep_type": "FS", "lag": 0 }
            ]
        })),
    )
    .await?;
    assert_eq!(mut_resp.status, 200, "body={}", mut_resp.raw_body);

    // Improvement ④: Resolve by raw ID, customCode, outline number, and digit-prefixed UUID
    for (key, expected_id) in [
        ("wbs-ms-05", "wbs-ms-05"),
        ("MS-05", "wbs-ms-05"),
        ("WBS-1.1", "wbs-ms-05"),
        (uuid_task, uuid_task),
    ] {
        let res = http_json(
            fx.addr,
            "GET",
            &format!("/api/v2/plans/{}/resolve?key={key}", fx.plan_id),
            &fx.owner_auth,
            None,
        )
        .await?;
        assert_eq!(res.status, 200, "key={key} body={}", res.raw_body);
        assert_eq!(res.json["entityId"], expected_id);
    }

    // Security / invalid guards still rejected (400)
    for bad in ["TASK-0", "TASK-012", "12", "WBS-0.1"] {
        let res = http_json(
            fx.addr,
            "GET",
            &format!("/api/v2/plans/{}/resolve?key={bad}", fx.plan_id),
            &fx.owner_auth,
            None,
        )
        .await?;
        assert_eq!(res.status, 400, "bad={bad} must fail");
    }
    let cross = http_json(
        fx.addr,
        "GET",
        &format!(
            "/api/v2/plans/{}/resolve?key=wbs-ms-05&entityType=execution_task",
            fx.plan_id
        ),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(cross.status, 400);

    // WBS mutation lookup by customCode (`MS-05`) and outline (`WBS-1.1`)
    let patch_by_code = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/mutations", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({
            "txId": "tx-patch-code",
            "baseSeq": 4,
            "commands": [
                { "op": "wbs_task_patch", "task_id": "MS-05", "base_row_version": 1, "fields": { "percentComplete": 60 } },
                { "op": "wbs_task_patch", "task_id": "WBS-1.1", "base_row_version": 2, "fields": { "note": "updated via outline" } }
            ]
        })),
    )
    .await?;
    assert_eq!(patch_by_code.status, 200, "body={}", patch_by_code.raw_body);

    // Improvement ③ + B1: Auto-capture baseline when payload is `{}` or omitted
    let bl1 = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/snapshots", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "kind": "baseline", "name": "BL-1", "payload": {} })),
    )
    .await?;
    assert_eq!(bl1.status, 201, "body={}", bl1.raw_body);
    let bl1_id = bl1.json["id"].as_str().ok_or("missing bl1 id")?.to_string();
    assert!(bl1.json["payload"]["projectFinish"]
        .as_str()
        .is_some_and(|s| s.len() == 10));
    assert_eq!(
        bl1.json["payload"]["tasks"]["wbs-ms-05"]["customCode"],
        "MS-05"
    );
    assert_eq!(
        bl1.json["payload"]["tasks"]["wbs-ms-05"]["percentComplete"],
        60.0
    );
    assert_eq!(
        bl1.json["payload"]["dependencies"].as_array().map(Vec::len),
        Some(1)
    );

    let bl2 = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/snapshots", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "kind": "baseline", "name": "BL-2" })),
    )
    .await?;
    assert_eq!(bl2.status, 201, "omitted payload should auto-capture");

    // B2: PATCH activeBaselineId persists to PlanSummary AND core.settings.activeBaselineId
    let patched = http_json(
        fx.addr,
        "PATCH",
        &format!("/api/v2/plans/{}", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "activeBaselineId": bl1_id })),
    )
    .await?;
    assert_eq!(patched.status, 200);
    assert_eq!(patched.json["activeBaselineId"], bl1_id);

    let core = http_json(
        fx.addr,
        "GET",
        &format!("/api/v2/plans/{}/core", fx.plan_id),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(core.status, 200);
    assert_eq!(core.json["plan"]["activeBaselineId"], bl1_id);
    assert_eq!(core.json["settings"]["activeBaselineId"], bl1_id);

    // Explicitly clearing activeBaselineId via null
    let cleared = http_json(
        fx.addr,
        "PATCH",
        &format!("/api/v2/plans/{}", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "activeBaselineId": null })),
    )
    .await?;
    assert_eq!(cleared.status, 200);
    assert!(cleared.json["activeBaselineId"].is_null());

    fx.handle.abort();
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    clippy::too_many_lines,
    reason = "integration test uses ? for setup and assert! for weekly/S4/B3/B4 contracts"
)]
async fn weekly_draft_generate_s4_redaction_close_envelope_and_global_assignees(
) -> Result<(), Box<dyn std::error::Error>> {
    let fx = spawn_fixture().await?;

    // Seed WBS + baseline + execution task + failed QA gate + RAID + intake + S4 budget/actuals + resource assignee
    let _ = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/mutations", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({
            "txId": "tx-wbs",
            "baseSeq": 0,
            "commands": [
                { "op": "wbs_task_create", "task_id": "t-dev", "parent_id": null, "rank": "a0", "name": "Backend Build", "duration": 10 },
                { "op": "wbs_task_patch", "task_id": "t-dev", "base_row_version": 1, "fields": { "percentComplete": 50 } }
            ]
        })),
    )
    .await?;
    let _ = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/snapshots", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "kind": "baseline", "name": "BL-Base", "payload": {} })),
    )
    .await?;

    let task = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/execution-tasks", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "title": "QA Smoke", "status": "inProgress", "rank": "a0", "dueDate": "2026-12-18" })),
    )
    .await?;
    let task_id = task.json["id"]
        .as_str()
        .ok_or("missing task id")?
        .to_string();

    let gate = http_json(
        fx.addr,
        "POST",
        &format!(
            "/api/v2/plans/{}/execution-tasks/{task_id}/gates",
            fx.plan_id
        ),
        &fx.owner_auth,
        Some(&json!({ "gateType": "qa", "title": "Security Audit", "rank": "a0" })),
    )
    .await?;
    let gate_id = gate.json["id"]
        .as_str()
        .ok_or("missing gate id")?
        .to_string();
    let _ = http_json(
        fx.addr,
        "PATCH",
        &format!("/api/v2/plans/{}/gates/{gate_id}", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "status": "failed", "failReason": "Pending CSP header" })),
    )
    .await?;

    // B4: Assign via human key `TASK-1` and verify GET /workspaces/{ws}/tasks returns assignees
    let res = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/workspaces/{}/resources", fx.ws_id),
        &fx.owner_auth,
        Some(&json!({ "displayName": "Kim QA", "grade": "senior" })),
    )
    .await?;
    let res_id = res.json["id"].as_str().ok_or("missing res id")?.to_string();
    let put_asg = http_json(
        fx.addr,
        "PUT",
        &format!("/api/v2/plans/{}/entity-assignees", fx.plan_id),
        &fx.owner_auth,
        Some(
            &json!({ "entityType": "execution_task", "entityId": "TASK-1", "assignees": [res_id] }),
        ),
    )
    .await?;
    assert_eq!(put_asg.status, 200);
    let global_tasks = http_json(
        fx.addr,
        "GET",
        &format!("/api/v2/workspaces/{}/tasks", fx.ws_id),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(global_tasks.status, 200);
    let assignees = global_tasks.json["items"][0]["assignees"]
        .as_array()
        .ok_or("missing assignees array")?;
    assert!(
        assignees.contains(&json!("Kim QA")),
        "assignees={assignees:?}"
    );

    // Seed RAID + Intake + S4 Financials
    let _ = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/records", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "kind": "issue", "title": "Latency spike", "status": "open", "severity": "high", "dueDate": "2026-12-10" })),
    )
    .await?;
    let _ = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/intakes", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "title": "Export CSV", "source": "client", "intakeType": "newScope" })),
    )
    .await?;
    let _ = http_json(
        fx.addr,
        "PUT",
        &format!("/api/v2/plans/{}/financials/budget", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "totalBudget": 123_456_789, "targetLaborCost": 100_000_000, "targetSolutionCost": 20_000_000, "targetExpenseCost": 3_456_789, "contingencyCost": 0 })),
    )
    .await?;
    let _ = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/finance/cost-actuals", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "periodStart": "2026-12-01", "periodEnd": "2026-12-17", "amount": 45_000_000 })),
    )
    .await?;

    let seq_before = http_json(
        fx.addr,
        "GET",
        &format!("/api/v2/plans/{}/core", fx.plan_id),
        &fx.owner_auth,
        None,
    )
    .await?
    .json["currentSeq"]
        .as_i64()
        .unwrap_or(-1);

    // Owner (cost.view=true) gets full WeeklyReportDraft with costEvm
    let gen_owner = http_json(
        fx.addr,
        "GET",
        &format!(
            "/api/v2/plans/{}/weekly/draft/generate?statusDate=2026-12-17",
            fx.plan_id
        ),
        &fx.owner_auth,
        None,
    )
    .await?;
    assert_eq!(gen_owner.status, 200, "body={}", gen_owner.raw_body);
    assert_eq!(gen_owner.json["statusDate"], "2026-12-17");
    assert_eq!(gen_owner.json["hasBaseline"], true);
    assert_eq!(gen_owner.json["costSectionOmitted"], false);
    assert_eq!(gen_owner.json["costEvm"]["bac"], 123_456_789.0);
    assert_eq!(gen_owner.json["costEvm"]["ac"], 45_000_000.0);
    assert_eq!(gen_owner.json["facts"]["quality"]["failedGates"], 1);
    assert_eq!(gen_owner.json["domainVerdicts"]["quality"], "critical");
    assert_eq!(gen_owner.json["issues"].as_array().map(Vec::len), Some(1));
    assert_eq!(gen_owner.json["requests"].as_array().map(Vec::len), Some(1));
    assert_eq!(gen_owner.json["wbs"].as_array().map(Vec::len), Some(1));

    // FA-03: read-only generate never mutates current_seq
    let seq_after = http_json(
        fx.addr,
        "GET",
        &format!("/api/v2/plans/{}/core", fx.plan_id),
        &fx.owner_auth,
        None,
    )
    .await?
    .json["currentSeq"]
        .as_i64()
        .unwrap_or(-2);
    assert_eq!(seq_before, seq_after);

    // INV-CLI-05: Non-cost.view editor receives 0-byte S4 redaction (no costEvm anywhere!)
    let gen_editor = http_json(
        fx.addr,
        "GET",
        &format!(
            "/api/v2/plans/{}/weekly/draft/generate?statusDate=2026-12-17",
            fx.plan_id
        ),
        &fx.editor_auth,
        None,
    )
    .await?;
    assert_eq!(gen_editor.status, 200);
    assert_eq!(gen_editor.json["costSectionOmitted"], true);
    assert_eq!(gen_editor.json["sections"]["cost"], false);
    assert!(gen_editor.json.get("costEvm").is_none());
    assert!(gen_editor.json["facts"].get("costEvm").is_none());
    assert!(gen_editor.json["domainVerdicts"].get("cost").is_none());
    assert!(!gen_editor.raw_body.contains("123456789"));
    assert!(!gen_editor.raw_body.contains("45000000"));

    // B3: PUT /weekly/draft + POST /weekly/close wraps payload into FE WeeklyReportSnapshot envelope
    let put_draft = http_json(
        fx.addr,
        "PUT",
        &format!("/api/v2/plans/{}/weekly/draft", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "statusDate": "2026-12-17", "draft": gen_owner.json })),
    )
    .await?;
    assert_eq!(put_draft.status, 200);

    let closed = http_json(
        fx.addr,
        "POST",
        &format!("/api/v2/plans/{}/weekly/close", fx.plan_id),
        &fx.owner_auth,
        Some(&json!({ "statusDate": "2026-12-17", "note": "GA week close" })),
    )
    .await?;
    assert_eq!(closed.status, 201, "body={}", closed.raw_body);
    assert_eq!(closed.json["payload"]["weekId"], "live:2026-12-17");
    assert_eq!(closed.json["payload"]["statusDate"], "2026-12-17");
    assert_eq!(
        closed.json["payload"]["document"]["weekId"],
        "live:2026-12-17"
    );
    assert!(closed.json["payload"]["document"]["report"].is_object());

    fx.handle.abort();
    Ok(())
}
