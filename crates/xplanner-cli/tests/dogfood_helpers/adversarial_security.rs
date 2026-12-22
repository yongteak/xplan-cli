//! Test 2 Part B: Security & isolation counterexamples (thumbnail attacks: `w=481`, SVG,
//! corrupted PNG -> `400 thumbnail_error`; S4 0-byte redaction; D4 private plan & doc isolation).

use std::fs;

use serde_json::{json, Value};

use super::media::encode_test_png;
use super::{check, check_eq, collect_s4_forbidden_keys, str_at, DogfoodHarness, TestResult};

#[expect(
    clippy::too_many_lines,
    reason = "sequential adversarial thumbnail matrix covering w=481, SVG, and corrupted PNG 400 checks"
)]
pub(crate) async fn verify_thumbnail_attacks(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult {
    let png_path = h.work_dir().join("valid.png");
    fs::write(&png_path, encode_test_png(400, 200)?)
        .map_err(|e| format!("write valid.png: {e}"))?;
    let png_att = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "upload",
                &png_path.to_string_lossy(),
                "--entity-type",
                "plan",
            ],
            Some(pat),
        )
        .await?
        .require_ok("upload valid png")?;
    let png_id = str_at(&png_att, "/id", "png id")?;

    // 1. Disallowed width w=481 -> 400
    let bad_w = h
        .run_cli(
            &[
                "-q",
                "api",
                "GET",
                &format!("/plans/{plan_id}/attachments/{png_id}/download?variant=thumb&w=481"),
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "thumbnail w=481")?;
    check_eq(
        &bad_w.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(400),
        "thumbnail w=481 httpStatus=400",
    )?;

    // 2. SVG variant=thumb -> 400
    let svg_path = h.work_dir().join("xss.svg");
    fs::write(
        &svg_path,
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
    )
    .map_err(|e| format!("write svg: {e}"))?;
    let svg_att = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "upload",
                &svg_path.to_string_lossy(),
                "--entity-type",
                "plan",
            ],
            Some(pat),
        )
        .await?
        .require_ok("upload svg")?;
    let svg_id = str_at(&svg_att, "/id", "svg id")?;
    let svg_err = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "download",
                &svg_id,
                "--variant",
                "thumb",
                "--width",
                "320",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "SVG variant=thumb")?;
    check_eq(
        &svg_err.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(400),
        "SVG thumb httpStatus=400",
    )?;

    // 3. Corrupted PNG bytes -> 400 thumbnail_error (NOT 500!)
    let bad_png_path = h.work_dir().join("corrupted.png");
    fs::write(&bad_png_path, b"\x89PNG\r\n\x1a\ncorrupted-garbage-payload")
        .map_err(|e| format!("write corrupted.png: {e}"))?;
    let bad_png_att = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "upload",
                &bad_png_path.to_string_lossy(),
                "--entity-type",
                "plan",
            ],
            Some(pat),
        )
        .await?
        .require_ok("upload corrupted png")?;
    let bad_png_id = str_at(&bad_png_att, "/id", "corrupted png id")?;
    let corrupt_err = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "download",
                &bad_png_id,
                "--variant",
                "thumb",
                "--width",
                "320",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "corrupted PNG thumbnail")?;
    check_eq(
        &corrupt_err
            .pointer("/error/httpStatus")
            .and_then(Value::as_u64),
        &Some(400),
        "corrupted PNG must return 400, NOT 500",
    )?;
    let (raw_status, raw_body) = h
        .api_json(
            "GET",
            &format!(
                "/api/v2/plans/{plan_id}/attachments/{bad_png_id}/download?variant=thumb&w=320"
            ),
            Some(pat),
            None,
        )
        .await?;
    check_eq(&raw_status, &400, "corrupted PNG raw HTTP status=400")?;
    check_eq(
        &raw_body.get("code").and_then(Value::as_str),
        &Some("thumbnail_error"),
        "corrupted PNG raw JSON code=thumbnail_error",
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential S4 0-byte redaction and D4 private plan/document isolation matrix"
)]
pub(crate) async fn verify_s4_and_d4_isolation(
    h: &DogfoodHarness,
    owner_jwt: &str,
    owner_pat: &str,
    ws_id: &str,
    shared_plan_id: &str,
) -> TestResult {
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                shared_plan_id,
                "org",
                "finance",
                "budget",
                "set",
                "--total-budget",
                "987654321",
                "--target-labor-cost",
                "700000000",
                "--target-solution-cost",
                "200000000",
                "--target-expense-cost",
                "80000000",
                "--contingency-cost",
                "7654321",
                "--currency",
                "KRW",
            ],
            Some(owner_pat),
        )
        .await?
        .require_ok("seed S4 budget")?;

    let priv_plan = h
        .run_cli(
            &[
                "-q",
                "-w",
                ws_id,
                "plan",
                "create",
                "--name",
                "Owner Secret Plan",
                "--visibility",
                "private",
                "--start-date",
                "2026-12-01",
                "--status-date",
                "2026-12-17",
            ],
            Some(owner_pat),
        )
        .await?
        .require_ok("create private plan")?;
    let priv_plan_id = str_at(&priv_plan, "/id", "private plan id")?;

    let priv_doc = h
        .run_cli(
            &[
                "-q",
                "--plan",
                shared_plan_id,
                "doc",
                "create",
                "--title",
                "Owner Private Notes",
                "--kind",
                "memo",
                "--visibility",
                "private",
                "--plain-text",
                "Top secret memo",
            ],
            Some(owner_pat),
        )
        .await?
        .require_ok("create private doc")?;
    let priv_doc_id = str_at(&priv_doc, "/summary/id", "private doc id")?;

    let editor_pat = h
        .invite_member_pat(
            owner_jwt,
            ws_id,
            json!({
                "email": "editor.nocost@dogfood.test",
                "role": "editor",
                "memberType": "member",
                "capCostView": false
            }),
            "editor.nocost@dogfood.test",
            "Bob Editor",
            &["read", "write"],
        )
        .await?;

    // S4 0-byte isolation: 403 on org finance *
    for sub in ["summary", "budget", "solutions"] {
        let args: Vec<&str> = match sub {
            "summary" => vec!["-q", "--plan", shared_plan_id, "org", "finance", "summary"],
            "budget" => vec![
                "-q",
                "--plan",
                shared_plan_id,
                "org",
                "finance",
                "budget",
                "get",
            ],
            _ => vec![
                "-q",
                "--plan",
                shared_plan_id,
                "org",
                "finance",
                "solutions",
                "ls",
            ],
        };
        let err = h
            .run_cli(&args, Some(&editor_pat))
            .await?
            .require_err_code("forbidden", &format!("S4 editor org finance {sub}"))?;
        check_eq(
            &err.pointer("/error/httpStatus").and_then(Value::as_u64),
            &Some(403),
            &format!("S4 finance {sub} httpStatus=403"),
        )?;
    }

    // S4 0-byte isolation on weekly draft generate, plan brief, workspace portfolio
    let wk_run = h
        .run_cli(
            &[
                "-q",
                "--plan",
                shared_plan_id,
                "plan",
                "weekly",
                "draft",
                "generate",
                "--status-date",
                "2026-12-17",
            ],
            Some(&editor_pat),
        )
        .await?;
    let wk_json = wk_run.require_ok("S4 editor weekly draft generate")?;
    check_eq(
        &wk_json.get("costSectionOmitted").and_then(Value::as_bool),
        &Some(true),
        "editor weekly costSectionOmitted=true",
    )?;
    check(
        wk_json.get("costEvm").is_none(),
        "editor weekly must omit costEvm",
    )?;
    check(
        !wk_run.stdout.contains("987654321"),
        "editor weekly stdout leaked sentinel budget",
    )?;

    let brief_run = h
        .run_cli(
            &["-q", "--plan", shared_plan_id, "plan", "brief"],
            Some(&editor_pat),
        )
        .await?;
    let brief_json = brief_run.require_ok("S4 editor plan brief")?;
    let mut brief_hits = Vec::new();
    collect_s4_forbidden_keys(&brief_json, "$", &mut brief_hits);
    check(
        brief_hits.is_empty(),
        format!("editor brief leaked S4 keys: {brief_hits:?}"),
    )?;
    check(
        !brief_run.stdout.contains("987654321"),
        "editor brief leaked sentinel budget",
    )?;

    let port_run = h
        .run_cli(
            &["-q", "-w", ws_id, "workspace", "portfolio"],
            Some(&editor_pat),
        )
        .await?;
    let port_json = port_run.require_ok("S4 editor workspace portfolio")?;
    let mut port_hits = Vec::new();
    collect_s4_forbidden_keys(&port_json, "$", &mut port_hits);
    check(
        port_hits.is_empty(),
        format!("editor portfolio leaked S4 keys: {port_hits:?}"),
    )?;
    check(
        !port_run.stdout.contains("987654321"),
        "editor portfolio leaked sentinel budget",
    )?;

    // D4 private isolation: unauthorized user gets 404 on private plan & private document
    let p_err = h
        .run_cli(
            &["-q", "--plan", &priv_plan_id, "plan", "brief"],
            Some(&editor_pat),
        )
        .await?
        .require_err_code("not_found", "D4 unauthorized private plan brief")?;
    check_eq(
        &p_err.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(404),
        "D4 private plan httpStatus=404",
    )?;

    let d_err = h
        .run_cli(
            &["-q", "--plan", shared_plan_id, "doc", "get", &priv_doc_id],
            Some(&editor_pat),
        )
        .await?
        .require_err_code("not_found", "D4 unauthorized private document get")?;
    check_eq(
        &d_err.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(404),
        "D4 private document httpStatus=404",
    )?;
    Ok(())
}
