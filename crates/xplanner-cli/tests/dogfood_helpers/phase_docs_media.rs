//! Test 1 Phase B2: Markdown & plain-text documents, soft delete & restore, derived work creation,
//! real PNG upload, and pure-Rust local thumbnail `gen` -> `hit` cache + dimension verification.

use std::fs;

use serde_json::Value;

use super::media::{decode_image_dimensions, encode_test_png};
use super::{check, check_eq, str_at, DogfoodHarness, TestResult};

pub(crate) async fn run_docs_and_local_thumbnails(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult<String> {
    let md_key = verify_markdown_and_plain_text_docs(h, pat, plan_id).await?;
    verify_png_upload_and_local_thumbs(h, pat, plan_id, &md_key).await
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI verification of Markdown BlockNote, plain-text wrap, rm/restore, and create-work"
)]
async fn verify_markdown_and_plain_text_docs(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult<String> {
    let md_path = h.work_dir().join("arch_spec.md");
    fs::write(
        &md_path,
        "# System Overview\n\nParagraph with **bold** and [docs](https://example.com).\n\n- Bullet one\n- [x] Verified item\n\n> Architecture quote\n\n```rust\nfn main() {}\n```\n",
    )
    .map_err(|e| format!("write md_path: {e}"))?;
    let md_str = md_path.to_string_lossy().into_owned();

    let md_doc = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "create",
                "--title",
                "Architecture Spec",
                "--kind",
                "material",
                "--visibility",
                "plan",
                "--markdown-file",
                &md_str,
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc create --markdown-file")?;
    let md_key = str_at(&md_doc, "/summary/humanKey", "md doc humanKey")?;
    let md_detail = h
        .run_cli(&["-q", "--plan", plan_id, "doc", "get", &md_key], Some(pat))
        .await?
        .require_ok("doc get markdown")?;
    let block_types: Vec<&str> = md_detail
        .get("blocks")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|b| b.get("type").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    for expected in [
        "heading",
        "paragraph",
        "bulletListItem",
        "checkListItem",
        "quote",
        "codeBlock",
    ] {
        check(
            block_types.contains(&expected),
            format!("markdown BlockNote missing '{expected}' in {block_types:?}"),
        )?;
    }

    let pt_doc = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "create",
                "--title",
                "Quick Memo",
                "--kind",
                "memo",
                "--visibility",
                "plan",
                "--plain-text",
                "First paragraph.\n\nSecond paragraph.",
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc create --plain-text")?;
    let pt_id = str_at(&pt_doc, "/summary/id", "plain-text doc id")?;
    let pt_key = str_at(&pt_doc, "/summary/humanKey", "plain-text doc humanKey")?;
    let pt_detail = h
        .run_cli(&["-q", "--plan", plan_id, "doc", "get", &pt_key], Some(pat))
        .await?
        .require_ok("doc get plain-text")?;
    check_eq(
        &pt_detail.pointer("/blocks/0/type").and_then(Value::as_str),
        &Some("paragraph"),
        "plain-text auto-wrapped into paragraph block",
    )?;

    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "doc", "rm", &pt_key, "--yes"],
            Some(pat),
        )
        .await?
        .require_ok("doc rm")?;
    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "doc", "restore", &pt_id],
            Some(pat),
        )
        .await?
        .require_ok("doc restore")?;
    let _ = h
        .run_cli(&["-q", "--plan", plan_id, "doc", "get", &pt_key], Some(pat))
        .await?
        .require_ok("doc get after restore")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "create-work",
                &md_key,
                "--title",
                "Implement spec follow-up",
                "--work-type",
                "execution_task",
                "--priority",
                "important",
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc create-work")?;
    Ok(md_key)
}

async fn verify_png_upload_and_local_thumbs(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
    md_key: &str,
) -> TestResult<String> {
    let png_path = h.work_dir().join("hero_640x320.png");
    fs::write(&png_path, encode_test_png(640, 320)?).map_err(|e| format!("write png: {e}"))?;
    let uploaded = h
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
                "document",
                "--entity-id",
                md_key,
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc file upload PNG")?;
    let att_id = str_at(&uploaded, "/id", "uploaded png attachment id")?;

    let thumb1_path = h.work_dir().join("thumb1.jpg");
    let thumb2_path = h.work_dir().join("thumb2.jpg");
    let dl1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "download",
                &att_id,
                "--variant",
                "thumb",
                "--width",
                "320",
                "--fit",
                "scale-down",
                "--out",
                &thumb1_path.to_string_lossy(),
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc file download thumb (gen)")?;
    check_eq(
        &dl1.get("transform").and_then(Value::as_str),
        &Some("local-rust:320:scale-down:gen"),
        "1st thumbnail download transform=gen",
    )?;
    let etag1 = str_at(&dl1, "/etag", "1st thumb etag")?;
    let bytes1 = fs::read(&thumb1_path).map_err(|e| format!("read thumb1: {e}"))?;
    check_eq(
        &decode_image_dimensions(&bytes1)?,
        &(320, 160),
        "decoded resized thumbnail dimensions",
    )?;

    let dl2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "doc",
                "file",
                "download",
                &att_id,
                "--variant",
                "thumb",
                "--width",
                "320",
                "--fit",
                "scale-down",
                "--out",
                &thumb2_path.to_string_lossy(),
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc file download thumb (hit)")?;
    check_eq(
        &dl2.get("transform").and_then(Value::as_str),
        &Some("local-rust:320:scale-down:hit"),
        "2nd thumbnail download transform=hit",
    )?;
    check_eq(
        &str_at(&dl2, "/etag", "2nd thumb etag")?,
        &etag1,
        "etag stable across cache hit",
    )?;
    let bytes2 = fs::read(&thumb2_path).map_err(|e| format!("read thumb2: {e}"))?;
    check_eq(&bytes2, &bytes1, "cached thumbnail bytes identical")?;
    Ok(att_id)
}
