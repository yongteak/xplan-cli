//! Full Code-to-Plan Dogfooding & Adversarial Edge-Case E2E Integration Test Suite (`BL-CLI-032`).
//!
//! Spins up a real `xplanner-api` TCP server (SQLite WAL + local blob store + pure-Rust thumbnails,
//! `[storage.media]` disabled) and invokes the real compiled `xplan` binary in Machine Mode (`-q`)
//! via `XPLAN_PAT` and `XPLAN_API_URL`.

mod dogfood_helpers;

use serde_json::Value;

use dogfood_helpers::adversarial_domain::{
    verify_qa_gate_and_destructive_invariants, verify_raci_enum_and_human_key_invariants,
    verify_wbs_invariants,
};
use dogfood_helpers::adversarial_security::{verify_s4_and_d4_isolation, verify_thumbnail_attacks};
use dogfood_helpers::phase_docs_media::run_docs_and_local_thumbnails;
use dogfood_helpers::phase_gov_gc::run_gov_weekly_and_gc_phase;
use dogfood_helpers::phase_plan_wbs::run_org_wbs_and_baseline_phase;
use dogfood_helpers::phase_tasks_raid::{run_raid_and_intake, run_tasks_gates_and_collab};
use dogfood_helpers::{check_eq, schema_flag_possible_values, str_at, DogfoodHarness, TestResult};

async fn verify_schema_possible_values(h: &DogfoodHarness) -> TestResult {
    let res_schema = h
        .run_cli(&["-q", "schema", "org", "resource", "create"], None)
        .await?
        .require_ok("schema org resource create")?;
    assert_possible(
        &res_schema,
        "employment-type",
        &["permanent", "freelance", "contract", "partner"],
    )?;
    assert_possible(
        &res_schema,
        "grade",
        &["principal", "senior", "mid", "junior", "specialist"],
    )?;

    let sol_schema = h
        .run_cli(
            &["-q", "schema", "org", "finance", "solutions", "create"],
            None,
        )
        .await?
        .require_ok("schema org finance solutions create")?;
    assert_possible(
        &sol_schema,
        "category",
        &["software", "saas", "cloud", "hardware", "license"],
    )?;
    assert_possible(&sol_schema, "billing-cycle", &["once", "monthly", "yearly"])?;
    assert_possible(
        &sol_schema,
        "status",
        &["planned", "contracted", "active", "terminated"],
    )?;

    let dl_schema = h
        .run_cli(&["-q", "schema", "doc", "file", "download"], None)
        .await?
        .require_ok("schema doc file download")?;
    assert_possible(&dl_schema, "variant", &["original", "thumb"])?;
    assert_possible(
        &dl_schema,
        "width",
        &["160", "320", "480", "640", "960", "1280"],
    )?;
    assert_possible(&dl_schema, "fit", &["scale-down", "cover"])?;
    assert_possible(&dl_schema, "mode", &["stream", "redirect", "json"])?;
    Ok(())
}

fn assert_possible(schema: &Value, flag: &str, expected: &[&str]) -> TestResult {
    let want: Vec<String> = expected.iter().map(|s| (*s).to_string()).collect();
    check_eq(
        &schema_flag_possible_values(schema, flag)?,
        &want,
        &format!("schema --{flag} possibleValues"),
    )
}

#[tokio::test]
async fn test_1_full_local_backend_and_cli_maximum_capability_dogfood() -> TestResult {
    let h = DogfoodHarness::spawn().await?;
    let (_owner_jwt, _default_ws, pat) = h.setup_owner_pat().await?;

    verify_schema_possible_values(&h).await?;
    let mut ctx = run_org_wbs_and_baseline_phase(&h, &pat).await?;
    run_tasks_gates_and_collab(&h, &pat, &ctx.plan_id, &ctx.res_id).await?;
    run_raid_and_intake(&h, &pat, &ctx.plan_id).await?;
    ctx.png_att_id = run_docs_and_local_thumbnails(&h, &pat, &ctx.plan_id).await?;
    run_gov_weekly_and_gc_phase(&h, &pat, &ctx).await?;
    Ok(())
}

#[tokio::test]
async fn test_2_adversarial_and_counterexample_matrix() -> TestResult {
    let h = DogfoodHarness::spawn().await?;
    let (owner_jwt, ws_id, owner_pat) = h.setup_owner_pat().await?;

    let shared_plan = h
        .run_cli(
            &[
                "-q",
                "-w",
                &ws_id,
                "plan",
                "create",
                "--name",
                "Shared Workspace Plan",
                "--visibility",
                "workspace",
                "--start-date",
                "2026-12-01",
                "--status-date",
                "2026-12-17",
            ],
            Some(&owner_pat),
        )
        .await?
        .require_ok("create shared plan")?;
    let plan_id = str_at(&shared_plan, "/id", "shared plan id")?;

    verify_wbs_invariants(&h, &owner_pat, &plan_id).await?;
    verify_qa_gate_and_destructive_invariants(&h, &owner_pat, &plan_id).await?;
    verify_raci_enum_and_human_key_invariants(&h, &owner_pat, &ws_id, &plan_id).await?;
    verify_thumbnail_attacks(&h, &owner_pat, &plan_id).await?;
    verify_s4_and_d4_isolation(&h, &owner_jwt, &owner_pat, &ws_id, &plan_id).await?;
    Ok(())
}
