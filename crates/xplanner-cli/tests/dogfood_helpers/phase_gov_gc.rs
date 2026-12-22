//! Test 1 Phase C: RACI, assignments, S4 finance, live weekly draft generate & close,
//! history, undo, plan clone, share lifecycle, and `server db gc-blobs` thumbnail cleanup.

use serde_json::{json, Value};

use super::phase_plan_wbs::DogfoodContext;
use super::{assert_no_hangul, check, check_eq, str_at, DogfoodHarness, TestResult};

pub(crate) async fn run_gov_weekly_and_gc_phase(
    h: &DogfoodHarness,
    pat: &str,
    ctx: &DogfoodContext,
) -> TestResult {
    let plan_id = &ctx.plan_id;
    run_raci_assignment_and_finance(h, pat, ctx).await?;
    run_weekly_and_plan_lifecycle(h, pat, plan_id).await?;
    run_share_and_gc_blobs(h, pat, plan_id, &ctx.png_att_id).await?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI verification of RACI, assignments, budget, cost-actuals, and solutions"
)]
async fn run_raci_assignment_and_finance(
    h: &DogfoodHarness,
    pat: &str,
    ctx: &DogfoodContext,
) -> TestResult {
    let plan_id = &ctx.plan_id;
    let raci_json = json!({
        "entries": [
            { "wbsTaskId": "t11", "stakeholderId": ctx.st1_id, "letter": "A" },
            { "wbsTaskId": "t11", "stakeholderId": ctx.st2_id, "letter": "R" }
        ]
    })
    .to_string();
    let raci_dry = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "raci",
                "put",
                "--data",
                &raci_json,
                "--dry-run",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org raci put --dry-run")?;
    check_eq(
        &raci_dry.get("dryRun").and_then(Value::as_bool),
        &Some(true),
        "raci dryRun",
    )?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "raci",
                "put",
                "--data",
                &raci_json,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org raci put --execute")?;

    let asg_json = json!({
        "assignments": [{
            "resourceId": ctx.res_id,
            "projectRole": "Tech Lead",
            "accessRole": "pm",
            "startDate": "2026-12-01",
            "endDate": "2026-12-31",
            "allocationRatio": 1.0,
            "plannedMm": 1.0
        }]
    })
    .to_string();
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "assignment",
                "put",
                "--data",
                &asg_json,
            ],
            Some(pat),
        )
        .await?
        .require_ok("org assignment put")?;

    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "finance",
                "budget",
                "set",
                "--total-budget",
                "123456789",
                "--target-labor-cost",
                "80000000",
                "--target-solution-cost",
                "20000000",
                "--target-expense-cost",
                "15000000",
                "--contingency-cost",
                "8456789",
                "--currency",
                "KRW",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org finance budget set")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "finance",
                "cost-actuals",
                "create",
                "--period-start",
                "2026-12-01",
                "--period-end",
                "2026-12-17",
                "--amount",
                "45000000",
                "--note",
                "Dec sprint",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org finance cost-actuals create")?;
    let sol = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "finance",
                "solutions",
                "create",
                "--name",
                "Cloudflare Pro",
                "--category",
                "saas",
                "--billing-cycle",
                "monthly",
                "--unit-cost",
                "500000",
                "--quantity",
                "2",
                "--total-cost",
                "1000000",
                "--status",
                "active",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org finance solutions create")?;
    check_eq(
        &sol.get("category").and_then(Value::as_str),
        &Some("saas"),
        "solution category",
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI verification of weekly draft generate/close, history, undo, and clone"
)]
async fn run_weekly_and_plan_lifecycle(h: &DogfoodHarness, pat: &str, plan_id: &str) -> TestResult {
    let weekly_saved = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "plan",
                "weekly",
                "draft",
                "generate",
                "--status-date",
                "2026-12-17",
                "--apply",
                "--note",
                "GA readiness check",
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan weekly draft generate --apply")?;
    check(
        weekly_saved.pointer("/draft/costEvm").is_some() || weekly_saved.get("costEvm").is_some(),
        format!("owner weekly draft should include costEvm: {weekly_saved}"),
    )?;

    let closed = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "plan",
                "weekly",
                "close",
                "--status-date",
                "2026-12-17",
                "--note",
                "Week 51 closed",
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan weekly close")?;
    check_eq(
        &closed.pointer("/payload/weekId").and_then(Value::as_str),
        &Some("live:2026-12-17"),
        "FE WeeklyReportSnapshot envelope weekId",
    )?;
    check(
        closed
            .pointer("/payload/document/report")
            .is_some_and(Value::is_object),
        format!("FE WeeklyReportSnapshot envelope missing document.report: {closed}"),
    )?;

    let hist = h
        .run_cli(
            &["-q", "--plan", plan_id, "plan", "history", "ls"],
            Some(pat),
        )
        .await?
        .require_ok("plan history ls")?;
    check(
        hist.get("items")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        format!("expected non-empty plan history items: {hist}"),
    )?;

    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "create",
                "--name",
                "Temp Undo Target",
                "--duration",
                "2",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs create undo probe")?;
    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "plan", "undo", "--yes"],
            Some(pat),
        )
        .await?
        .require_ok("plan undo --yes")?;

    let plan_copy = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "plan",
                "clone",
                "--name",
                "Cloned GA Plan",
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan clone")?;
    check(
        plan_copy
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id != plan_id),
        format!("plan clone should return distinct plan id: {plan_copy}"),
    )?;
    Ok(())
}

async fn run_share_and_gc_blobs(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
    png_att_id: &str,
) -> TestResult {
    let share = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "share",
                "create",
                "--label",
                "External Review",
                "--mode",
                "live",
                "--access-mode",
                "link",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org share create")?;
    let share_id = str_at(&share, "/id", "share id")?;
    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "org", "share", "rotate", &share_id],
            Some(pat),
        )
        .await?
        .require_ok("org share rotate")?;
    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "org", "share", "revoke", &share_id, "--yes",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org share revoke")?;

    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "doc", "file", "rm", png_att_id, "--yes",
            ],
            Some(pat),
        )
        .await?
        .require_ok("doc file rm png")?;
    let cfg_str = h.server_config_path.to_string_lossy().into_owned();
    let gc_run = h
        .run_cli(
            &[
                "--config",
                &cfg_str,
                "server",
                "db",
                "gc-blobs",
                "--grace-days",
                "0",
            ],
            None,
        )
        .await?;
    check_eq(
        &gc_run.code,
        &0,
        &format!("gc-blobs exit code (stderr={})", gc_run.stderr),
    )?;
    assert_no_hangul("gc-blobs stdout", &gc_run.stdout)?;
    check(
        gc_run.stdout.contains("purged=1") && gc_run.stdout.contains("purged_thumbs=1"),
        format!(
            "expected purged=1 & purged_thumbs=1 in gc-blobs output: {}",
            gc_run.stdout
        ),
    )?;
    Ok(())
}
