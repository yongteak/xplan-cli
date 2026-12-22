//! Test 1 Phase A: Schema `possibleValues`, workspace/plan/org setup, multi-phase WBS import,
//! unified WBS key resolution, and baseline auto-capture + `activeBaselineId` persistence.

use std::fs;

use serde_json::{json, Value};

use super::{check, check_eq, str_at, DogfoodHarness, TestResult};

#[expect(
    clippy::struct_field_names,
    reason = "context holds distinct entity IDs passed between dogfood phases"
)]
pub(crate) struct DogfoodContext {
    pub(crate) plan_id: String,
    pub(crate) res_id: String,
    pub(crate) st1_id: String,
    pub(crate) st2_id: String,
    pub(crate) png_att_id: String,
}

pub(crate) async fn run_org_wbs_and_baseline_phase(
    h: &DogfoodHarness,
    pat: &str,
) -> TestResult<DogfoodContext> {
    let (plan_id, res_id, st1_id, st2_id) = setup_workspace_plan_and_org(h, pat).await?;
    import_wbs_and_verify_keys(h, pat, &plan_id).await?;
    verify_baseline_auto_capture(h, pat, &plan_id).await?;

    Ok(DogfoodContext {
        plan_id,
        res_id,
        st1_id,
        st2_id,
        png_att_id: String::new(),
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI setup for workspace, plan, team, resource, rates, and stakeholders"
)]
async fn setup_workspace_plan_and_org(
    h: &DogfoodHarness,
    pat: &str,
) -> TestResult<(String, String, String, String)> {
    let ws = h
        .run_cli(
            &["-q", "workspace", "create", "--name", "Code-to-Plan Lab"],
            Some(pat),
        )
        .await?
        .require_ok("workspace create")?;
    let ws_id = str_at(&ws, "/id", "workspace id")?;

    let ws_list = h
        .run_cli(&["-q", "workspace", "ls"], Some(pat))
        .await?
        .require_ok("workspace ls")?;
    check(
        ws_list
            .get("workspaces")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|w| w.get("id") == Some(&json!(ws_id)))),
        format!("workspace ls missing created workspace: {ws_list}"),
    )?;

    let plan = h
        .run_cli(
            &[
                "-q",
                "-w",
                &ws_id,
                "plan",
                "create",
                "--name",
                "XPlanFlow v1.0 GA",
                "--visibility",
                "workspace",
                "--start-date",
                "2026-12-01",
                "--status-date",
                "2026-12-17",
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan create")?;
    let plan_id = str_at(&plan, "/id", "plan id")?;

    let team = h
        .run_cli(
            &[
                "-q",
                "-w",
                &ws_id,
                "org",
                "team",
                "create",
                "--name",
                "Platform Core",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org team create")?;
    let team_id = str_at(&team, "/id", "team id")?;

    let res = h
        .run_cli(
            &[
                "-q",
                "-w",
                &ws_id,
                "org",
                "resource",
                "create",
                "--name",
                "Alice Lead",
                "--team-id",
                &team_id,
                "--employment-type",
                "permanent",
                "--grade",
                "Senior",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org resource create")?;
    let res_id = str_at(&res, "/id", "resource id")?;
    check_eq(
        &res.get("employmentType").and_then(Value::as_str),
        &Some("permanent"),
        "canonical lowercase employmentType",
    )?;
    check_eq(
        &res.get("grade").and_then(Value::as_str),
        &Some("senior"),
        "canonical lowercase grade",
    )?;

    let rate = h
        .run_cli(
            &[
                "-q",
                "-w",
                &ws_id,
                "org",
                "resource",
                "rates",
                "set",
                &res_id,
                "--monthly-rate",
                "12000000",
                "--daily-rate",
                "600000",
                "--currency",
                "KRW",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org resource rates set")?;
    check_eq(
        &rate.get("defaultMonthlyRate").and_then(Value::as_i64),
        &Some(12_000_000),
        "resource defaultMonthlyRate",
    )?;

    let st1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                &plan_id,
                "org",
                "stakeholder",
                "create",
                "--name",
                "Jane Sponsor",
                "--org",
                "Exec",
                "--role",
                "Sponsor",
                "--interest",
                "high",
                "--influence",
                "high",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org stakeholder 1 create")?;
    let st2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                &plan_id,
                "org",
                "stakeholder",
                "create",
                "--name",
                "Bob Architect",
                "--org",
                "Eng",
                "--role",
                "Lead",
                "--interest",
                "high",
                "--influence",
                "medium",
            ],
            Some(pat),
        )
        .await?
        .require_ok("org stakeholder 2 create")?;

    Ok((
        plan_id,
        res_id,
        str_at(&st1, "/id", "stakeholder 1 id")?,
        str_at(&st2, "/id", "stakeholder 2 id")?,
    ))
}

#[expect(
    clippy::too_many_lines,
    reason = "multi-phase WBS JSON payload, dry-run/execute/idempotency, and unified key checks"
)]
async fn import_wbs_and_verify_keys(h: &DogfoodHarness, pat: &str, plan_id: &str) -> TestResult {
    let wbs_file = h.work_dir().join("wbs_dogfood.json");
    let wbs_payload = json!({
        "baseSeq": 0,
        "tasks": [
            { "id": "p1", "name": "Phase 1: Analysis & Design", "duration": 1, "rank": "a0" },
            {
                "id": "t11", "parentId": "p1", "name": "API Spec", "duration": 5, "rank": "a0",
                "customCode": "WBS-AN-01", "percentComplete": 80,
                "constraintType": "SNET", "constraintDate": "2026-12-02", "deadline": "2026-12-12"
            },
            {
                "id": "t12", "parentId": "p1", "name": "UI Wireframes", "duration": 4, "rank": "a1",
                "customCode": "WBS-DE-01", "percentComplete": 50
            },
            { "id": "p2", "name": "Phase 2: Build & Release", "duration": 1, "rank": "a1" },
            {
                "id": "t21", "parentId": "p2", "name": "Backend Core", "duration": 6, "rank": "a0",
                "customCode": "WBS-BE-01", "percentComplete": 40,
                "constraintType": "MSO", "constraintDate": "2026-12-08"
            },
            {
                "id": "t22", "parentId": "p2", "name": "Integration QA", "duration": 3, "rank": "a1",
                "customCode": "WBS-QA-01", "percentComplete": 20
            },
            {
                "id": "ms1", "parentId": "p2", "name": "GA Launch", "duration": 0, "rank": "a2",
                "customCode": "MS-GA-01", "progressMethod": "milestone", "deadline": "2026-12-30"
            }
        ],
        "dependencies": [
            { "id": "d1", "predecessorId": "t11", "successorId": "t12", "depType": "FS", "lag": 1 },
            { "id": "d2", "predecessorId": "t12", "successorId": "t21", "depType": "SS", "lag": 2 },
            { "id": "d3", "predecessorId": "t21", "successorId": "t22", "depType": "FF", "lag": -1 },
            { "id": "d4", "predecessorId": "t22", "successorId": "ms1", "depType": "FS", "lag": 0 }
        ]
    });
    fs::write(&wbs_file, wbs_payload.to_string()).map_err(|e| format!("write wbs file: {e}"))?;
    let wbs_str = wbs_file.to_string_lossy().into_owned();

    let dry = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "import",
                &wbs_str,
                "--dry-run",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs import --dry-run")?;
    check_eq(
        &dry.get("dryRun").and_then(Value::as_bool),
        &Some(true),
        "wbs dryRun",
    )?;

    let exec1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "import",
                &wbs_str,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs import --execute")?;
    check_eq(
        &exec1
            .pointer("/result/deduplicated")
            .and_then(Value::as_bool),
        &Some(false),
        "1st wbs import deduplicated=false",
    )?;

    let exec2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "import",
                &wbs_str,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs import idempotent re-run")?;
    check_eq(
        &exec2
            .pointer("/result/deduplicated")
            .and_then(Value::as_bool),
        &Some(true),
        "idempotent wbs import deduplicated=true",
    )?;

    for key in ["t11", "WBS-AN-01", "WBS-1.1"] {
        let got = h
            .run_cli(&["-q", "--plan", plan_id, "wbs", "get", key], Some(pat))
            .await?
            .require_ok(&format!("wbs get {key}"))?;
        check_eq(
            &got.pointer("/task/id").and_then(Value::as_str),
            &Some("t11"),
            &format!("wbs get {key} resolves to t11"),
        )?;
    }

    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "wbs", "dep", "add", "--from", "WBS-1.1", "--to",
                "MS-GA-01", "--type", "FS", "--lag", "0",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs dep add outline->customCode")?;
    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "wbs", "dep", "add", "--from", "t12", "--to", "WBS-2.2",
                "--type", "SS", "--lag", "1",
            ],
            Some(pat),
        )
        .await?
        .require_ok("wbs dep add rawId->outline")?;
    Ok(())
}

async fn verify_baseline_auto_capture(h: &DogfoodHarness, pat: &str, plan_id: &str) -> TestResult {
    let bl = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "plan",
                "snapshot",
                "create",
                "--kind",
                "baseline",
                "--name",
                "GA Baseline v1",
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan snapshot create baseline")?;
    let bl_id = str_at(&bl, "/id", "baseline id")?;
    let finish = str_at(&bl, "/payload/projectFinish", "baseline projectFinish")?;
    check(
        finish.len() == 10,
        format!("expected YYYY-MM-DD projectFinish, got {finish}"),
    )?;
    check_eq(
        &bl.pointer("/payload/tasks/t11/customCode")
            .and_then(Value::as_str),
        &Some("WBS-AN-01"),
        "baseline auto-captured tasks map",
    )?;

    let patched = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "plan",
                "patch",
                "--active-baseline-id",
                &bl_id,
            ],
            Some(pat),
        )
        .await?
        .require_ok("plan patch --active-baseline-id")?;
    check_eq(
        &patched.get("activeBaselineId").and_then(Value::as_str),
        &Some(bl_id.as_str()),
        "PlanSummary activeBaselineId",
    )?;

    let core = h
        .run_cli(&["-q", "--plan", plan_id, "plan", "core"], Some(pat))
        .await?
        .require_ok("plan core")?;
    check_eq(
        &core
            .pointer("/plan/activeBaselineId")
            .and_then(Value::as_str),
        &Some(bl_id.as_str()),
        "core.plan.activeBaselineId",
    )?;
    check_eq(
        &core
            .pointer("/settings/activeBaselineId")
            .and_then(Value::as_str),
        &Some(bl_id.as_str()),
        "core.settings.activeBaselineId",
    )?;
    Ok(())
}
