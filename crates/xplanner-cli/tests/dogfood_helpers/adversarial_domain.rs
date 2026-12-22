//! Test 2 Part A: Domain invariant counterexamples (WBS DAG cycle, ancestor-descendant dep,
//! negative duration, QA gate transitions & Hard Lock, RACI double-A, invalid enums with
//! structured `details`, invalid Human Keys, and destructive confirmation guard).

use std::fs;

use serde_json::{json, Value};

use super::{assert_no_hangul, check, check_eq, str_at, DogfoodHarness, TestResult};

pub(crate) async fn verify_wbs_invariants(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult {
    let seed_file = h.work_dir().join("adv_wbs.json");
    let seed = json!({
        "baseSeq": 0,
        "tasks": [
            { "id": "p1", "name": "Parent Phase", "duration": 1, "rank": "a0" },
            { "id": "c1", "parentId": "p1", "name": "Child 1", "duration": 3, "rank": "a0" },
            { "id": "c2", "parentId": "p1", "name": "Child 2", "duration": 4, "rank": "a1" }
        ],
        "dependencies": [
            { "id": "dep-12", "predecessorId": "c1", "successorId": "c2", "depType": "FS", "lag": 0 }
        ]
    });
    fs::write(&seed_file, seed.to_string()).map_err(|e| format!("write adv_wbs: {e}"))?;
    let seed_str = seed_file.to_string_lossy().into_owned();
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "import",
                &seed_str,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("seed adversarial WBS")?;

    // 1. WBS DAG cycle -> 409 invariant_violation
    let cyc = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "wbs", "dep", "add", "--from", "c2", "--to", "c1",
                "--type", "FS",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "WBS DAG cycle")?;
    check_eq(
        &cyc.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(409),
        "WBS DAG cycle httpStatus=409",
    )?;

    // 2. Ancestor-descendant dep -> 409 invariant_violation
    let anc = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "wbs", "dep", "add", "--from", "p1", "--to", "c1",
                "--type", "FS",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "WBS ancestor-descendant dep")?;
    check_eq(
        &anc.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(409),
        "WBS ancestor-descendant httpStatus=409",
    )?;

    // 3. Negative duration -> 400 validation_failed (CLI + raw API)
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "wbs",
                "patch",
                "c1",
                "--duration=-5",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "WBS negative duration CLI")?;
    let neg_api = h
        .run_cli(
            &[
                "-q",
                "api",
                "POST",
                &format!("/plans/{plan_id}/mutations"),
                "-d",
                r#"{"txId":"tx-neg","baseSeq":4,"commands":[{"op":"wbs_task_patch","task_id":"c1","base_row_version":1,"fields":{"duration":-5}}]}"#,
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "WBS negative duration API")?;
    check_eq(
        &neg_api.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(400),
        "WBS negative duration API httpStatus=400",
    )?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential adversarial QA gate transitions, Hard Lock, and destructive confirmation matrix"
)]
pub(crate) async fn verify_qa_gate_and_destructive_invariants(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult {
    let task = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "create",
                "--title",
                "Gate Target",
                "--status",
                "inProgress",
                "--priority",
                "important",
            ],
            Some(pat),
        )
        .await?
        .require_ok("create gate target task")?;
    let task_key = str_at(&task, "/humanKey", "gate task humanKey")?;

    let gate = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "gate",
                "create",
                "--task",
                &task_key,
                "--title",
                "QA Gate",
                "--gate-type",
                "qa",
            ],
            Some(pat),
        )
        .await?
        .require_ok("create qa gate")?;
    let gate_id = str_at(&gate, "/id", "gate id")?;

    // Direct unverified -> passed -> 409
    let skip = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "task", "gate", "patch", &gate_id, "--status", "passed",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "QA gate unverified->passed")?;
    check_eq(
        &skip.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(409),
        "gate skip httpStatus=409",
    )?;

    // failed without --fail-reason -> 400 (CLI guard + raw API guard)
    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "task", "gate", "patch", &gate_id, "--status", "failed",
            ],
            Some(pat),
        )
        .await?
        .require_err_code(
            "validation_failed",
            "QA gate failed without --fail-reason CLI",
        )?;
    let raw_fail = h
        .run_cli(
            &[
                "-q",
                "api",
                "PATCH",
                &format!("/plans/{plan_id}/gates/{gate_id}"),
                "-d",
                r#"{"status":"failed"}"#,
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "QA gate failed without failReason API")?;
    check_eq(
        &raw_fail
            .pointer("/error/httpStatus")
            .and_then(Value::as_u64),
        &Some(400),
        "gate missing failReason API httpStatus=400",
    )?;

    // Mark gate failed with reason, then try marking task done -> 409 Hard Lock
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "gate",
                "patch",
                &gate_id,
                "--status",
                "failed",
                "--fail-reason",
                "Regression detected",
            ],
            Some(pat),
        )
        .await?
        .require_ok("mark gate failed with reason")?;
    let lock = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "task", "patch", &task_key, "--status", "done",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "mark task done with failed gate")?;
    check_eq(
        &lock.pointer("/error/httpStatus").and_then(Value::as_u64),
        &Some(409),
        "Hard Lock httpStatus=409",
    )?;

    // Destructive command without --yes -> confirmation_required
    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "task", "rm", &task_key],
            Some(pat),
        )
        .await?
        .require_err_code("confirmation_required", "task rm without --yes")?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential adversarial RACI double-A, invalid enum structured details, and Human Key matrix"
)]
pub(crate) async fn verify_raci_enum_and_human_key_invariants(
    h: &DogfoodHarness,
    pat: &str,
    ws_id: &str,
    plan_id: &str,
) -> TestResult {
    // RACI double-A: CLI invariant_violation + server-side DB Single-A guard
    let s1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "stakeholder",
                "create",
                "--name",
                "S1",
            ],
            Some(pat),
        )
        .await?
        .require_ok("stakeholder S1")?;
    let s2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "stakeholder",
                "create",
                "--name",
                "S2",
            ],
            Some(pat),
        )
        .await?
        .require_ok("stakeholder S2")?;
    let s1_id = str_at(&s1, "/id", "s1")?;
    let s2_id = str_at(&s2, "/id", "s2")?;
    let double_a = json!({
        "entries": [
            { "wbsTaskId": "c1", "stakeholderId": s1_id, "letter": "A" },
            { "wbsTaskId": "c1", "stakeholderId": s2_id, "letter": "A" }
        ]
    })
    .to_string();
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
                &double_a,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "RACI double-A CLI")?;

    // Cross-request RACI double-A: persist first A, then attempt second A for another stakeholder
    let first_a =
        json!({ "entries": [{ "wbsTaskId": "c1", "stakeholderId": s1_id, "letter": "A" }] })
            .to_string();
    let second_a =
        json!({ "entries": [{ "wbsTaskId": "c1", "stakeholderId": s2_id, "letter": "A" }] })
            .to_string();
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
                &first_a,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("RACI first A")?;
    let second_a_run = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "org",
                "raci",
                "put",
                "--data",
                &second_a,
                "--execute",
            ],
            Some(pat),
        )
        .await?;
    check_eq(
        &second_a_run.code,
        &1,
        "RACI cross-request double-A must fail",
    )?;
    assert_no_hangul("RACI cross-request double-A", &second_a_run.stderr)?;
    let second_a_status = second_a_run
        .json_stderr()?
        .pointer("/error/httpStatus")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    check(
        second_a_status == 400 || second_a_status == 409,
        format!("RACI cross-request double-A expected 400/409, got {second_a_status}"),
    )?;

    // Invalid enum: CLI flag + raw API -> 400 structured details.field + details.allowedValues + 0 Hangul
    let cli_bad_enum = h
        .run_cli(
            &[
                "-q",
                "-w",
                ws_id,
                "org",
                "resource",
                "create",
                "--name",
                "Bad",
                "--employment-type",
                "contractor",
            ],
            Some(pat),
        )
        .await?;
    check(
        cli_bad_enum.code != 0,
        "invalid CLI --employment-type must fail",
    )?;
    assert_no_hangul("invalid CLI --employment-type", &cli_bad_enum.stderr)?;

    let api_bad_enum = h
        .run_cli(
            &[
                "-q",
                "api",
                "POST",
                &format!("/workspaces/{ws_id}/resources"),
                "-d",
                r#"{"displayName":"Bad","employmentType":"contractor"}"#,
            ],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "API invalid employmentType")?;
    check_eq(
        &api_bad_enum
            .pointer("/error/httpStatus")
            .and_then(Value::as_u64),
        &Some(400),
        "invalid enum httpStatus=400",
    )?;
    check_eq(
        &api_bad_enum
            .pointer("/error/details/field")
            .and_then(Value::as_str),
        &Some("employmentType"),
        "invalid enum details.field",
    )?;
    let allowed = api_bad_enum
        .pointer("/error/details/allowedValues")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing details.allowedValues: {api_bad_enum}"))?;
    check(
        allowed.contains(&json!("contract")),
        format!("allowedValues missing 'contract': {allowed:?}"),
    )?;

    // Invalid Human Keys: TASK-0, TASK-012, bare 12, cross-entity RISK-1 -> doc get
    for bad_key in ["TASK-0", "TASK-012", "12"] {
        let _ = h
            .run_cli(
                &["-q", "--plan", plan_id, "task", "get", bad_key],
                Some(pat),
            )
            .await?
            .require_err_code("validation_failed", &format!("invalid key {bad_key}"))?;
    }
    let risk = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "create",
                "--kind",
                "risk",
                "--title",
                "Key Guard Risk",
            ],
            Some(pat),
        )
        .await?
        .require_ok("create risk for cross-entity key test")?;
    let risk_key = str_at(&risk, "/humanKey", "risk key")?;
    let _ = h
        .run_cli(
            &["-q", "--plan", plan_id, "doc", "get", &risk_key],
            Some(pat),
        )
        .await?
        .require_err_code("validation_failed", "cross-entity RISK-1 to doc get")?;
    Ok(())
}
