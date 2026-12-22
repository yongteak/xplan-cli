//! Test 1 Phase B1: Execution tasks, QA gate transitions (auto-settle & Hard Lock),
//! checklists, collaboration metadata, RAID all 6 kinds, raise-issue/supersede, and intake triage.

use serde_json::Value;

use super::{check, check_eq, str_at, DogfoodHarness, TestResult};

pub(crate) async fn run_tasks_gates_and_collab(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
    res_id: &str,
) -> TestResult {
    verify_gate_auto_settle(h, pat, plan_id).await?;
    let t2_key = verify_gate_hard_lock_and_checklist(h, pat, plan_id).await?;
    verify_task_collab_links(h, pat, plan_id, &t2_key, res_id).await
}

async fn verify_gate_auto_settle(h: &DogfoodHarness, pat: &str, plan_id: &str) -> TestResult {
    let t1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "create",
                "--title",
                "Implement Auth",
                "--status",
                "inProgress",
                "--priority",
                "urgent",
            ],
            Some(pat),
        )
        .await?
        .require_ok("task 1 create")?;
    let t1_key = str_at(&t1, "/humanKey", "task 1 humanKey")?;
    let g1 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "gate",
                "create",
                "--task",
                &t1_key,
                "--title",
                "Unit QA",
                "--gate-type",
                "qa",
            ],
            Some(pat),
        )
        .await?
        .require_ok("gate 1 create")?;
    let g1_id = str_at(&g1, "/id", "gate 1 id")?;
    for st in ["ready", "passed"] {
        let _ = h
            .run_cli(
                &[
                    "-q", "--plan", plan_id, "task", "gate", "patch", &g1_id, "--status", st,
                ],
                Some(pat),
            )
            .await?
            .require_ok(&format!("gate 1 -> {st}"))?;
    }
    let t1_after = h
        .run_cli(
            &["-q", "--plan", plan_id, "task", "get", &t1_key],
            Some(pat),
        )
        .await?
        .require_ok("task 1 get after gate passed")?;
    check_eq(
        &t1_after.get("status").and_then(Value::as_str),
        &Some("done"),
        "passing gate auto-settles task to done",
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI verification of failed QA gate Hard Lock and checklist conversion"
)]
async fn verify_gate_hard_lock_and_checklist(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult<String> {
    let t2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "create",
                "--title",
                "Security Hardening",
                "--status",
                "inProgress",
                "--priority",
                "urgent",
                "--due-date",
                "2026-12-18",
            ],
            Some(pat),
        )
        .await?
        .require_ok("task 2 create")?;
    let t2_key = str_at(&t2, "/humanKey", "task 2 humanKey")?;
    let g2 = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "gate",
                "create",
                "--task",
                &t2_key,
                "--title",
                "Sec Audit",
                "--gate-type",
                "security",
            ],
            Some(pat),
        )
        .await?
        .require_ok("gate 2 create")?;
    let g2_id = str_at(&g2, "/id", "gate 2 id")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "gate",
                "patch",
                &g2_id,
                "--status",
                "failed",
                "--fail-reason",
                "Missing CSP header",
            ],
            Some(pat),
        )
        .await?
        .require_ok("gate 2 failed")?;
    let _ = h
        .run_cli(
            &[
                "-q", "--plan", plan_id, "task", "patch", &t2_key, "--status", "done",
            ],
            Some(pat),
        )
        .await?
        .require_err_code("invariant_violation", "failed gate triggers Hard Lock")?;

    let chk = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "checklist",
                "create",
                "--owner",
                &t2_key,
                "--label",
                "Add HSTS response header",
            ],
            Some(pat),
        )
        .await?
        .require_ok("checklist create")?;
    let chk_id = str_at(&chk, "/id", "checklist id")?;
    let promoted = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "checklist",
                "convert-to-task",
                &chk_id,
            ],
            Some(pat),
        )
        .await?
        .require_ok("checklist convert-to-task")?;
    check(
        promoted.get("humanKey").and_then(Value::as_str).is_some(),
        format!("converted task missing humanKey: {promoted}"),
    )?;
    Ok(t2_key)
}

async fn verify_task_collab_links(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
    t2_key: &str,
    res_id: &str,
) -> TestResult {
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "assignee",
                "set",
                "--entity-type",
                "execution_task",
                "--entity-id",
                t2_key,
                "--assignees",
                res_id,
            ],
            Some(pat),
        )
        .await?
        .require_ok("task assignee set")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "label",
                "set",
                "--entity-type",
                "execution_task",
                "--entity-id",
                t2_key,
                "--labels",
                "ga,security",
            ],
            Some(pat),
        )
        .await?
        .require_ok("task label set")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "comment",
                "create",
                "execution_task",
                t2_key,
                "--body",
                "CSP header PR queued",
            ],
            Some(pat),
        )
        .await?
        .require_ok("task comment create")?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "task",
                "link",
                "create",
                "--source-type",
                "execution_task",
                "--source-id",
                t2_key,
                "--target-type",
                "wbs_task",
                "--target-id",
                "WBS-1.1",
                "--relation",
                "schedule_link",
            ],
            Some(pat),
        )
        .await?
        .require_ok("task link create")?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential CLI verification of all 6 RAID kinds, raise-issue, supersede, and intake triage"
)]
pub(crate) async fn run_raid_and_intake(
    h: &DogfoodHarness,
    pat: &str,
    plan_id: &str,
) -> TestResult {
    let mut risk_key = String::new();
    let mut dec_key = String::new();
    for kind in [
        "issue",
        "risk",
        "decision",
        "policy",
        "change",
        "assumption",
    ] {
        let rec = h
            .run_cli(
                &[
                    "-q",
                    "--plan",
                    plan_id,
                    "record",
                    "create",
                    "--kind",
                    kind,
                    "--title",
                    &format!("Dogfood {kind} record"),
                    "--severity",
                    "high",
                ],
                Some(pat),
            )
            .await?
            .require_ok(&format!("record create {kind}"))?;
        let key = str_at(&rec, "/humanKey", &format!("{kind} humanKey"))?;
        if kind == "risk" {
            risk_key = key;
        } else if kind == "decision" {
            dec_key = key;
        }
    }

    let escalated = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "raise-issue",
                &risk_key,
                "--title",
                "Escalated Risk Issue",
                "--severity",
                "high",
            ],
            Some(pat),
        )
        .await?
        .require_ok("record raise-issue")?;
    check_eq(
        &escalated.get("kind").and_then(Value::as_str),
        &Some("issue"),
        "raised issue kind",
    )?;

    let superseded = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "supersede",
                &dec_key,
                "--title",
                "ADR v2 (Superseding)",
            ],
            Some(pat),
        )
        .await?
        .require_ok("record supersede")?;
    check_eq(
        &superseded.get("status").and_then(Value::as_str),
        &Some("accepted"),
        "superseding decision status",
    )?;

    let intake = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "intake",
                "create",
                "--title",
                "Client CSV Export",
                "--source",
                "client",
                "--intake-type",
                "newScope",
                "--priority",
                "high",
                "--target-wbs-task-id",
                "WBS-1.1",
                "--gate-tag-type",
                "uat",
                "--criteria",
                "UTF-8 BOM",
                "--criteria",
                "RFC4180 escaping",
            ],
            Some(pat),
        )
        .await?
        .require_ok("record intake create")?;
    let intake_key = str_at(&intake, "/humanKey", "intake humanKey")?;
    let dry = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "intake",
                "accept",
                &intake_key,
                "--dry-run",
            ],
            Some(pat),
        )
        .await?
        .require_ok("record intake accept --dry-run")?;
    check_eq(
        &dry.get("dryRun").and_then(Value::as_bool),
        &Some(true),
        "intake dryRun",
    )?;
    let _ = h
        .run_cli(
            &[
                "-q",
                "--plan",
                plan_id,
                "record",
                "intake",
                "accept",
                &intake_key,
                "--execute",
            ],
            Some(pat),
        )
        .await?
        .require_ok("record intake accept --execute")?;
    Ok(())
}
