//! 전수 감사에서 확인된 저장소 계층 결함의 회귀 테스트.

use rusqlite::params;
use serde_json::json;
use xplanner_domain::{
    BulkUpsertResourcesInput, ConflictPolicy, CreateResourceInput, CreateStakeholderInput,
    DomainCommand, GlobalQueryParams, MutationBatch, UpsertAssignmentRateInput,
    UpsertResourceRateInput, UpsertTaskCostInput, WorkspaceInviteLinkRecord,
};

use crate::sqlite::SqliteStorage;
use crate::{StorageBackend, StorageError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW: &str = "2026-12-17T05:30:00.000Z";

/// `ws_a` 아래 `plan_a`, `plan_b` 와 `ws_b`, 사용자 `u1`(`ws_a` 정회원), `u2`를 만든다.
fn seed() -> Result<SqliteStorage, Box<dyn std::error::Error>> {
    let db = SqliteStorage::open_in_memory()?;
    db.migrate()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO users (id, email, display_name, created_at, updated_at)
             VALUES ('u1', 'u1@corp.kr', '사용자1', ?1, ?1),
                    ('u2', 'u2@corp.kr', '사용자2', ?1, ?1)",
            params![NOW],
        )?;
        c.execute(
            "INSERT INTO workspaces (id, name, created_at, updated_at)
             VALUES ('ws_a', '조직A', ?1, ?1), ('ws_b', '조직B', ?1, ?1)",
            params![NOW],
        )?;
        c.execute(
            "INSERT INTO workspace_members (id, workspace_id, user_id, role, joined_at)
             VALUES ('wm1', 'ws_a', 'u1', 'editor', ?1)",
            params![NOW],
        )?;
        c.execute(
            "INSERT INTO plans (id, workspace_id, name, start_date, status_date, created_at, updated_at)
             VALUES ('plan_a', 'ws_a', '플랜A', '2026-01-05', '2026-12-17', ?1, ?1),
                    ('plan_b', 'ws_a', '플랜B', '2026-01-05', '2026-12-17', ?1, ?1)",
            params![NOW],
        )?;
        Ok(())
    })?;
    Ok(db)
}

fn stakeholder(id: &str, name: &str) -> Result<CreateStakeholderInput, serde_json::Error> {
    serde_json::from_value(json!({ "id": id, "name": name }))
}

#[test]
fn stakeholder_batch_cannot_overwrite_other_plan_row() -> TestResult {
    let db = seed()?;
    db.put_stakeholders_batch_inner("plan_a", "u1", "tx1", &[stakeholder("stk_1", "원본")?], NOW)?;

    let res = db.put_stakeholders_batch_inner(
        "plan_b",
        "u1",
        "tx2",
        &[stakeholder("stk_1", "탈취")?],
        NOW,
    );
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");

    let (plan_id, name): (String, String) = db.with_conn(|c| {
        c.query_row(
            "SELECT plan_id, name FROM stakeholders WHERE id = 'stk_1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    })?;
    assert_eq!((plan_id.as_str(), name.as_str()), ("plan_a", "원본"));
    Ok(())
}

#[test]
fn plan_scoped_batches_cannot_overwrite_other_plan_rows() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO resources (id, workspace_id, display_name, created_at, updated_at)
             VALUES ('r_a', 'ws_a', '리소스A', ?1, ?1)",
            params![NOW],
        )
    })?;
    let asg = |role: &str| {
        serde_json::from_value(json!({
            "id": "asg_1", "resourceId": "r_a", "projectRole": role,
            "startDate": "2026-01-05", "endDate": "2026-06-30"
        }))
    };
    db.put_resource_assignments_batch_inner("plan_a", "u1", "tx1", &[asg("원본")?], NOW)?;
    let res = db.put_resource_assignments_batch_inner("plan_b", "u1", "tx2", &[asg("탈취")?], NOW);
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");

    let cost = |amount: i64| {
        serde_json::from_value(json!({
            "id": "cst_1", "periodStart": "2026-11-01", "periodEnd": "2026-11-30", "amount": amount
        }))
    };
    db.put_cost_actuals_batch_inner("plan_a", "u1", "tx3", &[cost(100)?], NOW)?;
    let res = db.put_cost_actuals_batch_inner("plan_b", "u1", "tx4", &[cost(999)?], NOW);
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");

    let sol =
        |name: &str| serde_json::from_value(json!({ "id": "sol_1", "name": name, "unitCost": 1 }));
    db.put_solutions_batch_inner("plan_a", "u1", "tx5", &[sol("원본")?], NOW)?;
    let res = db.put_solutions_batch_inner("plan_b", "u1", "tx6", &[sol("탈취")?], NOW);
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");

    let owners: Vec<String> = db.with_conn(|c| {
        let mut stmt = c.prepare(
            "SELECT plan_id FROM resource_assignments WHERE id = 'asg_1'
             UNION ALL SELECT plan_id FROM finance_cost_actuals WHERE id = 'cst_1'
             UNION ALL SELECT plan_id FROM finance_solutions WHERE id = 'sol_1'",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    })?;
    assert_eq!(owners, vec!["plan_a", "plan_a", "plan_a"]);
    Ok(())
}

#[test]
fn finance_upserts_reject_rows_owned_by_other_tenant() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO wbs_tasks (id, plan_id, rank, name, created_at, updated_at)
             VALUES ('t_a', 'plan_a', 'a0', '작업A', ?1, ?1)",
            params![NOW],
        )?;
        c.execute(
            "INSERT INTO resources (id, workspace_id, display_name, created_at, updated_at)
             VALUES ('r_a', 'ws_a', '리소스A', ?1, ?1)",
            params![NOW],
        )?;
        c.execute(
            "INSERT INTO resource_assignments (id, plan_id, resource_id, start_date, end_date, created_at, updated_at)
             VALUES ('asg_a', 'plan_a', 'r_a', '2026-01-05', '2026-06-30', ?1, ?1)",
            params![NOW],
        )?;
        Ok(())
    })?;

    let cost = UpsertTaskCostInput {
        wbs_task_id: "t_a".to_string(),
        actual_cost: 100,
    };
    db.upsert_task_cost_inner("plan_a", "u1", "tx1", &cost, NOW)?;
    let hijack = UpsertTaskCostInput {
        wbs_task_id: "t_a".to_string(),
        actual_cost: 999,
    };
    let res = db.upsert_task_cost_inner("plan_b", "u1", "tx2", &hijack, NOW);
    assert!(matches!(res, Err(StorageError::NotFound(_))), "{res:?}");
    let stored: i64 = db.with_conn(|c| {
        c.query_row(
            "SELECT actual_cost FROM finance_task_costs WHERE wbs_task_id = 't_a'",
            [],
            |r| r.get(0),
        )
    })?;
    assert_eq!(stored, 100);

    let rate = UpsertAssignmentRateInput {
        assignment_id: None,
        monthly_rate: Some(5_000_000),
        daily_rate: None,
        billing_rate: None,
    };
    let res = db.upsert_assignment_rate_inner("plan_b", "asg_a", "u1", "tx3", &rate, NOW);
    assert!(matches!(res, Err(StorageError::NotFound(_))), "{res:?}");

    let rr = UpsertResourceRateInput {
        default_monthly_rate: Some(7_000_000),
        default_daily_rate: None,
        currency: None,
    };
    db.upsert_resource_rate_inner("ws_a", "r_a", &rr, NOW)?;
    let res = db.upsert_resource_rate_inner("ws_b", "r_a", &rr, NOW);
    assert!(res.is_err(), "{res:?}");
    let owner: String = db.with_conn(|c| {
        c.query_row(
            "SELECT workspace_id FROM finance_resource_rates WHERE resource_id = 'r_a'",
            [],
            |r| r.get(0),
        )
    })?;
    assert_eq!(owner, "ws_a");
    Ok(())
}

#[test]
fn bulk_upsert_resources_does_not_return_other_workspace_row() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO resources (id, workspace_id, display_name, created_at, updated_at)
             VALUES ('r_a', 'ws_a', '리소스A', ?1, ?1)",
            params![NOW],
        )
    })?;
    let input = BulkUpsertResourcesInput {
        resources: vec![serde_json::from_value::<CreateResourceInput>(
            json!({ "id": "r_a", "displayName": "탈취" }),
        )?],
    };
    let res = db.bulk_upsert_resources_inner("ws_b", &input, NOW);
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");
    Ok(())
}

#[test]
fn break_glass_keeps_permanent_member_permanent() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO plan_members (id, plan_id, user_id, role, created_at, updated_at)
             VALUES ('pm1', 'plan_a', 'u1', 'editor', ?1, ?1)",
            params![NOW],
        )
    })?;
    db.grant_plan_break_glass_inner("plan_a", "u1", "pm_new", "2026-12-18T05:30:00.000Z", NOW)?;
    let until: Option<String> = db.with_conn(|c| {
        c.query_row(
            "SELECT admin_grant_until FROM plan_members WHERE plan_id = 'plan_a' AND user_id = 'u1'",
            [],
            |r| r.get(0),
        )
    })?;
    assert_eq!(until, None);
    Ok(())
}

#[test]
fn client_op_id_survives_leading_noop_command() -> TestResult {
    let db = seed()?;
    let batch = MutationBatch {
        client_op_id: Some("cop-1".to_string()),
        tx_id: "tx-1".to_string(),
        base_seq: 0,
        commands: vec![
            DomainCommand::WbsTaskDeleteSubtree {
                task_id: "missing".to_string(),
            },
            DomainCommand::WbsTaskCreate {
                task_id: "t_new".to_string(),
                parent_id: None,
                rank: "a0".to_string(),
                name: "신규".to_string(),
                duration: 1,
                custom_code: None,
            },
        ],
    };
    let first =
        db.apply_mutation_batch_inner("plan_a", "u1", &batch, ConflictPolicy::HybridLww, NOW)?;
    assert!(!first.deduplicated);
    let retry =
        db.apply_mutation_batch_inner("plan_a", "u1", &batch, ConflictPolicy::HybridLww, NOW)?;
    assert!(retry.deduplicated);
    Ok(())
}

#[test]
fn tokenless_device_code_failure_does_not_touch_other_requests() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO device_auths (id, connect_token_hash, expires_at, created_at)
             VALUES ('dev1', 'hash1', '2099-01-01T00:00:00.000Z', ?1)",
            params![NOW],
        )
    })?;
    for _ in 0..5 {
        assert!(!db.record_device_auth_failed_attempt_inner(None, NOW)?);
    }
    let (attempts, status): (i64, String) = db.with_conn(|c| {
        c.query_row(
            "SELECT failed_attempts, status FROM device_auths WHERE id = 'dev1'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    })?;
    assert_eq!((attempts, status.as_str()), (0, "pending"));
    Ok(())
}

#[test]
fn access_request_dedupes_pending_and_respects_max_uses() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        c.execute(
            "INSERT INTO workspace_invite_links
               (id, workspace_id, token_hash, require_approval, max_uses, created_at, updated_at)
             VALUES ('link1', 'ws_b', 'th1', 1, 1, ?1, ?1)",
            params![NOW],
        )
    })?;
    let link = WorkspaceInviteLinkRecord {
        id: "link1".to_string(),
        workspace_id: "ws_b".to_string(),
        token_hint: String::new(),
        default_role: "viewer".to_string(),
        require_approval: true,
        allowed_domains: Vec::new(),
        max_uses: Some(1),
        use_count: 0,
        expires_at: None,
        revoked_at: None,
        created_by: None,
        created_at: NOW.to_string(),
        updated_at: NOW.to_string(),
    };
    let first = db.submit_access_request_inner(
        &link,
        "req1",
        "wm_x1",
        "u1",
        "u1@corp.kr",
        "corp.kr",
        None,
        NOW,
    )?;
    let again = db.submit_access_request_inner(
        &link,
        "req2",
        "wm_x2",
        "u1",
        "u1@corp.kr",
        "corp.kr",
        None,
        NOW,
    )?;
    assert_eq!(again.id, first.id);

    let res = db.submit_access_request_inner(
        &link,
        "req3",
        "wm_x3",
        "u2",
        "u2@corp.kr",
        "corp.kr",
        None,
        NOW,
    );
    assert!(matches!(res, Err(StorageError::Conflict(_))), "{res:?}");

    let (use_count, rows): (i64, i64) = db.with_conn(|c| {
        c.query_row(
            "SELECT (SELECT use_count FROM workspace_invite_links WHERE id = 'link1'),
                    (SELECT COUNT(*) FROM workspace_access_requests)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    })?;
    assert_eq!((use_count, rows), (1, 1));
    Ok(())
}

#[test]
fn global_tasks_are_sorted_across_plans_with_assignees() -> TestResult {
    let db = seed()?;
    db.with_conn(|c| {
        for (id, plan, seq, updated) in [
            ("et_1", "plan_a", 1, "2026-12-01T00:00:00Z"),
            ("et_2", "plan_b", 1, "2026-12-02T00:00:00Z"),
            ("et_3", "plan_a", 2, "2026-12-03T00:00:00Z"),
            ("et_4", "plan_b", 2, "2026-12-04T00:00:00Z"),
        ] {
            c.execute(
                "INSERT INTO execution_tasks (id, plan_id, seq, title, rank, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?1, 'a0', ?4, ?4)",
                params![id, plan, seq, updated],
            )?;
        }
        c.execute(
            "INSERT INTO entity_assignees (plan_id, entity_type, entity_id, assignee_ref)
             VALUES ('plan_a', 'execution_task', 'et_1', 'u1'),
                    ('plan_b', 'execution_task', 'task-2', 'u2')",
            [],
        )?;
        Ok(())
    })?;

    let all = db.query_global_tasks_inner("ws_a", "u1", &GlobalQueryParams::default())?;
    let ids: Vec<&str> = all
        .items
        .iter()
        .filter_map(|v| v.get("id").and_then(|x| x.as_str()))
        .collect();
    assert_eq!(ids, vec!["et_4", "et_3", "et_2", "et_1"]);

    let assignees = |id: &str| {
        all.items
            .iter()
            .find(|v| v.get("id").and_then(|x| x.as_str()) == Some(id))
            .and_then(|v| v.get("assignees").cloned())
    };
    assert_eq!(assignees("et_1"), Some(json!(["u1", "사용자1"])));
    assert_eq!(assignees("et_4"), Some(json!(["u2", "사용자2"])));
    assert_eq!(assignees("et_3"), Some(json!([])));
    Ok(())
}

#[test]
fn migration_adds_plan_scope_indexes() -> TestResult {
    let db = seed()?;
    let names: Vec<String> = db.with_conn(|c| {
        let mut stmt = c.prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    })?;
    for expected in [
        "idx_attachments_plan",
        "idx_stakeholders_plan",
        "idx_res_asg_plan",
        "idx_fin_cost_actuals_plan",
        "idx_fin_solutions_plan",
        "idx_fin_task_costs_plan",
        "idx_fin_asg_rates_plan",
        "idx_entity_labels_plan",
        "idx_intakes_target_wbs",
        "idx_raci_plan_task",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing index {expected}"
        );
    }
    Ok(())
}
