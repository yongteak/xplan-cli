//! Wave 2 governance, organization, global view, admin, and S4 finance CLI commands (`BL-CLI-016`).
//!
//! Included commands:
//! - Organization: `team`, `resource` (including S4 `rates`)
//! - Plan governance and history: `stakeholder`, `raci`, `assignment`, `weekly` (including bundled `guide`),
//!   `snapshot`, `history`, `undo`
//! - Global and personal views: `my-tasks`, `home`, `portfolio`, `global`, `profile`, `notifications`
//! - Access control and administration: `member`, `invite`, `share`, `audit`
//! - S4 finance: `finance`

mod admin;
mod common;
mod finance;
mod notifications;
mod org;
mod plan_gov;
mod views;

pub(crate) use admin::{
    execute_audit, execute_invite, execute_member, execute_share, AuditAction, InviteAction,
    MemberAction, ShareAction,
};
pub(crate) use finance::{execute_finance, FinanceAction};
pub(crate) use notifications::{execute_notifications, NotificationsAction};
pub(crate) use org::{execute_resource, execute_team, ResourceAction, TeamAction};
pub(crate) use plan_gov::{
    execute_assignment, execute_history, execute_raci, execute_snapshot, execute_stakeholder,
    execute_undo, execute_weekly, AssignmentAction, HistoryAction, RaciAction, SnapshotAction,
    StakeholderAction, UndoArgs, WeeklyAction,
};
pub(crate) use views::{
    execute_global, execute_home, execute_my_tasks, execute_portfolio, execute_profile,
    GlobalAction, GlobalFilterArgs, HomeArgs, MyTasksArgs, ProfileArgs,
};

use clap::Subcommand;
use serde_json::Value;

use crate::http_client::ClientRuntime;
use crate::protocol::CliError;

/// Unified organization, governance, access control, and S4 finance subcommands for `xplan org`.
#[derive(Debug, Subcommand)]
pub(crate) enum OrgAction {
    /// List, create, update, delete workspace teams and manage team members
    Team {
        #[command(subcommand)]
        action: TeamAction,
    },
    /// Manage workspace resources and S4 resource billing rates
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },
    /// List, create, update, bulk-save, and delete plan stakeholders
    Stakeholder {
        #[command(subcommand)]
        action: StakeholderAction,
    },
    /// View, dry-run validate, bulk-apply, and delete the plan RACI matrix
    Raci {
        #[command(subcommand)]
        action: RaciAction,
    },
    /// List, create, update, bulk-save, and delete plan resource assignments
    Assignment {
        #[command(subcommand)]
        action: AssignmentAction,
    },
    /// Manage workspace/plan members, impact checks, ownership transfer, and break-glass access
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Manage direct invitations, public invite links, and access requests
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// Create, update, rotate, revoke, and transfer ownership of external read-only share links
    Share {
        #[command(subcommand)]
        action: ShareAction,
    },
    /// Query workspace audit logs and export to CSV
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// [S4] Plan financial summary, budget, cost actuals, task costs, solutions, and assignment rates
    Finance {
        #[command(subcommand)]
        action: FinanceAction,
    },
}

/// Executor for `xplan org <action>`.
pub(crate) fn execute_org(
    action: &OrgAction,
    runtime: &ClientRuntime<'_>,
) -> Result<(Value, String), CliError> {
    match action {
        OrgAction::Team { action } => execute_team(action, runtime),
        OrgAction::Resource { action } => execute_resource(action, runtime),
        OrgAction::Stakeholder { action } => execute_stakeholder(action, runtime),
        OrgAction::Raci { action } => execute_raci(action, runtime),
        OrgAction::Assignment { action } => execute_assignment(action, runtime),
        OrgAction::Member { action } => execute_member(action, runtime),
        OrgAction::Invite { action } => execute_invite(action, runtime),
        OrgAction::Share { action } => execute_share(action, runtime),
        OrgAction::Audit { action } => execute_audit(action, runtime),
        OrgAction::Finance { action } => execute_finance(action, runtime),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use axum::extract::{Path as AxumPath, Query};
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, patch, post, put};
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::notifications::{
        NotificationCategoryArg, NotificationListArgs, NotificationPrefsAction,
        NotificationPrefsSetArgs, NotificationReadAllArgs,
    };
    use super::*;
    use crate::cmd_gov::admin::{InviteLinkAction, InviteRequestAction, TargetScope};
    use crate::cmd_gov::finance::{
        FinanceAssignmentRatesAction, FinanceBudgetAction, FinanceCostActualsAction,
        FinanceSolutionsAction, FinanceTaskCostsAction,
    };
    use crate::cmd_gov::org::ResourceRateAction;
    use crate::cmd_gov::plan_gov::{WeeklyClosedAction, WeeklyDraftAction, WEEKLY_GUIDE_MD};
    use crate::cmd_gov::views::GlobalFilterArgs;
    use crate::cmd_gov::views::TaskStatusFilter;
    use crate::http_client::ClientRuntime;
    use crate::protocol::{ErrorCode, GlobalOpts};
    use crate::secret_store::InMemorySecretStore;

    async fn spawn_mock_server(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        assert!(listener.is_ok());
        if let Ok(listener) = listener {
            if let Ok(addr) = listener.local_addr() {
                tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                });
                return format!("http://{addr}");
            }
        }
        String::new()
    }

    fn make_globals(host: String, ws: &str, plan: &str) -> GlobalOpts {
        GlobalOpts {
            json: true,
            quiet: true,
            profile: Some("test".to_string()),
            workspace: Some(ws.to_string()),
            plan: Some(plan.to_string()),
            locale: Some("ko".to_string()),
            host: Some(host),
            host_from_cli: true,
            client_op_id: Some("op-fixed-001".to_string()),
            config: None,
            log_level: None,
            machine_mode: true,
        }
    }

    fn make_runtime<'a>(
        globals: &'a GlobalOpts,
        config_path: PathBuf,
        store: &'a InMemorySecretStore,
    ) -> Option<ClientRuntime<'a>> {
        ClientRuntime::load(
            globals,
            config_path,
            Some("xp_pat_TestGovToken12345".to_string()),
            store,
        )
        .ok()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn team_and_resource_rates_routes_and_guards() {
        let app = Router::new()
            .route(
                "/api/v2/workspaces/{ws}/teams",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!([{ "id": "tm-1", "workspaceId": ws, "name": "Core" }]))
                })
                .post(|AxumPath(ws): AxumPath<String>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "id": "tm-2", "workspaceId": ws, "name": body["name"] })),
                    )
                }),
            )
            .route(
                "/api/v2/teams/{id}",
                patch(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "id": id, "patched": body }))
                })
                .delete(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({ "deleted": true, "id": id }))
                }),
            )
            .route(
                "/api/v2/teams/{id}/members",
                post(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "updated": true, "teamId": id, "resourceIds": body["resourceIds"] }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/resources/bulk-upsert",
                post(|AxumPath(ws): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "workspaceId": ws, "upserted": body["resources"].as_array().map_or(0, Vec::len) }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/resource-rates",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!([{ "workspaceId": ws, "resourceId": "res-1", "defaultMonthlyRate": 9_000_000 }]))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/resource-rates/{rid}",
                get(|AxumPath((ws, rid)): AxumPath<(String, String)>| async move {
                    Json(json!({ "workspaceId": ws, "resourceId": rid, "currency": "KRW" }))
                })
                .put(|AxumPath((ws, rid)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({ "workspaceId": ws, "resourceId": rid, "saved": body }))
                })
                .delete(|AxumPath((ws, rid)): AxumPath<(String, String)>| async move {
                    Json(json!({ "workspaceId": ws, "resourceId": rid, "deleted": true }))
                }),
            );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-1", "plan-1");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    let listed = execute_team(&TeamAction::Ls, &rt);
                    assert!(listed.is_ok());
                    if let Ok((v, _)) = listed {
                        assert_eq!(v[0]["id"], "tm-1");
                    }

                    let created = execute_team(
                        &TeamAction::Create {
                            name: "Platform".to_string(),
                            id: None,
                            description: Some("Core infra".to_string()),
                            leader_resource_id: None,
                            color: None,
                            icon: None,
                        },
                        &rt,
                    );
                    assert!(created.is_ok());

                    // Destructive guard without --yes
                    let blocked = execute_team(
                        &TeamAction::Rm {
                            id: "tm-1".to_string(),
                            yes: false,
                        },
                        &rt,
                    );
                    assert_eq!(
                        blocked.err().map(|e| e.code),
                        Some(ErrorCode::ConfirmationRequired)
                    );

                    // Destructive with --yes
                    let deleted = execute_team(
                        &TeamAction::Rm {
                            id: "tm-1".to_string(),
                            yes: true,
                        },
                        &rt,
                    );
                    assert!(deleted.is_ok());

                    let members = execute_team(
                        &TeamAction::MembersSet {
                            id: "tm-1".to_string(),
                            resource_ids: vec!["res-1".to_string(), "res-2".to_string()],
                            clear: false,
                        },
                        &rt,
                    );
                    assert!(members.is_ok());
                    if let Ok((v, _)) = members {
                        assert_eq!(v["resourceIds"][1], "res-2");
                    }

                    let bulk = execute_resource(
                        &ResourceAction::BulkUpsert {
                            file: None,
                            data: Some(r#"[{"displayName":"Alice"}]"#.to_string()),
                        },
                        &rt,
                    );
                    assert!(bulk.is_ok());
                    if let Ok((v, _)) = bulk {
                        assert_eq!(v["upserted"], 1);
                    }

                    // S4 resource rates
                    let rate_ls = execute_resource(
                        &ResourceAction::Rates {
                            action: ResourceRateAction::Ls,
                        },
                        &rt,
                    );
                    assert!(rate_ls.is_ok());

                    let rate_set = execute_resource(
                        &ResourceAction::Rates {
                            action: ResourceRateAction::Set {
                                resource_id: "res-1".to_string(),
                                monthly_rate: Some(12_000_000),
                                daily_rate: None,
                                currency: Some("KRW".to_string()),
                            },
                        },
                        &rt,
                    );
                    assert!(rate_set.is_ok());
                    if let Ok((v, _)) = rate_set {
                        assert_eq!(v["saved"]["defaultMonthlyRate"], 12_000_000);
                    }

                    let rate_rm_blocked = execute_resource(
                        &ResourceAction::Rates {
                            action: ResourceRateAction::Rm {
                                resource_id: "res-1".to_string(),
                                yes: false,
                            },
                        },
                        &rt,
                    );
                    assert_eq!(
                        rate_rm_blocked.err().map(|e| e.code),
                        Some(ErrorCode::ConfirmationRequired)
                    );
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn raci_put_defaults_to_dry_run_and_enforces_single_a_and_execute() {
        let put_calls = Arc::new(AtomicUsize::new(0));
        let put_calls_clone = Arc::clone(&put_calls);

        let app = Router::new().route(
            "/api/v2/plans/{plan}/raci",
            put(
                move |AxumPath(plan): AxumPath<String>, Json(body): Json<Value>| {
                    let counter = Arc::clone(&put_calls_clone);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "planId": plan, "entries": body["entries"] }))
                    }
                },
            ),
        );

        let base = spawn_mock_server(app).await;
        let calls_check = Arc::clone(&put_calls);
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-1", "plan-raci");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    let valid_json = r#"{"entries":[{"stakeholderId":"sh-1","wbsTaskId":"t-1","letter":"A"},{"stakeholderId":"sh-2","wbsTaskId":"t-1","letter":"R"}]}"#;

                    // 1. Default dry-run must NOT call server PUT
                    let dry = execute_raci(
                        &RaciAction::Put {
                            file: None,
                            data: Some(valid_json.to_string()),
                            dry_run: false,
                            execute: false,
                        },
                        &rt,
                    );
                    assert!(dry.is_ok());
                    if let Ok((v, _)) = dry {
                        assert_eq!(v["dryRun"], true);
                        assert_eq!(v["executed"], false);
                        assert_eq!(v["entryCount"], 2);
                    }
                    assert_eq!(calls_check.load(Ordering::SeqCst), 0);

                    // 2. Single-A violation must fail with invariant_violation even in dry-run
                    let dup_a = r#"[{"stakeholderId":"sh-1","wbsTaskId":"t-1","letter":"A"},{"stakeholderId":"sh-2","wbsTaskId":"t-1","letter":"A"}]"#;
                    let bad = execute_raci(
                        &RaciAction::Put {
                            file: None,
                            data: Some(dup_a.to_string()),
                            dry_run: false,
                            execute: false,
                        },
                        &rt,
                    );
                    assert_eq!(
                        bad.err().map(|e| e.code),
                        Some(ErrorCode::InvariantViolation)
                    );
                    assert_eq!(calls_check.load(Ordering::SeqCst), 0);

                    // 3. --execute sends PUT to server
                    let exec = execute_raci(
                        &RaciAction::Put {
                            file: None,
                            data: Some(valid_json.to_string()),
                            dry_run: false,
                            execute: true,
                        },
                        &rt,
                    );
                    assert!(exec.is_ok());
                    assert_eq!(calls_check.load(Ordering::SeqCst), 1);
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn weekly_draft_close_closed_guide_and_undo_guard() {
        let app = Router::new()
            .route(
                "/api/v2/plans/{plan}/weekly/draft",
                get(|AxumPath(plan): AxumPath<String>, Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    Json(json!({ "planId": plan, "statusDate": q.get("statusDate").cloned().unwrap_or_default(), "draft": { "summary": "OK" } }))
                })
                .put(|AxumPath(plan): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "planId": plan, "statusDate": body["statusDate"], "draft": body["draft"] }))
                }),
            )
            .route(
                "/api/v2/plans/{plan}/weekly/draft/generate",
                get(|AxumPath(plan): AxumPath<String>, Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    let sd = q.get("statusDate").cloned().unwrap_or_default();
                    Json(json!({
                        "id": format!("draft_{sd}"),
                        "planId": plan,
                        "statusDate": sd,
                        "statusSummary": "Generated live summary",
                        "wbs": [],
                        "issues": []
                    }))
                }),
            )
            .route(
                "/api/v2/plans/{plan}/weekly/close",
                post(|AxumPath(plan): AxumPath<String>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "id": "snap-w1", "planId": plan, "kind": "weekly_closed", "periodKey": body["statusDate"], "note": body["note"] })),
                    )
                }),
            )
            .route(
                "/api/v2/plans/{plan}/weekly/closed",
                get(|AxumPath(plan): AxumPath<String>| async move {
                    Json(json!([{ "id": "snap-w1", "planId": plan, "kind": "weekly_closed" }]))
                }),
            )
            .route(
                "/api/v2/plans/{plan}/undo",
                post(|AxumPath(plan): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "planId": plan, "revertedTxId": body["txId"], "clientOpId": body["clientOpId"], "revertedOps": 3 }))
                }),
            );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-1", "plan-wk");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    // Offline bundled weekly guide
                    let guide = execute_weekly(&WeeklyAction::Guide, &rt);
                    assert!(guide.is_ok());
                    if let Ok((v, human)) = guide {
                        assert_eq!(v["topic"], "weekly");
                        assert!(human.contains("XPlanFlow Weekly Report Guide"));
                        assert_eq!(human, WEEKLY_GUIDE_MD);
                    }

                    let draft_get = execute_weekly(
                        &WeeklyAction::Draft {
                            action: WeeklyDraftAction::Get {
                                status_date: Some("2026-12-18".to_string()),
                            },
                        },
                        &rt,
                    );
                    assert!(draft_get.is_ok());
                    if let Ok((v, _)) = draft_get {
                        assert_eq!(v["statusDate"], "2026-12-18");
                    }

                    let draft_put = execute_weekly(
                        &WeeklyAction::Draft {
                            action: WeeklyDraftAction::Put {
                                status_date: "2026-12-18".to_string(),
                                file: None,
                                data: Some(r#"{"summary":"All green"}"#.to_string()),
                            },
                        },
                        &rt,
                    );
                    assert!(draft_put.is_ok());
                    if let Ok((v, _)) = draft_put {
                        assert_eq!(v["draft"]["summary"], "All green");
                    }

                    // Preview mode: fetches /weekly/draft/generate and attaches weekMemo
                    let draft_gen_preview = execute_weekly(
                        &WeeklyAction::Draft {
                            action: WeeklyDraftAction::Generate {
                                status_date: "2026-12-18".to_string(),
                                apply: false,
                                note: Some("Sprint 4 checkpoint".to_string()),
                            },
                        },
                        &rt,
                    );
                    assert!(draft_gen_preview.is_ok());
                    if let Ok((v, _)) = draft_gen_preview {
                        assert_eq!(v["statusDate"], "2026-12-18");
                        assert_eq!(v["statusSummary"], "Generated live summary");
                        assert_eq!(v["weekMemo"], "Sprint 4 checkpoint");
                    }

                    // Apply mode: persists generated draft via PUT /weekly/draft
                    let draft_gen_apply = execute_weekly(
                        &WeeklyAction::Draft {
                            action: WeeklyDraftAction::Generate {
                                status_date: "2026-12-18".to_string(),
                                apply: true,
                                note: Some("Applied live draft".to_string()),
                            },
                        },
                        &rt,
                    );
                    assert!(draft_gen_apply.is_ok());
                    if let Ok((v, _)) = draft_gen_apply {
                        assert_eq!(v["statusDate"], "2026-12-18");
                        assert_eq!(v["draft"]["statusSummary"], "Generated live summary");
                        assert_eq!(v["draft"]["weekMemo"], "Applied live draft");
                    }

                    let closed = execute_weekly(
                        &WeeklyAction::Close {
                            status_date: "2026-12-18".to_string(),
                            note: Some("Signed off".to_string()),
                            file: None,
                            data: None,
                        },
                        &rt,
                    );
                    assert!(closed.is_ok());
                    if let Ok((v, _)) = closed {
                        assert_eq!(v["kind"], "weekly_closed");
                    }

                    let closed_ls = execute_weekly(
                        &WeeklyAction::Closed {
                            action: WeeklyClosedAction::Ls,
                        },
                        &rt,
                    );
                    assert!(closed_ls.is_ok());

                    // undo requires --yes in non-TTY
                    let undo_blocked = execute_undo(
                        &UndoArgs {
                            tx_id: Some("tx-99".to_string()),
                            yes: false,
                        },
                        &rt,
                    );
                    assert_eq!(
                        undo_blocked.err().map(|e| e.code),
                        Some(ErrorCode::ConfirmationRequired)
                    );

                    let undo_ok = execute_undo(
                        &UndoArgs {
                            tx_id: Some("tx-99".to_string()),
                            yes: true,
                        },
                        &rt,
                    );
                    assert!(undo_ok.is_ok());
                    if let Ok((v, _)) = undo_ok {
                        assert_eq!(v["revertedTxId"], "tx-99");
                        assert_eq!(v["clientOpId"], "op-fixed-001");
                    }
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn global_views_admin_and_audit_csv_export() {
        let app = Router::new()
            .route(
                "/api/v2/workspaces/{ws}/tasks",
                get(|AxumPath(ws): AxumPath<String>, Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    Json(json!({ "workspaceId": ws, "items": [{ "id": "task-1", "status": q.get("status") }], "total": 1 }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/home",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "plans": [], "summary": {}, "recentActivity": [] }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/portfolio",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "plans": [{ "id": "p-1" }], "summary": { "planCount": 1 } }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/docs",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "items": [{ "id": "doc-1" }], "total": 1 }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/files",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "items": [{ "id": "att-1" }], "total": 1 }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/activity",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "items": [{ "id": "act-1" }], "total": 1 }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/members/{uid}/profile",
                get(|AxumPath((ws, uid)): AxumPath<(String, String)>| async move {
                    Json(json!({ "workspaceId": ws, "userId": uid, "displayName": "Kim" }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/invite-link",
                get(|AxumPath(ws): AxumPath<String>| async move {
                    Json(json!({ "workspaceId": ws, "enabled": true }))
                })
                .put(|AxumPath(ws): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "workspaceId": ws, "enabled": body["enabled"] }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/access-requests",
                get(|| async { Json(json!([{ "id": "req-1", "status": "pending" }])) }),
            )
            .route(
                "/api/v2/workspaces/{ws}/access-requests/{id}/approve",
                post(|AxumPath((_, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({ "approved": true, "id": id, "role": body["role"] }))
                }),
            )
            .route(
                "/api/v2/shares/{id}",
                patch(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "id": id, "ownerUserId": body["ownerUserId"] }))
                })
                .delete(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({ "id": id, "revoked": true }))
                }),
            )
            .route(
                "/api/v2/workspaces/{ws}/shares/bulk-pause",
                post(|| async { Json(json!({ "pausedCount": 4 })) }),
            )
            .route(
                "/api/v2/workspaces/{ws}/audit-logs",
                get(|Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    if q.get("format").map(String::as_str) == Some("csv") {
                        let mut headers = HeaderMap::new();
                        headers.insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/csv; charset=utf-8"),
                        );
                        return (
                            StatusCode::OK,
                            headers,
                            "id,action,actor_user_id\naud-1,share.created,u-1\naud-2,member.patched,u-1\n",
                        )
                            .into_response();
                    }
                    Json(json!([{ "id": "aud-1", "action": "share.created" }])).into_response()
                }),
            )
            .route(
                "/api/v2/notifications",
                get(|Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    Json(json!({
                        "unreadCount": 1,
                        "items": [{ "id": "n-1", "category": "delay", "eventType": "wbs.schedule_delayed", "readAt": null }],
                        "nextCursor": "2026-12-17T00:00:00+00:00|n-1",
                        "echo": q,
                    }))
                }),
            )
            .route(
                "/api/v2/notifications/{id}/read",
                post(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({ "ok": true, "id": id, "unreadCount": 0 }))
                }),
            )
            .route(
                "/api/v2/notifications/read-all",
                post(|Json(body): Json<Value>| async move {
                    Json(json!({ "updatedCount": 3, "unreadCount": 0, "echo": body }))
                }),
            )
            .route(
                "/api/v2/notifications/preferences",
                get(|| async { Json(json!({ "items": [] })) })
                    .put(|Json(body): Json<Value>| async move { Json(body) }),
            );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-9", "plan-9");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    let tasks = execute_my_tasks(
                        &MyTasksArgs {
                            assignee: None,
                            status: Some(TaskStatusFilter::InProgress),
                            plan_id: None,
                            query: None,
                            limit: Some(10),
                            offset: None,
                        },
                        &rt,
                    );
                    assert!(tasks.is_ok());
                    if let Ok((v, _)) = tasks {
                        assert_eq!(v["items"][0]["status"], "inProgress");
                    }

                    assert!(execute_home(
                        &HomeArgs {
                            plan_id: None,
                            query: None,
                            limit: None,
                            offset: None,
                        },
                        &rt
                    )
                    .is_ok());
                    assert!(execute_portfolio(&rt).is_ok());

                    // Notification inbox: filters map to query parameters, bodies match the API contract.
                    let listed = execute_notifications(
                        &NotificationsAction::Ls(NotificationListArgs {
                            category: Some(NotificationCategoryArg::Delay),
                            unread: true,
                            workspace_id: None,
                            limit: Some(10),
                            before: Some("cursor-1".to_string()),
                        }),
                        &rt,
                    );
                    assert!(listed.is_ok());
                    if let Ok((v, human)) = listed {
                        assert_eq!(v["echo"]["category"], "delay");
                        assert_eq!(v["echo"]["unreadOnly"], "true");
                        assert_eq!(v["echo"]["before"], "cursor-1");
                        assert!(human.contains("1 unread"));
                        assert!(human.contains("--before"));
                    }
                    let read = execute_notifications(
                        &NotificationsAction::Read {
                            id: "n-1".to_string(),
                        },
                        &rt,
                    );
                    assert!(read.is_ok());
                    let read_all = execute_notifications(
                        &NotificationsAction::ReadAll(NotificationReadAllArgs {
                            category: Some(NotificationCategoryArg::Progress),
                            workspace_id: None,
                        }),
                        &rt,
                    );
                    assert!(read_all.is_ok());
                    if let Ok((v, _)) = read_all {
                        assert_eq!(v["echo"]["category"], "progress");
                    }
                    let prefs_set = execute_notifications(
                        &NotificationsAction::Prefs {
                            action: NotificationPrefsAction::Set(NotificationPrefsSetArgs {
                                category: NotificationCategoryArg::Mention,
                                enabled: false,
                                workspace_id: "*".to_string(),
                            }),
                        },
                        &rt,
                    );
                    assert!(prefs_set.is_ok());
                    if let Ok((v, _)) = prefs_set {
                        assert_eq!(v["items"][0]["category"], "mention");
                        assert_eq!(v["items"][0]["inAppEnabled"], false);
                    }

                    let filter = GlobalFilterArgs {
                        plan_id: None,
                        query: Some("spec".to_string()),
                        limit: Some(5),
                        offset: None,
                    };
                    assert!(execute_global(&GlobalAction::Docs(filter.clone()), &rt).is_ok());
                    assert!(execute_global(&GlobalAction::Files(filter.clone()), &rt).is_ok());
                    assert!(execute_global(&GlobalAction::Activity(filter), &rt).is_ok());
                    assert!(execute_profile(
                        &ProfileArgs {
                            user_id: "u-42".to_string()
                        },
                        &rt
                    )
                    .is_ok());

                    // Invite link revoke maps to PUT /invite-link { enabled: false }
                    let link_revoke_blocked = execute_invite(
                        &InviteAction::Link {
                            action: InviteLinkAction::Revoke { yes: false },
                        },
                        &rt,
                    );
                    assert_eq!(
                        link_revoke_blocked.err().map(|e| e.code),
                        Some(ErrorCode::ConfirmationRequired)
                    );
                    let link_revoked = execute_invite(
                        &InviteAction::Link {
                            action: InviteLinkAction::Revoke { yes: true },
                        },
                        &rt,
                    );
                    assert!(link_revoked.is_ok());
                    if let Ok((v, _)) = link_revoked {
                        assert_eq!(v["enabled"], false);
                    }

                    assert!(execute_invite(
                        &InviteAction::Requests {
                            action: InviteRequestAction::Approve {
                                id: "req-1".to_string(),
                                role: Some("editor".to_string()),
                            },
                        },
                        &rt,
                    )
                    .is_ok());

                    // Share transfer maps to PATCH /api/v2/shares/{id} { ownerUserId }
                    let transferred = execute_share(
                        &ShareAction::Transfer {
                            id: "shr-1".to_string(),
                            owner_user_id: "u-new".to_string(),
                        },
                        &rt,
                    );
                    assert!(transferred.is_ok());
                    if let Ok((v, _)) = transferred {
                        assert_eq!(v["ownerUserId"], "u-new");
                    }
                    assert!(execute_share(&ShareAction::BulkPause, &rt).is_ok());

                    // Audit JSON vs CSV stream vs CSV --out file
                    let audit_json = execute_audit(
                        &AuditAction::Ls {
                            action: None,
                            actor_id: None,
                            target_type: None,
                            from: None,
                            to: None,
                            limit: None,
                            offset: None,
                            csv: false,
                            out: None,
                        },
                        &rt,
                    );
                    assert!(audit_json.is_ok());

                    let audit_csv = execute_audit(
                        &AuditAction::Ls {
                            action: Some("share.created".to_string()),
                            actor_id: None,
                            target_type: None,
                            from: None,
                            to: None,
                            limit: Some(50),
                            offset: None,
                            csv: true,
                            out: None,
                        },
                        &rt,
                    );
                    assert!(audit_csv.is_ok());
                    if let Ok((v, human)) = audit_csv {
                        assert_eq!(v["format"], "csv");
                        assert_eq!(v["rowCount"], 2);
                        assert!(human.contains("aud-1,share.created,u-1"));
                    }

                    let csv_out = dir.path().join("audit.csv");
                    let audit_file = execute_audit(
                        &AuditAction::Ls {
                            action: None,
                            actor_id: None,
                            target_type: None,
                            from: None,
                            to: None,
                            limit: None,
                            offset: None,
                            csv: true,
                            out: Some(csv_out.clone()),
                        },
                        &rt,
                    );
                    assert!(audit_file.is_ok());
                    let written = std::fs::read_to_string(&csv_out).unwrap_or_default();
                    assert!(written.contains("aud-2,member.patched,u-1"));
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn inv_cli_05_s4_finance_propagates_403_forbidden_cleanly() {
        let forbidden_resp = || async {
            (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "forbidden",
                    "message": "Missing S4 finance access permission (cost.view)"
                })),
            )
        };

        let app = Router::new()
            .route("/api/v2/plans/{plan}/financials", get(forbidden_resp))
            .route(
                "/api/v2/plans/{plan}/financials/budget",
                put(forbidden_resp),
            )
            .route(
                "/api/v2/plans/{plan}/finance/cost-actuals",
                get(forbidden_resp),
            )
            .route(
                "/api/v2/plans/{plan}/finance/task-costs",
                get(forbidden_resp),
            )
            .route(
                "/api/v2/plans/{plan}/finance/solutions",
                get(forbidden_resp),
            )
            .route(
                "/api/v2/plans/{plan}/finance/assignment-rates",
                get(forbidden_resp),
            )
            .route(
                "/api/v2/workspaces/{ws}/resource-rates",
                get(forbidden_resp),
            );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-s4", "plan-s4");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    let cases: Vec<Result<(Value, String), crate::protocol::CliError>> = vec![
                        execute_finance(&FinanceAction::Summary, &rt),
                        execute_finance(
                            &FinanceAction::Budget {
                                action: FinanceBudgetAction::Get,
                            },
                            &rt,
                        ),
                        execute_finance(
                            &FinanceAction::Budget {
                                action: FinanceBudgetAction::Set {
                                    total_budget: 100,
                                    target_labor_cost: 60,
                                    target_solution_cost: 20,
                                    target_expense_cost: 10,
                                    contingency_cost: 10,
                                    currency: Some("KRW".to_string()),
                                    cost_options: None,
                                },
                            },
                            &rt,
                        ),
                        execute_finance(
                            &FinanceAction::CostActuals {
                                action: FinanceCostActualsAction::Ls,
                            },
                            &rt,
                        ),
                        execute_finance(
                            &FinanceAction::TaskCosts {
                                action: FinanceTaskCostsAction::Ls,
                            },
                            &rt,
                        ),
                        execute_finance(
                            &FinanceAction::Solutions {
                                action: FinanceSolutionsAction::Ls,
                            },
                            &rt,
                        ),
                        execute_finance(
                            &FinanceAction::AssignmentRates {
                                action: FinanceAssignmentRatesAction::Ls,
                            },
                            &rt,
                        ),
                        execute_resource(
                            &ResourceAction::Rates {
                                action: ResourceRateAction::Ls,
                            },
                            &rt,
                        ),
                    ];

                    for result in cases {
                        assert!(result.is_err());
                        if let Err(err) = result {
                            assert_eq!(err.code, ErrorCode::Forbidden);
                            assert_eq!(err.http_status, Some(403));
                            assert!(err.message.contains("cost.view"));
                        }
                    }

                    // Also verify member transfer-ownership requires --yes guard
                    let transfer_blocked = execute_member(
                        &MemberAction::TransferOwnership {
                            target_user_id: "u-2".to_string(),
                            reauth_token: Some("reauth-tok".to_string()),
                            scope: TargetScope::Workspace,
                            yes: false,
                        },
                        &rt,
                    );
                    assert_eq!(
                        transfer_blocked.err().map(|e| e.code),
                        Some(ErrorCode::ConfirmationRequired)
                    );
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stakeholder_assignment_snapshot_history_and_finance_crud_routes() {
        let app =
            Router::new()
                .route(
                    "/api/v2/plans/{plan}/stakeholders",
                    get(|| async { Json(json!([{ "id": "sh-1", "name": "PM" }])) }).put(
                        |Json(body): Json<Value>| async move { Json(body["stakeholders"].clone()) },
                    ),
                )
                .route(
                    "/api/v2/plans/{plan}/resource-assignments",
                    get(|| async { Json(json!([{ "id": "as-1", "resourceId": "r-1" }])) }).put(
                        |Json(body): Json<Value>| async move { Json(body["assignments"].clone()) },
                    ),
                )
                .route(
                    "/api/v2/plans/{plan}/snapshots",
                    get(
                        |Query(q): Query<std::collections::HashMap<String, String>>| async move {
                            Json(json!([{ "id": "sn-1", "kind": q.get("kind") }]))
                        },
                    )
                    .post(|Json(body): Json<Value>| async move {
                        (
                            StatusCode::CREATED,
                            Json(
                                json!({ "id": "sn-2", "kind": body["kind"], "name": body["name"] }),
                            ),
                        )
                    }),
                )
                .route(
                    "/api/v2/plans/{plan}/history",
                    get(
                        |Query(q): Query<std::collections::HashMap<String, String>>| async move {
                            Json(json!({ "items": [], "total": 0, "limit": q.get("limit") }))
                        },
                    ),
                )
                .route(
                    "/api/v2/plans/{plan}/finance/task-costs",
                    post(|Json(body): Json<Value>| async move { Json(body) })
                        .put(|Json(body): Json<Value>| async move { Json(body) }),
                )
                .route(
                    "/api/v2/plans/{plan}/finance/assignment-rates/{aid}",
                    put(
                        |AxumPath((_, aid)): AxumPath<(String, String)>,
                         Json(body): Json<Value>| async move {
                            Json(json!({ "assignmentId": aid, "monthlyRate": body["monthlyRate"] }))
                        },
                    ),
                );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempfile::tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let globals = make_globals(base, "ws-1", "plan-crud");
                let store = InMemorySecretStore::default();
                let rt = make_runtime(&globals, dir.path().join("config.toml"), &store);
                assert!(rt.is_some());
                if let Some(rt) = rt {
                    assert!(execute_stakeholder(&StakeholderAction::Ls, &rt).is_ok());
                    assert!(execute_stakeholder(
                        &StakeholderAction::Put {
                            file: None,
                            data: Some(r#"[{"name":"Lead"}]"#.to_string()),
                        },
                        &rt,
                    )
                    .is_ok());
                    assert!(execute_assignment(&AssignmentAction::Ls, &rt).is_ok());
                    assert!(execute_assignment(
                        &AssignmentAction::Put {
                            file: None,
                            data: Some(
                                r#"[{"resourceId":"r-1","startDate":"2026-01-01","endDate":"2026-03-31"}]"#
                                    .to_string()
                            ),
                        },
                        &rt,
                    )
                    .is_ok());

                    let snap_ls = execute_snapshot(
                        &SnapshotAction::Ls {
                            kind: Some("baseline".to_string()),
                        },
                        &rt,
                    );
                    assert!(snap_ls.is_ok());
                    if let Ok((v, _)) = snap_ls {
                        assert_eq!(v[0]["kind"], "baseline");
                    }
                    assert!(execute_snapshot(
                        &SnapshotAction::Create {
                            kind: "checkpoint".to_string(),
                            name: "CP1".to_string(),
                            period_key: None,
                            note: None,
                            file: None,
                            data: None,
                        },
                        &rt,
                    )
                    .is_ok());
                    assert!(execute_history(
                        &HistoryAction::Ls {
                            actor_id: None,
                            entity_type: Some("wbs_task".to_string()),
                            limit: Some(25),
                            offset: Some(0),
                        },
                        &rt,
                    )
                    .is_ok());

                    assert!(execute_finance(
                        &FinanceAction::TaskCosts {
                            action: FinanceTaskCostsAction::Set {
                                wbs_task_id: "w-1".to_string(),
                                actual_cost: 420_000,
                            },
                        },
                        &rt,
                    )
                    .is_ok());
                    assert!(execute_finance(
                        &FinanceAction::TaskCosts {
                            action: FinanceTaskCostsAction::Put {
                                file: None,
                                data: Some(r#"{"w-1":420000}"#.to_string()),
                            },
                        },
                        &rt,
                    )
                    .is_ok());
                    let rate_set = execute_finance(
                        &FinanceAction::AssignmentRates {
                            action: FinanceAssignmentRatesAction::Set {
                                assignment_id: "as-1".to_string(),
                                monthly_rate: Some(8_500_000),
                                daily_rate: None,
                                billing_rate: None,
                            },
                        },
                        &rt,
                    );
                    assert!(rate_set.is_ok());
                    if let Ok((v, _)) = rate_set {
                        assert_eq!(v["monthlyRate"], 8_500_000);
                    }
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }
}
