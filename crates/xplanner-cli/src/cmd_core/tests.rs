//! Wave 2 core domain CLI (`BL-CLI-014`) mock HTTP and unit test suite.

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{TimeZone, Utc};
use clap::CommandFactory;
use serde_json::{json, Value};
use tempfile::tempdir;

use crate::client_config::{load_client_config, save_client_config, ClientConfig, ProfileMeta};
use crate::cmd_core::guide::{execute_guide, GuideArgs};
use crate::cmd_core::sha256::derive_wbs_import_client_op_id;
use crate::cmd_core::task_gate_checklist::{
    execute_checklist, execute_gate, execute_task, ChecklistAction, ChecklistCreateArgs,
    ChecklistLsArgs, ChecklistPatchArgs, ChecklistRmArgs, GateAction, GateCreateArgs, GateLsArgs,
    GatePatchArgs, GateRmArgs, TaskAction, TaskCreateArgs, TaskLsArgs, TaskPatchArgs, TaskRmArgs,
};
use crate::cmd_core::wbs::{
    build_wbs_import_path, execute_wbs, sanitize_import_slug, WbsAction, WbsCreateArgs,
    WbsDepAction, WbsDepAddArgs, WbsDepPatchArgs, WbsDepRmArgs, WbsImportArgs, WbsLsArgs,
    WbsMoveArgs, WbsPatchArgs, WbsReleaseConstraintsArgs, WbsRmArgs,
};
use crate::cmd_core::workspace_plan::{
    execute_plan, execute_workspace, PlanAction, PlanBriefArgs, PlanChangesArgs, PlanCloneArgs,
    PlanCreateArgs, PlanImportArgs, PlanPatchArgs, WorkspaceAction, WorkspaceCreateArgs,
    WorkspacePatchArgs, WorkspaceTrashArgs,
};
use crate::cmd_core::CoreExecCtx;
use crate::commands_meta::introspect_command_tree;
use crate::protocol::{ErrorCode, GlobalOpts};
use crate::secret_store::{InMemorySecretStore, SecretStore};
use crate::Cli;

const TEST_WS_ID: &str = "01JFA110WS0000000000000001";
const TEST_PLAN_ID: &str = "01JFA120PLAN00000000000001";
const TEST_WBS_ROOT_ID: &str = "01JFA130WBS000000000000001";
const TEST_WBS_CHILD_ID: &str = "01JFA130WBS000000000000002";
const TEST_TASK_ID: &str = "01JFA140TASK00000000000012";
const TEST_GATE_ID: &str = "01JFA150GATE00000000000001";
const TEST_CHECKLIST_ID: &str = "01JFA160CHK000000000000001";
const TEST_PAT: &str = "xp_pat_TestCoreSecretToken98765";

#[derive(Debug, Default)]
struct RecordedServer {
    mutations: Mutex<Vec<(bool, String, Value)>>,
    reauth_headers: Mutex<Vec<Option<String>>>,
    brief_queries: Mutex<Vec<(Option<String>, Option<String>)>>,
    plan_imports: Mutex<Vec<Value>>,
    gate_patches: Mutex<Vec<(String, Value)>>,
}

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

fn make_globals(host: &str) -> GlobalOpts {
    GlobalOpts {
        json: true,
        quiet: false,
        profile: Some("default".to_string()),
        workspace: None,
        plan: None,
        locale: Some("ko".to_string()),
        host: Some(host.to_string()),
        host_from_cli: true,
        client_op_id: None,
        config: None,
        log_level: None,
        machine_mode: true,
    }
}

fn seed_profile_and_store(
    config_path: &std::path::Path,
    host: &str,
    ws_id: Option<&str>,
    plan_id: Option<&str>,
) -> InMemorySecretStore {
    let mut cfg = ClientConfig::default();
    cfg.upsert_profile(
        "default".to_string(),
        ProfileMeta {
            api_base_url: host.to_string(),
            workspace_id: ws_id.map(str::to_string),
            plan_id: plan_id.map(str::to_string),
            ..ProfileMeta::default()
        },
        true,
    );
    let saved = save_client_config(config_path, &cfg);
    assert!(saved.is_ok());

    let store = InMemorySecretStore::new();
    assert!(store.set("default", TEST_PAT).is_ok());
    store
}

#[allow(clippy::too_many_lines)]
fn sample_plan_core_json() -> Value {
    json!({
        "plan": {
            "id": TEST_PLAN_ID,
            "workspaceId": TEST_WS_ID,
            "name": "Q3 Core Plan",
            "lifecycle": "active",
            "visibility": "workspace",
            "statusOverride": null,
            "viewerCanComment": true,
            "startDate": "2026-06-01",
            "statusDate": "2026-06-10",
            "currentSeq": 12,
            "myRole": "editor",
            "capCostView": false,
            "updatedAt": "2026-06-10T00:00:00Z"
        },
        "calendar": {},
        "settings": {},
        "currentSeq": 12,
        "access": {
            "workspaceId": TEST_WS_ID,
            "planId": TEST_PLAN_ID,
            "lifecycle": "active",
            "workspaceArchived": false,
            "workspaceRole": "editor",
            "planRole": "editor",
            "basePlanRole": "editor",
            "capCostView": false,
            "capBaselineApprove": false,
            "capExport": true,
            "capShareCreate": true,
            "viewerCanComment": true,
            "recordConfirmByEditor": false,
            "adminGrantUntil": null
        },
        "tasks": [
            {
                "id": TEST_WBS_ROOT_ID,
                "planId": TEST_PLAN_ID,
                "parentId": null,
                "rank": "a0",
                "name": "Phase 1",
                "duration": 5,
                "constraintType": null,
                "constraintDate": null,
                "constraintAuto": false,
                "deadline": null,
                "percentComplete": 25.0,
                "progressMethod": "percent",
                "weight": null,
                "assignedResourceId": null,
                "assigneeLabel": null,
                "plannedMm": null,
                "deliverable": null,
                "acceptance": null,
                "note": null,
                "externalRef": null,
                "customCode": "WBS-ARCH-01",
                "humanKey": "WBS-1",
                "rowVersion": 2,
                "updatedSeq": 10,
                "deletedSeq": null,
                "createdAt": "2026-06-01T00:00:00Z",
                "updatedAt": "2026-06-10T00:00:00Z"
            },
            {
                "id": TEST_WBS_CHILD_ID,
                "planId": TEST_PLAN_ID,
                "parentId": TEST_WBS_ROOT_ID,
                "rank": "a1",
                "name": "API Implementation",
                "duration": 3,
                "constraintType": "SNET",
                "constraintDate": "2026-06-05",
                "constraintAuto": true,
                "deadline": "2026-06-15",
                "percentComplete": 50.0,
                "progressMethod": "percent",
                "weight": null,
                "assignedResourceId": null,
                "assigneeLabel": "dev1",
                "plannedMm": 1.0,
                "deliverable": "v2 API",
                "acceptance": null,
                "note": null,
                "externalRef": null,
                "customCode": null,
                "humanKey": "WBS-1.2",
                "rowVersion": 4,
                "updatedSeq": 12,
                "deletedSeq": null,
                "createdAt": "2026-06-01T00:00:00Z",
                "updatedAt": "2026-06-10T00:00:00Z"
            }
        ],
        "dependencies": [
            {
                "id": "01JFA135DEP000000000000001",
                "planId": TEST_PLAN_ID,
                "predecessorId": TEST_WBS_ROOT_ID,
                "successorId": TEST_WBS_CHILD_ID,
                "depType": "FS",
                "lag": 1,
                "rowVersion": 1,
                "updatedSeq": 11,
                "deletedSeq": null,
                "createdAt": "2026-06-01T00:00:00Z",
                "updatedAt": "2026-06-10T00:00:00Z"
            }
        ],
        "userChrome": null
    })
}

#[allow(clippy::too_many_lines)]
fn build_mock_router(rec: Arc<RecordedServer>) -> Router {
    Router::new()
        .route(
            "/api/v2/workspaces",
            get(|| async {
                Json(json!([
                    {
                        "id": TEST_WS_ID,
                        "name": "Core Engineering",
                        "description": "Main WS",
                        "icon": null,
                        "color": null,
                        "role": "owner",
                        "archivedAt": null
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": TEST_WS_ID,
                        "name": body["name"],
                        "description": body.get("description"),
                        "role": "owner"
                    })),
                )
            }),
        )
        .route(
            "/api/v2/workspaces/{ws_id}",
            patch(
                |AxumPath(ws_id): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "id": ws_id, "name": body.get("name"), "role": "owner" }))
                },
            ),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/archive",
            post(|AxumPath(ws_id): AxumPath<String>| async move {
                Json(json!({ "id": ws_id, "archivedAt": "2026-06-10T00:00:00Z" }))
            }),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/restore",
            post(|AxumPath(ws_id): AxumPath<String>| async move {
                Json(json!({ "id": ws_id, "archivedAt": null }))
            }),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/trash",
            post(
                |State(state): State<Arc<RecordedServer>>,
                 AxumPath(ws_id): AxumPath<String>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let hdr = headers
                        .get("x-reauth-token")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    if let Ok(mut guard) = state.reauth_headers.lock() {
                        guard.push(hdr.clone());
                    }
                    Json(json!({
                        "id": ws_id,
                        "trashedAt": "2026-06-10T00:00:00Z",
                        "receivedReauthHeader": hdr,
                        "receivedBody": body
                    }))
                },
            ),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/restore-trash",
            post(|AxumPath(ws_id): AxumPath<String>| async move {
                Json(json!({ "id": ws_id, "trashedAt": null }))
            }),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/bootstrap",
            get(|AxumPath(ws_id): AxumPath<String>| async move {
                Json(json!({
                    "workspace": {
                        "id": ws_id,
                        "name": "Core Engineering",
                        "role": "owner"
                    },
                    "plans": [
                        {
                            "id": TEST_PLAN_ID,
                            "workspaceId": ws_id,
                            "name": "Q3 Core Plan",
                            "lifecycle": "active",
                            "visibility": "workspace",
                            "startDate": "2026-06-01",
                            "statusDate": "2026-06-10",
                            "currentSeq": 12,
                            "myRole": "editor",
                            "capCostView": false,
                            "updatedAt": "2026-06-10T00:00:00Z"
                        }
                    ],
                    "teams": [],
                    "resources": []
                }))
            }),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/plans",
            post(
                |AxumPath(ws_id): AxumPath<String>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": TEST_PLAN_ID,
                            "workspaceId": ws_id,
                            "name": body["name"],
                            "startDate": body["startDate"],
                            "statusDate": body["statusDate"]
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/workspaces/{ws_id}/plans/import",
            post(
                |State(state): State<Arc<RecordedServer>>,
                 AxumPath(_ws_id): AxumPath<String>,
                 Json(body): Json<Value>| async move {
                    if let Ok(mut guard) = state.plan_imports.lock() {
                        guard.push(body);
                    }
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "planId": TEST_PLAN_ID,
                            "currentSeq": 1,
                            "updatedAt": "2026-06-10T00:00:00Z"
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}",
            patch(
                |AxumPath(plan_id): AxumPath<String>, Json(body): Json<Value>| async move {
                    Json(json!({ "id": plan_id, "patched": body }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/clone",
            post(
                |AxumPath(plan_id): AxumPath<String>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA120PLANCLONE000000001",
                            "sourcePlanId": plan_id,
                            "name": body.get("name").and_then(Value::as_str).unwrap_or("Cloned")
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/core",
            get(|| async { Json(sample_plan_core_json()) }),
        )
        .route(
            "/api/v2/plans/{plan_id}/brief",
            get(
                |State(state): State<Arc<RecordedServer>>,
                 AxumPath(plan_id): AxumPath<String>,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let max_t = params.get("maxTokens").cloned();
                    let inc = params.get("include").cloned();
                    if let Ok(mut guard) = state.brief_queries.lock() {
                        guard.push((max_t.clone(), inc.clone()));
                    }
                    Json(json!({
                        "plan": {
                            "id": plan_id,
                            "workspaceId": TEST_WS_ID,
                            "name": "Q3 Core Plan",
                            "overallProgress": 37.5,
                            "totalWbsTasks": 2,
                            "overdueCount": 0
                        },
                        "maxTokensEcho": max_t,
                        "includeEcho": inc
                    }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/changes",
            get(
                |AxumPath(plan_id): AxumPath<String>,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let since = params
                        .get("sinceSeq")
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    Json(json!({
                        "planId": plan_id,
                        "sinceSeq": since,
                        "latestSeq": 12,
                        "opLogs": []
                    }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/resolve",
            get(
                |AxumPath(plan_id): AxumPath<String>,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let key = params.get("key").map_or("", String::as_str);
                    let et = params.get("entityType").map_or("", String::as_str);
                    match (key, et) {
                        ("WBS-1.2", "wbs_task") => (
                            StatusCode::OK,
                            Json(json!({
                                "planId": plan_id,
                                "key": "WBS-1.2",
                                "entityType": "wbs_task",
                                "entityId": TEST_WBS_CHILD_ID,
                                "humanKey": "WBS-1.2",
                                "title": "API Implementation",
                                "rowVersion": 4
                            })),
                        ),
                        ("WBS-1", "wbs_task") => (
                            StatusCode::OK,
                            Json(json!({
                                "planId": plan_id,
                                "key": "WBS-1",
                                "entityType": "wbs_task",
                                "entityId": TEST_WBS_ROOT_ID,
                                "humanKey": "WBS-1",
                                "title": "Phase 1",
                                "rowVersion": 2
                            })),
                        ),
                        ("TASK-12", "execution_task") => (
                            StatusCode::OK,
                            Json(json!({
                                "planId": plan_id,
                                "key": "TASK-12",
                                "entityType": "execution_task",
                                "entityId": TEST_TASK_ID,
                                "humanKey": "TASK-12",
                                "title": "Verify OAuth",
                                "rowVersion": 3
                            })),
                        ),
                        ("WBS-AMBIG", _) => (
                            StatusCode::CONFLICT,
                            Json(json!({
                                "code": "ambiguous_key",
                                "message": "ambiguous key",
                                "candidates": ["01A", "01B"]
                            })),
                        ),
                        ("TASK-0" | "WBS-0.1" | "12", _) => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "code": "validation_failed",
                                "message": "invalid human key"
                            })),
                        ),
                        _ => (
                            StatusCode::NOT_FOUND,
                            Json(json!({
                                "code": "not_found",
                                "message": format!("unknown key {key}")
                            })),
                        ),
                    }
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/mutations",
            post(
                |State(state): State<Arc<RecordedServer>>,
                 AxumPath(plan_id): AxumPath<String>,
                 Query(params): Query<HashMap<String, String>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let is_dry_run = params
                        .get("dryRun")
                        .is_some_and(|v| v == "true" || v == "1");
                    let op_hdr = headers
                        .get("x-client-op-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    if let Ok(mut guard) = state.mutations.lock() {
                        guard.push((is_dry_run, op_hdr.clone(), body.clone()));
                    }
                    if is_dry_run {
                        Json(json!({
                            "dryRun": true,
                            "planId": plan_id,
                            "txId": body["txId"],
                            "currentSeq": 12,
                            "expectedNextSeq": 13,
                            "deduplicated": false,
                            "wouldCreate": body["commands"].as_array().map_or(0, Vec::len),
                            "violations": []
                        }))
                    } else {
                        Json(json!({
                            "planId": plan_id,
                            "txId": body["txId"],
                            "appliedSeq": 13,
                            "deduplicated": false,
                            "appliedOps": body["commands"].as_array().map_or(0, Vec::len),
                            "prunedDependencyIds": [],
                            "echoClientOpId": body.get("clientOpId"),
                            "echoHeaderOpId": op_hdr
                        }))
                    }
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks",
            get(|| async {
                Json(json!([
                    {
                        "id": TEST_TASK_ID,
                        "planId": TEST_PLAN_ID,
                        "seq": 12,
                        "humanKey": "TASK-12",
                        "title": "Verify OAuth",
                        "status": "inProgress",
                        "priority": "important",
                        "bucketId": "b1",
                        "rank": "a0",
                        "gates": [
                            {
                                "id": TEST_GATE_ID,
                                "planId": TEST_PLAN_ID,
                                "executionTaskId": TEST_TASK_ID,
                                "gateType": "qa",
                                "title": "QA Signoff",
                                "status": "ready",
                                "failReason": null,
                                "rank": "a0"
                            }
                        ]
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": TEST_TASK_ID,
                        "humanKey": "TASK-13",
                        "title": body["title"],
                        "status": body.get("status").and_then(Value::as_str).unwrap_or("notStarted"),
                        "rank": body["rank"]
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{task_id}",
            patch(
                |AxumPath((_plan_id, task_id)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    Json(json!({
                        "id": task_id,
                        "humanKey": "TASK-12",
                        "patched": body
                    }))
                },
            )
            .delete(
                |AxumPath((_plan_id, _task_id)): AxumPath<(String, String)>| async move {
                    Json(json!({ "deletedSeq": 14 }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{task_id}/spawn-recurrence",
            post(
                |AxumPath((_plan_id, task_id)): AxumPath<(String, String)>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA140TASK00000000000013",
                            "humanKey": "TASK-13",
                            "spawnedFrom": task_id
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/execution-tasks/{task_id}/gates",
            post(
                |AxumPath((_plan_id, task_id)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": TEST_GATE_ID,
                            "executionTaskId": task_id,
                            "title": body["title"],
                            "gateType": body.get("gateType").and_then(Value::as_str).unwrap_or("qa"),
                            "status": "unverified"
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/gates/{gate_id}",
            patch(
                |State(state): State<Arc<RecordedServer>>,
                 AxumPath((_plan_id, gate_id)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    if let Ok(mut guard) = state.gate_patches.lock() {
                        guard.push((gate_id.clone(), body.clone()));
                    }
                    Json(json!({
                        "id": gate_id,
                        "status": body["status"],
                        "failReason": body.get("failReason")
                    }))
                },
            )
            .delete(
                |AxumPath((_plan_id, _gate_id)): AxumPath<(String, String)>| async move {
                    Json(json!({ "deletedSeq": 15 }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/checklists",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                Json(json!([
                    {
                        "id": TEST_CHECKLIST_ID,
                        "ownerId": params.get("ownerId").cloned().unwrap_or_else(|| TEST_TASK_ID.to_string()),
                        "title": "Run regression suite",
                        "state": "pending",
                        "done": false
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": TEST_CHECKLIST_ID,
                        "ownerType": body["ownerType"],
                        "ownerId": body["ownerId"],
                        "title": body["label"],
                        "state": "pending"
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/checklists/{id}",
            patch(
                |AxumPath((_plan_id, id)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    Json(json!({ "id": id, "patched": body }))
                },
            )
            .delete(
                |AxumPath((_plan_id, _id)): AxumPath<(String, String)>| async move {
                    Json(json!({ "deletedSeq": 16 }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/checklists/{id}/convert-to-task",
            post(
                |AxumPath((_plan_id, id)): AxumPath<(String, String)>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA140TASK00000000000099",
                            "humanKey": "TASK-99",
                            "convertedFromChecklistId": id
                        })),
                    )
                },
            ),
        )
        .with_state(rec)
}

#[test]
fn guide_command_prints_bundled_guides_and_graceful_hint() {
    let (val, human) = execute_guide(&GuideArgs { topic: None });
    assert_eq!(val["topic"], "overview");
    assert_eq!(val["found"], true);
    assert!(human.contains("XPlanFlow CLI Guide"));

    let (val, human) = execute_guide(&GuideArgs {
        topic: Some("wbs".to_string()),
    });
    assert_eq!(val["topic"], "wbs");
    assert!(human.contains("wbs import"));

    let (val, human) = execute_guide(&GuideArgs {
        topic: Some("task".to_string()),
    });
    assert_eq!(val["topic"], "task");
    assert!(human.contains("QA Gate"));

    let (val, _) = execute_guide(&GuideArgs {
        topic: Some("record".to_string()),
    });
    assert_eq!(val["found"], false);
    assert_eq!(val["suggestedCommand"], "xplan record guide");

    let (val, _) = execute_guide(&GuideArgs {
        topic: Some("nonexistent-topic".to_string()),
    });
    assert_eq!(val["found"], false);
    assert!(val["hint"].as_str().is_some_and(|h| !h.is_empty()));
}

#[test]
fn wbs_import_path_is_pure_rust_cross_platform_and_sanitizes_slug() {
    let dir = tempdir().ok();
    assert!(dir.is_some());
    if let Some(dir) = dir {
        let fixed_now = Utc
            .with_ymd_and_hms(2026, 12, 17, 9, 30, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let built =
            build_wbs_import_path(dir.path(), Some("Q3 Plan / ../evil_path"), fixed_now, true);
        assert!(built.is_ok());
        if let Ok((path, parent, filename, created)) = built {
            assert!(created);
            assert!(parent.is_dir());
            assert_eq!(parent, dir.path().join(".xplanflow").join("imports"));
            assert_eq!(filename, "wbs-q3-plan-evil-path-20261217T093000Z.json");
            assert_eq!(path, parent.join(&filename));
            assert!(!filename.contains(".."));
            assert!(!filename.contains('/'));
        }
    }
    assert_eq!(sanitize_import_slug(None), "plan");
    assert_eq!(sanitize_import_slug(Some("../../../")), "plan");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn workspace_use_ls_lifecycle_and_trash_guard_and_zero_pat_on_disk() {
    let rec = Arc::new(RecordedServer::default());
    let base = spawn_mock_server(build_mock_router(Arc::clone(&rec))).await;
    let rec_check = Arc::clone(&rec);

    let res = tokio::task::spawn_blocking(move || {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cfg_path = dir.path().join("xplanflow").join("config.toml");
        let store = seed_profile_and_store(&cfg_path, &base, None, None);
        let globals = make_globals(&base);
        let ctx = CoreExecCtx::new(&globals, &cfg_path, None, &store);

        // workspace use -> persisted in config.toml with zero xp_pat_ bytes on disk
        let used = execute_workspace(
            &WorkspaceAction::Use {
                id: TEST_WS_ID.to_string(),
            },
            &ctx,
        );
        assert!(used.is_ok());
        let raw_cfg = fs::read_to_string(&cfg_path).unwrap_or_default();
        assert!(!raw_cfg.contains("xp_pat_"));
        assert!(!raw_cfg.contains("TestCoreSecretToken98765"));
        let loaded = load_client_config(&cfg_path).ok();
        assert_eq!(
            loaded
                .as_ref()
                .and_then(|c| c.get_profile("default"))
                .and_then(|p| p.workspace_id.as_deref()),
            Some(TEST_WS_ID)
        );

        // workspace use rejects PAT injection
        let bad_use = execute_workspace(
            &WorkspaceAction::Use {
                id: "xp_pat_Evil123".to_string(),
            },
            &ctx,
        );
        assert_eq!(
            bad_use.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // workspace current & ls & create & patch & archive/restore/bootstrap
        let cur = execute_workspace(&WorkspaceAction::Current, &ctx);
        assert_eq!(
            cur.ok()
                .and_then(|(v, _)| v["workspaceId"].as_str().map(str::to_string)),
            Some(TEST_WS_ID.to_string())
        );

        let listed = execute_workspace(&WorkspaceAction::Ls, &ctx);
        assert!(listed.is_ok());
        if let Ok((v, _)) = listed {
            assert_eq!(v["count"], 1);
            assert_eq!(v["activeWorkspaceId"], TEST_WS_ID);
        }

        assert!(execute_workspace(
            &WorkspaceAction::Create(WorkspaceCreateArgs {
                name: "New WS".to_string(),
                description: Some("Desc".to_string()),
                icon: None,
                color: None,
                image_url: None,
                template: None,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_workspace(
            &WorkspaceAction::Patch(WorkspacePatchArgs {
                id: None,
                name: Some("Renamed WS".to_string()),
                description: None,
                icon: None,
                color: None,
                image_url: None,
                template: None,
                lifecycle: None,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_workspace(&WorkspaceAction::Archive { id: None }, &ctx).is_ok());
        assert!(execute_workspace(&WorkspaceAction::Restore { id: None }, &ctx).is_ok());
        assert!(execute_workspace(&WorkspaceAction::Bootstrap { id: None }, &ctx).is_ok());

        // workspace trash without --yes fails with ConfirmationRequired
        let blocked = execute_workspace(
            &WorkspaceAction::Trash(WorkspaceTrashArgs {
                id: TEST_WS_ID.to_string(),
                yes: false,
                reauth_token: None,
                reason: None,
            }),
            &ctx,
        );
        assert_eq!(
            blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );

        // workspace trash with --yes and --reauth-token sends X-Reauth-Token header
        let trashed = execute_workspace(
            &WorkspaceAction::Trash(WorkspaceTrashArgs {
                id: TEST_WS_ID.to_string(),
                yes: true,
                reauth_token: Some("reauth-jwt-xyz".to_string()),
                reason: Some("cleanup".to_string()),
            }),
            &ctx,
        );
        assert!(trashed.is_ok());

        assert!(execute_workspace(
            &WorkspaceAction::RestoreTrash {
                id: TEST_WS_ID.to_string(),
            },
            &ctx,
        )
        .is_ok());
    })
    .await;
    assert!(res.is_ok());

    if let Ok(guard) = rec_check.reauth_headers.lock() {
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].as_deref(), Some("reauth-jwt-xyz"));
    };
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn plan_use_ls_brief_import_dry_run_vs_execute() {
    let rec = Arc::new(RecordedServer::default());
    let base = spawn_mock_server(build_mock_router(Arc::clone(&rec))).await;
    let rec_check = Arc::clone(&rec);

    let res = tokio::task::spawn_blocking(move || {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cfg_path = dir.path().join("config.toml");
        let store = seed_profile_and_store(&cfg_path, &base, Some(TEST_WS_ID), None);
        let globals = make_globals(&base);
        let ctx = CoreExecCtx::new(&globals, &cfg_path, None, &store);

        // plan use persists plan_id
        let used = execute_plan(
            &PlanAction::Use {
                id: TEST_PLAN_ID.to_string(),
            },
            &ctx,
        );
        assert!(used.is_ok());
        let loaded = load_client_config(&cfg_path).ok();
        assert_eq!(
            loaded
                .as_ref()
                .and_then(|c| c.get_profile("default"))
                .and_then(|p| p.plan_id.as_deref()),
            Some(TEST_PLAN_ID)
        );

        let cur = execute_plan(&PlanAction::Current, &ctx);
        assert_eq!(
            cur.ok()
                .and_then(|(v, _)| v["planId"].as_str().map(str::to_string)),
            Some(TEST_PLAN_ID.to_string())
        );

        // plan ls pulls from /workspaces/{ws}/bootstrap
        let listed = execute_plan(&PlanAction::Ls, &ctx);
        assert!(listed.is_ok());
        if let Ok((v, _)) = listed {
            assert_eq!(v["count"], 1);
            assert_eq!(v["plans"][0]["id"], TEST_PLAN_ID);
        }

        // plan brief passes maxTokens & include
        let brief = execute_plan(
            &PlanAction::Brief(PlanBriefArgs {
                id: None,
                max_tokens: Some(4000),
                include: Some("wbs,tasks,gates".to_string()),
            }),
            &ctx,
        );
        assert!(brief.is_ok());
        if let Ok((v, _)) = brief {
            assert_eq!(v["maxTokensEcho"], "4000");
            assert_eq!(v["includeEcho"], "wbs,tasks,gates");
        }

        // plan core, create, patch, clone, changes
        assert!(execute_plan(&PlanAction::Core { id: None }, &ctx).is_ok());
        assert!(execute_plan(
            &PlanAction::Create(PlanCreateArgs {
                name: "Launch Plan".to_string(),
                visibility: Some("workspace".to_string()),
                start_date: Some("2026-07-01".to_string()),
                status_date: Some("2026-07-01".to_string()),
            }),
            &ctx,
        )
        .is_ok());
        assert!(execute_plan(
            &PlanAction::Patch(PlanPatchArgs {
                id: None,
                name: Some("Updated Plan".to_string()),
                lifecycle: None,
                visibility: None,
                viewer_can_comment: Some(true),
                status_override: None,
                start_date: None,
                status_date: None,
                active_baseline_id: None,
            }),
            &ctx,
        )
        .is_ok());
        assert!(execute_plan(
            &PlanAction::Clone(PlanCloneArgs {
                id: None,
                name: Some("Cloned Plan".to_string()),
                target_workspace_id: None,
                include_financials: false,
            }),
            &ctx,
        )
        .is_ok());
        assert!(execute_plan(
            &PlanAction::Changes(PlanChangesArgs {
                id: None,
                since_seq: 5,
            }),
            &ctx,
        )
        .is_ok());

        // plan import: default dry-run makes 0 POSTs; --execute sends POST
        let import_file = dir.path().join("plan-import.json");
        let import_body = json!({
            "meta": { "name": "Imported Plan", "startDate": "2026-07-01" },
            "body": { "tasks": [] }
        });
        assert!(fs::write(&import_file, import_body.to_string()).is_ok());

        let dry = execute_plan(
            &PlanAction::Import(PlanImportArgs {
                file: Some(import_file.clone()),
                file_flag: None,
                execute: false,
                dry_run: false,
            }),
            &ctx,
        );
        assert!(dry.is_ok());
        if let Ok((v, _)) = dry {
            assert_eq!(v["dryRun"], true);
            assert_eq!(v["planName"], "Imported Plan");
        }

        let committed = execute_plan(
            &PlanAction::Import(PlanImportArgs {
                file: Some(import_file),
                file_flag: None,
                execute: true,
                dry_run: false,
            }),
            &ctx,
        );
        assert!(committed.is_ok());
    })
    .await;
    assert!(res.is_ok());

    if let Ok(guard) = rec_check.brief_queries.lock() {
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].0.as_deref(), Some("4000"));
        assert_eq!(guard[0].1.as_deref(), Some("wbs,tasks,gates"));
    }
    if let Ok(guard) = rec_check.plan_imports.lock() {
        assert_eq!(guard.len(), 1);
    };
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn wbs_human_key_resolution_patch_row_version_and_import_deterministic_client_op_id() {
    let rec = Arc::new(RecordedServer::default());
    let base = spawn_mock_server(build_mock_router(Arc::clone(&rec))).await;
    let rec_check = Arc::clone(&rec);

    let res = tokio::task::spawn_blocking(move || {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cfg_path = dir.path().join("config.toml");
        let store =
            seed_profile_and_store(&cfg_path, &base, Some(TEST_WS_ID), Some(TEST_PLAN_ID));
        let globals = make_globals(&base);
        let ctx = CoreExecCtx::new(&globals, &cfg_path, None, &store);

        // wbs ls & guide
        let listed = execute_wbs(&WbsAction::Ls(WbsLsArgs { parent: None }), &ctx);
        assert!(listed.is_ok());
        if let Ok((v, _)) = listed {
            assert_eq!(v["count"], 2);
        }
        assert!(execute_wbs(&WbsAction::Guide, &ctx).is_ok());

        // wbs get WBS-1.2 resolves via /resolve?key=WBS-1.2&entityType=wbs_task
        let got = execute_wbs(
            &WbsAction::Get {
                key: "WBS-1.2".to_string(),
            },
            &ctx,
        );
        assert!(got.is_ok());
        if let Ok((v, _)) = got {
            assert_eq!(v["resolvedId"], TEST_WBS_CHILD_ID);
            assert_eq!(v["humanKey"], "WBS-1.2");
        }

        // ambiguous_key propagation
        let ambig = execute_wbs(
            &WbsAction::Get {
                key: "WBS-AMBIG".to_string(),
            },
            &ctx,
        );
        assert_eq!(ambig.err().map(|e| e.code), Some(ErrorCode::AmbiguousKey));

        // wbs patch WBS-1.2 binds resolved ULID + rowVersion=4
        let patched = execute_wbs(
            &WbsAction::Patch(Box::new(WbsPatchArgs {
                key: "WBS-1.2".to_string(),
                name: Some("API v2 Complete".to_string()),
                duration: None,
                progress: Some(80.0),
                progress_method: None,
                weight: None,
                assigned_resource_id: None,
                assignee: None,
                planned_mm: None,
                deliverable: None,
                acceptance: None,
                note: None,
                external_ref: None,
                deadline: None,
                constraint_type: None,
                constraint_date: None,
                constraint_auto: None,
                custom_code: None,
                fields_json: None,
                row_version: None,
                dry_run: true,
            })),
            &ctx,
        );
        assert!(patched.is_ok());
        if let Ok((v, _)) = patched {
            assert_eq!(v["resolvedId"], TEST_WBS_CHILD_ID);
            assert_eq!(v["baseRowVersion"], 4);
            assert_eq!(v["name"], "API Implementation");
        }

        // wbs create, move, dep add/patch/ls, release-constraints
        assert!(execute_wbs(
            &WbsAction::Create(WbsCreateArgs {
                name: "New Task".to_string(),
                parent: Some("WBS-1".to_string()),
                duration: 2,
                rank: None,
                custom_code: None,
                dry_run: false,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_wbs(
            &WbsAction::Move(WbsMoveArgs {
                key: "WBS-1.2".to_string(),
                parent: None,
                root: true,
                after: None,
                before: None,
                rank: None,
                dry_run: false,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_wbs(&WbsAction::Dep { action: WbsDepAction::Ls }, &ctx).is_ok());
        assert!(execute_wbs(
            &WbsAction::Dep {
                action: WbsDepAction::Add(WbsDepAddArgs {
                    from: "WBS-1".to_string(),
                    to: "WBS-1.2".to_string(),
                    dep_type: "FS".to_string(),
                    lag: 0,
                    dry_run: false,
                }),
            },
            &ctx,
        )
        .is_ok());
        assert!(execute_wbs(
            &WbsAction::Dep {
                action: WbsDepAction::Patch(WbsDepPatchArgs {
                    id: "01JFA135DEP000000000000001".to_string(),
                    dep_type: Some("SS".to_string()),
                    lag: Some(2),
                    dry_run: false,
                }),
            },
            &ctx,
        )
        .is_ok());
        assert!(execute_wbs(
            &WbsAction::ReleaseConstraints(WbsReleaseConstraintsArgs {
                tasks: Some("WBS-1.2".to_string()),
                dry_run: false,
            }),
            &ctx,
        )
        .is_ok());

        // --yes confirmation guard on wbs rm and wbs dep rm
        let rm_blocked = execute_wbs(
            &WbsAction::Rm(WbsRmArgs {
                key: "WBS-1.2".to_string(),
                yes: false,
                dry_run: false,
            }),
            &ctx,
        );
        assert_eq!(
            rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert!(execute_wbs(
            &WbsAction::Rm(WbsRmArgs {
                key: "WBS-1.2".to_string(),
                yes: true,
                dry_run: false,
            }),
            &ctx,
        )
        .is_ok());

        let dep_rm_blocked = execute_wbs(
            &WbsAction::Dep {
                action: WbsDepAction::Rm(WbsDepRmArgs {
                    id: "01JFA135DEP000000000000001".to_string(),
                    yes: false,
                    dry_run: false,
                }),
            },
            &ctx,
        );
        assert_eq!(
            dep_rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );

        // wbs import: default dry-run vs --execute deterministic clientOpId (INV-CLI-06)
        let import_file = dir.path().join("wbs-batch.json");
        let import_bytes = br#"{"tasks":[{"id":"t-a","name":"Design","duration":3},{"id":"t-b","name":"Build","duration":5}],"dependencies":[{"predecessorId":"t-a","successorId":"t-b","depType":"FS","lag":0}]}"#;
        assert!(fs::write(&import_file, import_bytes).is_ok());
        let expected_op_id = derive_wbs_import_client_op_id(TEST_PLAN_ID, 12, import_bytes);

        let dry = execute_wbs(
            &WbsAction::Import(WbsImportArgs {
                file: Some(import_file.clone()),
                file_flag: None,
                execute: false,
                dry_run: false,
                base_seq: None,
            }),
            &ctx,
        );
        assert!(dry.is_ok());
        if let Ok((v, _)) = dry {
            assert_eq!(v["dryRun"], true);
            assert_eq!(v["clientOpId"], expected_op_id);
        }

        let exec1 = execute_wbs(
            &WbsAction::Import(WbsImportArgs {
                file: Some(import_file.clone()),
                file_flag: None,
                execute: true,
                dry_run: false,
                base_seq: None,
            }),
            &ctx,
        );
        let exec2 = execute_wbs(
            &WbsAction::Import(WbsImportArgs {
                file: None,
                file_flag: Some(import_file),
                execute: true,
                dry_run: false,
                base_seq: None,
            }),
            &ctx,
        );
        assert!(exec1.is_ok());
        assert!(exec2.is_ok());
        if let (Ok((v1, _)), Ok((v2, _))) = (exec1, exec2) {
            assert_eq!(v1["dryRun"], false);
            assert_eq!(v1["clientOpId"], expected_op_id);
            assert_eq!(v1["clientOpId"], v2["clientOpId"]);
            assert_eq!(v1["result"]["echoClientOpId"], expected_op_id);
            assert_eq!(v1["result"]["echoHeaderOpId"], expected_op_id);
        }
    })
    .await;
    assert!(res.is_ok());

    if let Ok(guard) = rec_check.mutations.lock() {
        // Check first recorded mutation was wbs patch dry-run with task_id + base_row_version=4
        assert!(!guard.is_empty());
        let (patch_dry, _, patch_body) = &guard[0];
        assert!(*patch_dry);
        assert_eq!(patch_body["commands"][0]["op"], "wbs_task_patch");
        assert_eq!(patch_body["commands"][0]["task_id"], TEST_WBS_CHILD_ID);
        assert_eq!(patch_body["commands"][0]["base_row_version"], 4);

        // Last 3 mutations are wbs import dry-run, execute #1, execute #2
        let len = guard.len();
        assert!(len >= 3);
        assert!(guard[len - 3].0);
        assert!(!guard[len - 2].0);
        assert!(!guard[len - 1].0);
        assert_eq!(guard[len - 2].1, guard[len - 1].1);
        assert!(guard[len - 2].1.starts_with("imp_"));
        assert!(guard[len - 2].1.ends_with("_s12"));
    };
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn task_gate_checklist_human_key_fail_reason_and_confirmation_guards() {
    let rec = Arc::new(RecordedServer::default());
    let base = spawn_mock_server(build_mock_router(Arc::clone(&rec))).await;
    let rec_check = Arc::clone(&rec);

    let res = tokio::task::spawn_blocking(move || {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let cfg_path = dir.path().join("config.toml");
        let store = seed_profile_and_store(&cfg_path, &base, Some(TEST_WS_ID), Some(TEST_PLAN_ID));
        let globals = make_globals(&base);
        let ctx = CoreExecCtx::new(&globals, &cfg_path, None, &store);

        // task ls, get TASK-12, create, patch TASK-12, spawn-recurrence TASK-12, guide
        assert!(execute_task(
            &TaskAction::Ls(TaskLsArgs {
                status: Some("inProgress".to_string()),
                priority: None,
                bucket_id: None,
            }),
            &ctx,
        )
        .is_ok());

        let got = execute_task(
            &TaskAction::Get {
                key: "TASK-12".to_string(),
            },
            &ctx,
        );
        assert!(got.is_ok());
        if let Ok((v, _)) = got {
            assert_eq!(v["id"], TEST_TASK_ID);
            assert_eq!(v["humanKey"], "TASK-12");
        }

        // Invalid Human Key TASK-0 returns ValidationFailed
        let bad_key = execute_task(
            &TaskAction::Get {
                key: "TASK-0".to_string(),
            },
            &ctx,
        );
        assert_eq!(
            bad_key.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        assert!(execute_task(
            &TaskAction::Create(TaskCreateArgs {
                title: "Write tests".to_string(),
                status: Some("notStarted".to_string()),
                priority: Some("medium".to_string()),
                bucket_id: None,
                rank: "a0".to_string(),
                start_date: None,
                due_date: None,
                notes: None,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_task(
            &TaskAction::Patch(TaskPatchArgs {
                key: "TASK-12".to_string(),
                title: None,
                status: Some("blocked".to_string()),
                priority: None,
                bucket_id: None,
                rank: None,
                due_date: None,
                notes: Some("waiting on QA".to_string()),
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_task(
            &TaskAction::SpawnRecurrence {
                key: "TASK-12".to_string(),
            },
            &ctx,
        )
        .is_ok());
        assert!(execute_task(&TaskAction::Guide, &ctx).is_ok());

        // task rm --yes guard
        let task_rm_blocked = execute_task(
            &TaskAction::Rm(TaskRmArgs {
                key: "TASK-12".to_string(),
                yes: false,
            }),
            &ctx,
        );
        assert_eq!(
            task_rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert!(execute_task(
            &TaskAction::Rm(TaskRmArgs {
                key: "TASK-12".to_string(),
                yes: true,
            }),
            &ctx,
        )
        .is_ok());

        // gate ls, create
        let gls = execute_gate(
            &GateAction::Ls(GateLsArgs {
                task: Some("TASK-12".to_string()),
            }),
            &ctx,
        );
        assert!(gls.is_ok());
        if let Ok((v, _)) = gls {
            assert_eq!(v["count"], 1);
            assert_eq!(v["gates"][0]["id"], TEST_GATE_ID);
        }

        assert!(execute_gate(
            &GateAction::Create(GateCreateArgs {
                task: "TASK-12".to_string(),
                title: "Security Audit".to_string(),
                gate_type: Some("security".to_string()),
                required_role: None,
                rank: "a1".to_string(),
            }),
            &ctx,
        )
        .is_ok());

        // CRITICAL: gate patch --status failed WITHOUT --fail-reason MUST fail with ValidationFailed!
        let missing_reason = execute_gate(
            &GateAction::Patch(GatePatchArgs {
                id: TEST_GATE_ID.to_string(),
                status: "failed".to_string(),
                fail_reason: None,
            }),
            &ctx,
        );
        assert_eq!(
            missing_reason.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // Blank --fail-reason also rejected
        let blank_reason = execute_gate(
            &GateAction::Patch(GatePatchArgs {
                id: TEST_GATE_ID.to_string(),
                status: "failed".to_string(),
                fail_reason: Some("   ".to_string()),
            }),
            &ctx,
        );
        assert_eq!(
            blank_reason.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // gate patch --status failed WITH --fail-reason succeeds
        let failed_ok = execute_gate(
            &GateAction::Patch(GatePatchArgs {
                id: TEST_GATE_ID.to_string(),
                status: "failed".to_string(),
                fail_reason: Some("Regression in token check".to_string()),
            }),
            &ctx,
        );
        assert!(failed_ok.is_ok());

        // gate rm --yes guard
        let gate_rm_blocked = execute_gate(
            &GateAction::Rm(GateRmArgs {
                id: TEST_GATE_ID.to_string(),
                yes: false,
            }),
            &ctx,
        );
        assert_eq!(
            gate_rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert!(execute_gate(
            &GateAction::Rm(GateRmArgs {
                id: TEST_GATE_ID.to_string(),
                yes: true,
            }),
            &ctx,
        )
        .is_ok());

        // checklist ls, create, patch, convert-to-task, rm --yes guard
        assert!(execute_checklist(
            &ChecklistAction::Ls(ChecklistLsArgs {
                owner: Some("TASK-12".to_string()),
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_checklist(
            &ChecklistAction::Create(ChecklistCreateArgs {
                owner: "TASK-12".to_string(),
                owner_type: "execution_task".to_string(),
                label: "Check edge cases".to_string(),
                state: None,
                dev_checked: false,
                fail_reason: None,
                assignee: None,
                due_date: None,
                rank: None,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_checklist(
            &ChecklistAction::Patch(ChecklistPatchArgs {
                id: TEST_CHECKLIST_ID.to_string(),
                label: None,
                state: None,
                done: Some(true),
                dev_checked: None,
                fail_reason: None,
                assignee: None,
                due_date: None,
                rank: None,
            }),
            &ctx,
        )
        .is_ok());

        assert!(execute_checklist(
            &ChecklistAction::ConvertToTask {
                id: TEST_CHECKLIST_ID.to_string(),
            },
            &ctx,
        )
        .is_ok());

        let chk_rm_blocked = execute_checklist(
            &ChecklistAction::Rm(ChecklistRmArgs {
                id: TEST_CHECKLIST_ID.to_string(),
                yes: false,
            }),
            &ctx,
        );
        assert_eq!(
            chk_rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert!(execute_checklist(
            &ChecklistAction::Rm(ChecklistRmArgs {
                id: TEST_CHECKLIST_ID.to_string(),
                yes: true,
            }),
            &ctx,
        )
        .is_ok());
    })
    .await;
    assert!(res.is_ok());

    // Confirm only the valid gate patch reached the server (blocked client-side patches made 0 calls)
    if let Ok(guard) = rec_check.gate_patches.lock() {
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].1["status"], "failed");
        assert_eq!(guard[0].1["failReason"], "Regression in token check");
    };
}

#[test]
fn commands_meta_exposes_all_core_domain_commands_with_policies() {
    let root = Cli::command();
    let catalog = introspect_command_tree(&root);
    let names: Vec<&str> = catalog.commands.iter().map(|c| c.name.as_str()).collect();
    for expected in [
        "guide",
        "workspace",
        "plan",
        "wbs",
        "task",
        "gate",
        "checklist",
    ] {
        assert!(
            names.contains(&expected),
            "expected core command '{expected}' in catalog"
        );
    }

    let wbs_cmd = catalog.commands.iter().find(|c| c.name == "wbs");
    assert!(wbs_cmd.is_some());
    if let Some(wbs) = wbs_cmd {
        let import_meta = wbs.subcommands.iter().find(|s| s.name == "import");
        assert_eq!(import_meta.map(|m| m.dry_run_supported), Some(true));
        let rm_meta = wbs.subcommands.iter().find(|s| s.name == "rm");
        assert_eq!(rm_meta.map(|m| m.destructive), Some(true));
    }

    let plan_cmd = catalog.commands.iter().find(|c| c.name == "plan");
    if let Some(plan) = plan_cmd {
        let brief_meta = plan.subcommands.iter().find(|s| s.name == "brief");
        assert_eq!(brief_meta.map(|m| m.s4_sensitive), Some(true));
        let import_meta = plan.subcommands.iter().find(|s| s.name == "import");
        assert_eq!(import_meta.map(|m| m.dry_run_supported), Some(true));
    }

    let workspace_cmd = catalog.commands.iter().find(|c| c.name == "workspace");
    if let Some(ws) = workspace_cmd {
        let trash_meta = ws.subcommands.iter().find(|s| s.name == "trash");
        assert_eq!(trash_meta.map(|m| m.destructive), Some(true));
        assert_eq!(trash_meta.map(|m| m.required_scope), Some("admin"));
        let boot_meta = ws.subcommands.iter().find(|s| s.name == "bootstrap");
        assert_eq!(boot_meta.map(|m| m.required_scope), Some("read"));
    }
}
