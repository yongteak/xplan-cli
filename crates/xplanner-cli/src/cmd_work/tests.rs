//! `cmd_work` integration mock HTTP and security unit tests (`BL-CLI-015`).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use axum::extract::{Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use clap::CommandFactory;
use serde_json::{json, Value};

use crate::cmd_work::collab::{
    execute_assignee_with_client, execute_comment_with_client, execute_label_with_client,
    execute_link_with_client, AssigneeAction, CommentAction, CommentEntityType, LabelAction,
    LinkAction, LinkSourceType, LinkTargetType, TagTargetEntityType,
};
use crate::cmd_work::doc::{
    execute_doc_with_client, DocAction, DocKind, DocVisibility, DocWorkType,
};
use crate::cmd_work::file::{
    execute_file_with_client, parse_content_disposition_filename, resolve_download_target_path,
    sanitize_download_filename, DownloadMode, DownloadVariant, FileAction, FileEntityType,
    ThumbFitMode, ThumbWidth,
};
use crate::cmd_work::intake::{
    execute_intake_with_client, IntakeAction, IntakeGateType, IntakePriority, IntakeSource,
    IntakeType,
};
use crate::cmd_work::markdown_blocks::{markdown_to_blocknote, plain_text_to_blocks};
use crate::cmd_work::record::{
    execute_record_with_client, RecordAction, RecordKind, RecordSeverity,
};
use crate::commands_meta::introspect_command_tree;
use crate::http_client::RemoteHttpClient;
use crate::protocol::{ErrorCode, GlobalOpts};
use crate::Cli;

const PLAN_ID: &str = "01JFA120PLAN00000000000001";
const RISK_ID: &str = "01JFA143RISK00000000000003";
const DEC_ID: &str = "01JFA143DEC000000000000008";
const ISSUE_ID: &str = "01JFA143ISS000000000000004";
const INTAKE_ID: &str = "01JFA144INT000000000000007";
const DOC_ID: &str = "01JFA145DOC000000000000003";
const TASK_ID: &str = "01JFA140EXE000000000000012";
const WBS_ID: &str = "01JFA130WBS000000000000012";

#[derive(Default)]
struct MockCounters {
    accept_post_calls: AtomicUsize,
    purge_post_calls: AtomicUsize,
}

fn non_interactive_globals() -> GlobalOpts {
    GlobalOpts {
        json: true,
        quiet: true,
        profile: None,
        workspace: None,
        plan: Some(PLAN_ID.to_string()),
        locale: Some("ko".to_string()),
        host: None,
        host_from_cli: false,
        client_op_id: Some("test-op-001".to_string()),
        config: None,
        log_level: None,
        machine_mode: true,
    }
}

async fn spawn_mock_server(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
    assert!(listener.is_ok());
    if let Ok(listener) = listener {
        let addr = listener.local_addr().ok();
        assert!(addr.is_some());
        if let Some(addr) = addr {
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            return format!("http://{addr}");
        }
    }
    String::new()
}

#[expect(
    clippy::too_many_lines,
    reason = "mock Axum router mirrors all 22 work domain routes for end-to-end verification"
)]
fn build_work_mock_router(counters: Arc<MockCounters>) -> Router {
    Router::new()
        // 1. Human Key resolver
        .route(
            "/api/v2/plans/{plan_id}/resolve",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let key = q.get("key").map_or("", String::as_str);
                let expected = q.get("entityType").map(String::as_str);
                let resolved = match key {
                    "RISK-3" => Some(("record", RISK_ID, "RISK-3", "Payment API latency risk")),
                    "DEC-8" => Some(("record", DEC_ID, "DEC-8", "Legacy architecture decision")),
                    "ISSUE-4" => Some(("record", ISSUE_ID, "ISSUE-4", "Deployment delay issue")),
                    "INTAKE-7" => Some(("intake", INTAKE_ID, "INTAKE-7", "MinIO support request")),
                    "DOC-3" => Some(("document", DOC_ID, "DOC-3", "Design meeting notes")),
                    "TASK-12" => Some(("execution_task", TASK_ID, "TASK-12", "Multipart validation")),
                    "WBS-1.2" => Some(("wbs_task", WBS_ID, "WBS-1.2", "Backend implementation")),
                    _ => None,
                };
                match resolved {
                    Some((et, eid, hk, title)) => {
                        if expected.is_some_and(|exp| exp != et) {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "code": "validation_failed", "message": "entityType mismatch" })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "planId": PLAN_ID,
                            "key": key,
                            "entityType": et,
                            "entityId": eid,
                            "humanKey": hk,
                            "title": title
                        }))
                        .into_response()
                    }
                    None => (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "code": "not_found", "message": "key not found" })),
                    )
                        .into_response(),
                }
            }),
        )
        // 2. Records
        .route(
            "/api/v2/plans/{plan_id}/records",
            get(|| async {
                Json(json!([
                    {
                        "id": RISK_ID,
                        "planId": PLAN_ID,
                        "kind": "risk",
                        "seq": 3,
                        "humanKey": "RISK-3",
                        "title": "Payment API latency risk",
                        "status": "identified",
                        "severity": "high"
                    },
                    {
                        "id": ISSUE_ID,
                        "planId": PLAN_ID,
                        "kind": "issue",
                        "seq": 4,
                        "humanKey": "ISSUE-4",
                        "title": "Deployment delay issue",
                        "status": "open",
                        "severity": "medium"
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": "01JFA143NEW000000000000099",
                        "planId": PLAN_ID,
                        "kind": body["kind"],
                        "seq": 99,
                        "humanKey": "RISK-99",
                        "title": body["title"],
                        "status": body["status"],
                        "severity": body["severity"],
                        "probability": body["probability"],
                        "impactScore": body["impactScore"],
                        "sections": body["sections"]
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}",
            patch(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({
                        "id": id,
                        "kind": "risk",
                        "humanKey": "RISK-3",
                        "status": body.get("status").cloned().unwrap_or_else(|| json!("mitigating")),
                        "title": body.get("title").cloned().unwrap_or_else(|| json!("Updated"))
                    }))
                },
            )
            .delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deletedSeq": 201, "id": id }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/raise-issue",
            post(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA143ISS000000000000005",
                            "fromRiskId": id,
                            "kind": "issue",
                            "seq": 5,
                            "humanKey": "ISSUE-5",
                            "status": "open",
                            "title": body.get("title").cloned().unwrap_or_else(|| json!("[Risk Occurred]")),
                            "severity": body.get("severity").cloned().unwrap_or_else(|| json!("high"))
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/supersede",
            post(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA143DEC000000000000009",
                            "supersedesId": id,
                            "kind": "decision",
                            "seq": 9,
                            "humanKey": "DEC-9",
                            "status": "accepted",
                            "title": body["title"]
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/records/{id}/create-task",
            post(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "01JFA140EXE000000000000013",
                            "fromRecordId": id,
                            "seq": 13,
                            "humanKey": "TASK-13",
                            "title": body.get("title").cloned().unwrap_or_else(|| json!("Follow-up task")),
                            "priority": body.get("priority").cloned().unwrap_or_else(|| json!("medium"))
                        })),
                    )
                },
            ),
        )
        // 3. Intakes
        .route(
            "/api/v2/plans/{plan_id}/intakes",
            get(|| async {
                Json(json!([
                    {
                        "id": INTAKE_ID,
                        "planId": PLAN_ID,
                        "seq": 7,
                        "humanKey": "INTAKE-7",
                        "title": "MinIO support request",
                        "source": "client",
                        "intakeType": "newScope",
                        "status": "pending",
                        "priority": "high",
                        "gateTagType": "uat",
                        "acceptanceCriteria": ["S3 upload works", "UUID key validation"]
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": "01JFA144INT000000000000008",
                        "seq": 8,
                        "humanKey": "INTAKE-8",
                        "title": body["title"],
                        "status": "pending",
                        "priority": body.get("priority").cloned().unwrap_or_else(|| json!("medium")),
                        "targetWbsTaskId": body.get("targetWbsTaskId").cloned().unwrap_or(Value::Null)
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/intakes/{id}",
            patch(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({
                        "id": id,
                        "humanKey": "INTAKE-7",
                        "status": body.get("status").cloned().unwrap_or_else(|| json!("reviewing")),
                        "priority": body.get("priority").cloned().unwrap_or_else(|| json!("high")),
                        "title": "MinIO support request"
                    }))
                },
            )
            .delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deletedSeq": 202, "id": id }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/intakes/{id}/accept-to-task",
            post(
                |State(c): State<Arc<MockCounters>>,
                 AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                    c.accept_post_calls.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "intake": { "id": id, "humanKey": "INTAKE-7", "status": "accepted" },
                            "task": { "id": "01JFA140EXE000000000000020", "humanKey": "TASK-20", "title": "MinIO support request" },
                            "checklistCount": 2,
                            "link": { "id": "lnk-1", "relationType": "intake_source" }
                        })),
                    )
                },
            ),
        )
        // 4. Documents
        .route(
            "/api/v2/plans/{plan_id}/documents",
            get(|| async {
                Json(json!([
                    {
                        "id": DOC_ID,
                        "planId": PLAN_ID,
                        "seq": 3,
                        "humanKey": "DOC-3",
                        "title": "Design meeting notes",
                        "kind": "meeting",
                        "visibility": "plan"
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "summary": {
                            "id": "01JFA145DOC000000000000004",
                            "seq": 4,
                            "humanKey": "DOC-4",
                            "title": body["title"],
                            "kind": body.get("kind").cloned().unwrap_or_else(|| json!("memo")),
                            "visibility": body.get("visibility").cloned().unwrap_or_else(|| json!("private"))
                        },
                        "blocks": body.get("blocks").cloned().unwrap_or_else(|| json!([])),
                        "blocks": body.get("blocks").cloned().unwrap_or_else(|| json!([])),
                        "plainText": body.get("plainText").cloned().unwrap_or_else(|| json!(""))
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}",
            get(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({
                    "summary": {
                        "id": id,
                        "seq": 3,
                        "humanKey": "DOC-3",
                        "title": "Design meeting notes",
                        "kind": "meeting",
                        "visibility": "plan"
                    },
                    "blocks": [{"type": "paragraph", "content": "Decision items"}],
                    "plainText": "Decision items"
                }))
            })
            .patch(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({
                        "summary": {
                            "id": id,
                            "humanKey": "DOC-3",
                            "title": body.get("title").cloned().unwrap_or_else(|| json!("Updated document")),
                            "kind": "meeting",
                            "visibility": body.get("visibility").cloned().unwrap_or_else(|| json!("plan"))
                        },
                        "blocks": body.get("blocks").cloned().unwrap_or_else(|| json!([])),
                        "plainText": body.get("plainText").cloned().unwrap_or_else(|| json!(""))
                    }))
                },
            )
            .delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deletedSeq": 203, "id": id }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/restore",
            post(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({
                    "summary": {
                        "id": id,
                        "humanKey": "DOC-3",
                        "title": "Design meeting notes",
                        "kind": "meeting",
                        "visibility": "plan"
                    },
                    "blocks": [],
                    "plainText": "Restored"
                }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/purge",
            post(
                |State(c): State<Arc<MockCounters>>,
                 AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                    c.purge_post_calls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({ "purged": true, "id": id }))
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/documents/{id}/create-work",
            post(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "fromDocId": id,
                            "workType": body.get("workType").cloned().unwrap_or_else(|| json!("execution_task")),
                            "kind": body.get("kind").cloned().unwrap_or(Value::Null),
                            "id": "01JFA143ISS000000000000010",
                            "humanKey": "ISSUE-10"
                        })),
                    )
                },
            ),
        )
        // 5. Comments
        .route(
            "/api/v2/plans/{plan_id}/entities/{entity_type}/{entity_id}/comments",
            get(
                |AxumPath((_pid, et, eid)): AxumPath<(String, String, String)>| async move {
                    Json(json!([
                        {
                            "id": "cmt-1",
                            "entityType": et,
                            "entityId": eid,
                            "body": "Review confirmed",
                            "createdAt": "2026-12-17T09:00:00Z"
                        }
                    ]))
                },
            )
            .post(
                |AxumPath((_pid, et, eid)): AxumPath<(String, String, String)>,
                 Json(body): Json<Value>| async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": "cmt-2",
                            "entityType": et,
                            "entityId": eid,
                            "parentCommentId": body.get("parentCommentId").cloned().unwrap_or(Value::Null),
                            "body": body["body"]
                        })),
                    )
                },
            ),
        )
        .route(
            "/api/v2/plans/{plan_id}/comments/{id}",
            patch(
                |AxumPath((_pid, id)): AxumPath<(String, String)>, Json(body): Json<Value>| async move {
                    Json(json!({ "id": id, "body": body["body"] }))
                },
            )
            .delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deletedSeq": 204, "id": id }))
            }),
        )
        // 6. Attachments (upload / ls / get / download / rm)
        .route(
            "/api/v2/plans/{plan_id}/attachments",
            get(|| async {
                Json(json!([
                    {
                        "id": "att-1",
                        "entityType": "document",
                        "entityId": DOC_ID,
                        "originalName": "spec_v2.pdf",
                        "mimeType": "application/pdf",
                        "byteSize": 1024,
                        "storageProvider": "local"
                    }
                ]))
            })
            .post(|mut mp: Multipart| async move {
                let mut entity_type = String::new();
                let mut entity_id = String::new();
                let mut filename = String::new();
                let mut mime = String::new();
                let mut bytes_len = 0usize;
                while let Ok(Some(field)) = mp.next_field().await {
                    let name = field.name().unwrap_or("").to_string();
                    match name.as_str() {
                        "entityType" => {
                            if let Ok(t) = field.text().await {
                                entity_type = t;
                            }
                        }
                        "entityId" => {
                            if let Ok(t) = field.text().await {
                                entity_id = t;
                            }
                        }
                        "file" => {
                            if let Some(f) = field.file_name() {
                                filename = f.to_string();
                            }
                            if let Some(ct) = field.content_type() {
                                mime = ct.to_string();
                            }
                            if let Ok(b) = field.bytes().await {
                                bytes_len = b.len();
                            }
                        }
                        _ => {}
                    }
                }
                if filename == "too_large.bin" {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(json!({ "code": "file_too_large", "message": "File size limit exceeded" })),
                    )
                        .into_response();
                }
                if std::path::Path::new(&filename)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "code": "validation_failed", "message": "Blocked file extension" })),
                    )
                        .into_response();
                }
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": "att-new-1",
                        "entityType": entity_type,
                        "entityId": entity_id,
                        "originalName": filename,
                        "mimeType": mime,
                        "byteSize": bytes_len,
                        "storageProvider": "local"
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/attachments/{id}",
            get(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({
                    "id": id,
                    "entityType": "document",
                    "entityId": DOC_ID,
                    "originalName": "spec_v2.pdf",
                    "mimeType": "application/pdf",
                    "byteSize": 1024,
                    "storageProvider": "local"
                }))
            })
            .delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deletedSeq": 205, "id": id }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/attachments/{id}/download",
            get(
                |AxumPath((_pid, id)): AxumPath<(String, String)>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("mode").map(String::as_str) == Some("json") {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "url": format!("https://media.example.test/signed/{id}"),
                                "variant": q.get("variant").cloned().unwrap_or_else(|| "original".to_string()),
                                "expiresAt": "2026-12-17T13:00:00Z"
                            })),
                        )
                            .into_response();
                    }
                    if q.get("mode").map(String::as_str) == Some("redirect")
                        && id == "att-redirect"
                    {
                        let mut headers = HeaderMap::new();
                        headers.insert(header::LOCATION, HeaderValue::from_static("/cdn/thumb.webp"));
                        return (StatusCode::FOUND, headers).into_response();
                    }
                    if q.get("variant").map(String::as_str) == Some("thumb") {
                        let w = q.get("w").cloned().unwrap_or_else(|| "320".to_string());
                        let fit = q
                            .get("fit")
                            .cloned()
                            .unwrap_or_else(|| "scale-down".to_string());
                        let mut headers = HeaderMap::new();
                        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/webp"));
                        headers.insert(
                            header::CONTENT_DISPOSITION,
                            HeaderValue::from_static("inline"),
                        );
                        headers.insert(
                            header::ETAG,
                            HeaderValue::from_static("\"thumb:att-thumb:320\""),
                        );
                        if let Ok(val) =
                            HeaderValue::from_str(&format!("local-rust:{w}:{fit}:generated"))
                        {
                            headers.insert("x-xplanflow-transform", val);
                        }
                        return (StatusCode::OK, headers, b"RIFFWEBP-THUMB".to_vec())
                            .into_response();
                    }
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    );
                    let cd = match id.as_str() {
                        "att-traversal" => "attachment; filename=\"../../etc/passwd\"",
                        "att-backslash" => "attachment; filename=\"..\\..\\evil.bat\"",
                        "att-utf8" => "attachment; filename=\"fallback.txt\"; filename*=UTF-8''%EC%84%A4%EA%B3%84_%EC%95%88.pdf",
                        _ => "attachment; filename=\"report_v2.pdf\"",
                    };
                    if let Ok(v) = HeaderValue::from_str(cd) {
                        headers.insert(header::CONTENT_DISPOSITION, v);
                    }
                    (StatusCode::OK, headers, b"PDF-BINARY-CONTENT".to_vec()).into_response()
                },
            ),
        )
        .route(
            "/cdn/thumb.webp",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/webp"));
                headers.insert(header::ETAG, HeaderValue::from_static("\"cdn-etag-1\""));
                headers.insert(
                    "x-xplanflow-transform",
                    HeaderValue::from_static("cf-images:320:cover"),
                );
                (StatusCode::OK, headers, b"CDN-WEBP-BYTES".to_vec())
            }),
        )
        // 7. Links / Assignees / Labels
        .route(
            "/api/v2/plans/{plan_id}/entity-links",
            get(|| async {
                Json(json!([
                    {
                        "id": "lnk-1",
                        "sourceType": "document",
                        "sourceId": DOC_ID,
                        "targetType": "record",
                        "targetId": RISK_ID,
                        "relationType": "doc_mention"
                    }
                ]))
            })
            .post(|Json(body): Json<Value>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "id": "lnk-new-1",
                        "sourceType": body["sourceType"],
                        "sourceId": body["sourceId"],
                        "targetType": body["targetType"],
                        "targetId": body["targetId"],
                        "relationType": body.get("relationType").cloned().unwrap_or_else(|| json!("related"))
                    })),
                )
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-links/{id}",
            delete(|AxumPath((_pid, id)): AxumPath<(String, String)>| async move {
                Json(json!({ "deleted": true, "id": id }))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-assignees",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                Json(json!([
                    {
                        "planId": PLAN_ID,
                        "entityType": q.get("entityType").cloned().unwrap_or_else(|| "record".to_string()),
                        "entityId": q.get("entityId").cloned().unwrap_or_else(|| RISK_ID.to_string()),
                        "assigneeRef": "user-1"
                    }
                ]))
            })
            .put(|Json(body): Json<Value>| async move {
                let items: Vec<Value> = body["assignees"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|a| {
                        json!({
                            "planId": PLAN_ID,
                            "entityType": body["entityType"],
                            "entityId": body["entityId"],
                            "assigneeRef": a
                        })
                    })
                    .collect();
                Json(Value::Array(items))
            }),
        )
        .route(
            "/api/v2/plans/{plan_id}/entity-labels",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                Json(json!([
                    {
                        "planId": PLAN_ID,
                        "entityType": q.get("entityType").cloned().unwrap_or_else(|| "execution_task".to_string()),
                        "entityId": q.get("entityId").cloned().unwrap_or_else(|| TASK_ID.to_string()),
                        "labelId": "lbl_backend"
                    }
                ]))
            })
            .put(|Json(body): Json<Value>| async move {
                let items: Vec<Value> = body["labelIds"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|l| {
                        json!({
                            "planId": PLAN_ID,
                            "entityType": body["entityType"],
                            "entityId": body["entityId"],
                            "labelId": l
                        })
                    })
                    .collect();
                Json(Value::Array(items))
            }),
        )
        .with_state(counters)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end mock HTTP test verifying record human keys, RAID transitions, and guides"
)]
async fn record_human_keys_raid_transitions_and_guide() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(counters)).await;
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWork01".to_string()));
        let globals = non_interactive_globals();

        // 1. Offline guide check
        let (guide_json, guide_text) =
            execute_record_with_client(&RecordAction::Guide, &client, PLAN_ID, &globals)
                .unwrap_or_default();
        assert_eq!(guide_json["domain"], "record");
        assert!(guide_text.contains("RISK-<seq>"));
        assert!(guide_text.contains("raise-issue"));
        assert!(guide_text.contains("supersede"));

        // 2. ls with --kind filter
        let ls_res = execute_record_with_client(
            &RecordAction::Ls {
                kind: Some(RecordKind::Risk),
                status: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(ls_res.is_ok());
        if let Ok((val, _)) = ls_res {
            assert_eq!(val.as_array().map(Vec::len), Some(1));
            assert_eq!(val[0]["humanKey"], "RISK-3");
        }

        // 3. get via Human Key RISK-3 -> resolves via /resolve
        let get_res = execute_record_with_client(
            &RecordAction::Get {
                key: "RISK-3".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(get_res.is_ok());
        if let Ok((val, _)) = get_res {
            assert_eq!(val["id"], RISK_ID);
            assert_eq!(val["kind"], "risk");
        }

        // 4. Cross-entity key & malformed key rejection (fail-fast)
        let cross = execute_record_with_client(
            &RecordAction::Get {
                key: "DOC-3".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            cross.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        let bad_key = execute_record_with_client(
            &RecordAction::Get {
                key: "RISK-0".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            bad_key.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // 5. create + patch
        let created = execute_record_with_client(
            &RecordAction::Create {
                kind: RecordKind::Risk,
                title: "New risk".to_string(),
                status: None,
                severity: Some(RecordSeverity::High),
                probability: Some(4),
                impact_score: Some(5),
                due_date: Some("2026-12-30".to_string()),
                sections: Some(r#"{"mitigation":"Backup"}"#.to_string()),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(created.is_ok());
        if let Ok((val, _)) = created {
            assert_eq!(val["status"], "identified");
            assert_eq!(val["probability"], 4);
            assert_eq!(val["impactScore"], 5);
        }

        // 6. RAID transitions: raise-issue, supersede, create-task
        let raised = execute_record_with_client(
            &RecordAction::RaiseIssue {
                key: "RISK-3".to_string(),
                title: Some("Payment outage occurred".to_string()),
                severity: Some(RecordSeverity::High),
                due_date: Some("2026-12-20".to_string()),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(raised.is_ok());
        if let Ok((val, _)) = raised {
            assert_eq!(val["fromRiskId"], RISK_ID);
            assert_eq!(val["humanKey"], "ISSUE-5");
        }

        let superseded = execute_record_with_client(
            &RecordAction::Supersede {
                key: "DEC-8".to_string(),
                title: "New decision".to_string(),
                due_date: None,
                sections: Some(r#"{"reason":"Performance improvement"}"#.to_string()),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(superseded.is_ok());
        if let Ok((val, _)) = superseded {
            assert_eq!(val["supersedesId"], DEC_ID);
            assert_eq!(val["status"], "accepted");
        }

        let task_from_rec = execute_record_with_client(
            &RecordAction::CreateTask {
                key: "ISSUE-4".to_string(),
                title: Some("Urgent patch".to_string()),
                priority: Some("urgent".to_string()),
                bucket_id: None,
                due_date: Some("2026-12-21".to_string()),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(task_from_rec.is_ok());
        if let Ok((val, _)) = task_from_rec {
            assert_eq!(val["fromRecordId"], ISSUE_ID);
            assert_eq!(val["humanKey"], "TASK-13");
        }

        // 7. rm confirmation guard
        let rm_blocked = execute_record_with_client(
            &RecordAction::Rm {
                key: "RISK-3".to_string(),
                yes: false,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        let rm_ok = execute_record_with_client(
            &RecordAction::Rm {
                key: "RISK-3".to_string(),
                yes: true,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(rm_ok.is_ok());
    })
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn intake_human_key_and_accept_dry_run_vs_execute_gate() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(Arc::clone(&counters))).await;
    let c_check = Arc::clone(&counters);
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWork02".to_string()));
        let globals = non_interactive_globals();

        // 1. Human Key INTAKE-7 resolution
        let got = execute_intake_with_client(
            &IntakeAction::Get {
                key: "INTAKE-7".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(got.is_ok());
        if let Ok((val, _)) = got {
            assert_eq!(val["id"], INTAKE_ID);
        }

        // 2. Create resolving WBS-1.2 targetWbsTaskId
        let created = execute_intake_with_client(
            &IntakeAction::Create {
                title: "S3 expansion".to_string(),
                description: Some("MinIO support".to_string()),
                source: Some(IntakeSource::Client),
                intake_type: Some(IntakeType::NewScope),
                priority: Some(IntakePriority::High),
                requester: Some("Client Corp".to_string()),
                target_wbs_task_id: Some("WBS-1.2".to_string()),
                gate_tag_type: Some(IntakeGateType::Uat),
                acceptance_criteria: vec!["Criterion A".to_string()],
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(created.is_ok());
        if let Ok((val, _)) = created {
            assert_eq!(val["targetWbsTaskId"], WBS_ID);
        }

        // 3. Default accept (dry-run preview): MUST NOT invoke POST /accept-to-task
        let preview = execute_intake_with_client(
            &IntakeAction::Accept {
                key: "INTAKE-7".to_string(),
                execute: false,
                dry_run: false,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(preview.is_ok());
        assert_eq!(c_check.accept_post_calls.load(Ordering::SeqCst), 0);
        if let Ok((val, _)) = preview {
            assert_eq!(val["dryRun"], true);
            assert_eq!(val["eligible"], true);
            assert_eq!(val["wouldCreateChecklistCount"], 2);
            assert_eq!(val["wouldCreateGates"], json!(["qa", "uat"]));
        }

        // 4. --execute + --dry-run conflict rejected
        let both = execute_intake_with_client(
            &IntakeAction::Accept {
                key: "INTAKE-7".to_string(),
                execute: true,
                dry_run: true,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            both.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // 5. accept --execute invokes POST /accept-to-task
        let executed = execute_intake_with_client(
            &IntakeAction::Accept {
                key: "INTAKE-7".to_string(),
                execute: true,
                dry_run: false,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(executed.is_ok());
        assert_eq!(c_check.accept_post_calls.load(Ordering::SeqCst), 1);
        if let Ok((val, _)) = executed {
            assert_eq!(val["task"]["humanKey"], "TASK-20");
            assert_eq!(val["checklistCount"], 2);
        }
    })
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn doc_human_key_purge_yes_guard_restore_create_work_and_guide() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(Arc::clone(&counters))).await;
    let c_check = Arc::clone(&counters);
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWork03".to_string()));
        let globals = non_interactive_globals();

        // 1. Offline guide check
        let (guide_json, guide_text) =
            execute_doc_with_client(&DocAction::Guide, &client, PLAN_ID, &globals)
                .unwrap_or_default();
        assert_eq!(guide_json["domain"], "doc");
        assert!(guide_text.contains("DOC-3"));
        assert!(guide_text.contains("purge"));

        // 2. Human Key DOC-3 get
        let got = execute_doc_with_client(
            &DocAction::Get {
                key: "DOC-3".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(got.is_ok());
        if let Ok((val, _)) = got {
            assert_eq!(val["summary"]["id"], DOC_ID);
            assert_eq!(val["plainText"], "Decision items");
        }

        // 3. doc create + restore
        let created = execute_doc_with_client(
            &DocAction::Create {
                title: "Architecture memo".to_string(),
                kind: Some(DocKind::Memo),
                visibility: Some(DocVisibility::Plan),
                blocks: Some(r#"[{"type":"paragraph"}]"#.to_string()),
                markdown_file: None,
                plain_text: Some("Body text".to_string()),
                plain_text_file: None,
                held_at: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(created.is_ok());

        let restored = execute_doc_with_client(
            &DocAction::Restore {
                key: DOC_ID.to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(restored.is_ok());

        // 4. doc purge --yes guard (MUST block without --yes and NEVER hit /purge)
        let purge_blocked = execute_doc_with_client(
            &DocAction::Purge {
                key: DOC_ID.to_string(),
                yes: false,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            purge_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        assert_eq!(c_check.purge_post_calls.load(Ordering::SeqCst), 0);

        let purge_ok = execute_doc_with_client(
            &DocAction::Purge {
                key: DOC_ID.to_string(),
                yes: true,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(purge_ok.is_ok());
        assert_eq!(c_check.purge_post_calls.load(Ordering::SeqCst), 1);

        // 5. doc create-work
        let work = execute_doc_with_client(
            &DocAction::CreateWork {
                key: "DOC-3".to_string(),
                title: "Derived issue".to_string(),
                work_type: Some(DocWorkType::Record),
                kind: Some(RecordKind::Issue),
                priority: None,
                due_date: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(work.is_ok());
        if let Ok((val, _)) = work {
            assert_eq!(val["fromDocId"], DOC_ID);
            assert_eq!(val["workType"], "record");
            assert_eq!(val["kind"], "issue");
        }
    })
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "tests file upload multipart fields, 413/400/missing fail-fast, safe download, and path traversal rejection"
)]
async fn file_upload_multipart_and_download_safe_filename_and_traversal_rejection() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(counters)).await;
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWork04".to_string()));
        let globals = non_interactive_globals();
        let tmp = tempfile::tempdir();
        assert!(tmp.is_ok());
        let Ok(tmp) = tmp else {
            return;
        };

        // 1. Multipart upload matching exact Axum fields (entityType, entityId, file) + Human Key
        let upload_file = tmp.path().join("architecture.pdf");
        assert!(fs::write(&upload_file, b"%PDF-1.7 test payload").is_ok());
        let uploaded = execute_file_with_client(
            &FileAction::Upload {
                path: upload_file,
                entity_type: FileEntityType::Document,
                entity_id: Some("DOC-3".to_string()),
                mime_type: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert!(uploaded.is_ok());
        if let Ok((val, _)) = uploaded {
            assert_eq!(val["entityType"], "document");
            assert_eq!(val["entityId"], DOC_ID);
            assert_eq!(val["originalName"], "architecture.pdf");
            assert_eq!(val["mimeType"], "application/pdf");
            assert_eq!(val["byteSize"], 21);
        }

        // 2. Fail-fast on missing file
        let missing = execute_file_with_client(
            &FileAction::Upload {
                path: tmp.path().join("does-not-exist.pdf"),
                entity_type: FileEntityType::Plan,
                entity_id: None,
                mime_type: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert_eq!(
            missing.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // 3. Fail-fast on 413 payload too large & 400 blocked extension
        let large_file = tmp.path().join("too_large.bin");
        assert!(fs::write(&large_file, b"huge").is_ok());
        let err_413 = execute_file_with_client(
            &FileAction::Upload {
                path: large_file,
                entity_type: FileEntityType::Plan,
                entity_id: None,
                mime_type: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert_eq!(
            err_413.as_ref().err().map(|e| (e.code, e.http_status)),
            Some((ErrorCode::ValidationFailed, Some(413)))
        );

        let blocked_ext = tmp.path().join("malware.exe");
        assert!(fs::write(&blocked_ext, b"MZ").is_ok());
        let err_400 = execute_file_with_client(
            &FileAction::Upload {
                path: blocked_ext,
                entity_type: FileEntityType::Plan,
                entity_id: None,
                mime_type: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert_eq!(
            err_400.as_ref().err().map(|e| (e.code, e.http_status)),
            Some((ErrorCode::ValidationFailed, Some(400)))
        );

        // 4. Safe binary download honoring Content-Disposition when --out is omitted
        let dl_dir = tmp.path().join("downloads");
        assert!(fs::create_dir_all(&dl_dir).is_ok());
        let dl_ok = execute_file_with_client(
            &FileAction::Download {
                id: "att-1".to_string(),
                out: None,
                variant: None,
                width: None,
                fit: None,
                mode: None,
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert!(dl_ok.is_ok());
        let saved = dl_dir.join("report_v2.pdf");
        assert!(saved.is_file());
        assert_eq!(
            fs::read(&saved).ok().as_deref(),
            Some(&b"PDF-BINARY-CONTENT"[..])
        );

        // 4b. Local pure-Rust thumbnail download reports contentType, transform, etag, byteSize, savedPath
        let dl_thumb = execute_file_with_client(
            &FileAction::Download {
                id: "att-thumb".to_string(),
                out: None,
                variant: Some(DownloadVariant::Thumb),
                width: Some(ThumbWidth::W320),
                fit: Some(ThumbFitMode::ScaleDown),
                mode: Some(DownloadMode::Stream),
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert!(dl_thumb.is_ok());
        if let Ok((val, _)) = dl_thumb {
            assert_eq!(val["contentType"], "image/webp");
            assert_eq!(val["transform"], "local-rust:320:scale-down:generated");
            assert_eq!(val["etag"], "\"thumb:att-thumb:320\"");
            assert_eq!(val["byteSize"], 14);
            assert_eq!(val["filename"], "att-thumb_thumb_320.webp");
            assert!(dl_dir.join("att-thumb_thumb_320.webp").is_file());
        }

        // 4c. --mode json returns signed media URL JSON without writing a file
        let dl_json = execute_file_with_client(
            &FileAction::Download {
                id: "att-thumb".to_string(),
                out: None,
                variant: Some(DownloadVariant::Thumb),
                width: Some(ThumbWidth::W480),
                fit: Some(ThumbFitMode::Cover),
                mode: Some(DownloadMode::Json),
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert!(dl_json.is_ok());
        if let Ok((val, _)) = dl_json {
            assert_eq!(val["url"], "https://media.example.test/signed/att-thumb");
            assert_eq!(val["variant"], "thumb");
        }

        // 4d. --mode redirect follows 302 Found to final binary response cleanly
        let redir_out = dl_dir.join("redir.webp");
        let dl_redir = execute_file_with_client(
            &FileAction::Download {
                id: "att-redirect".to_string(),
                out: Some(redir_out.clone()),
                variant: Some(DownloadVariant::Thumb),
                width: Some(ThumbWidth::W320),
                fit: Some(ThumbFitMode::Cover),
                mode: Some(DownloadMode::Redirect),
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert!(dl_redir.is_ok());
        if let Ok((val, _)) = dl_redir {
            assert_eq!(val["contentType"], "image/webp");
            assert_eq!(val["transform"], "cf-images:320:cover");
            assert_eq!(val["etag"], "\"cdn-etag-1\"");
            assert_eq!(val["byteSize"], 14);
            assert_eq!(
                fs::read(&redir_out).ok().as_deref(),
                Some(&b"CDN-WEBP-BYTES"[..])
            );
        }

        // 5. UTF-8 RFC 5987 filename* download into directory --out
        let dl_utf8 = execute_file_with_client(
            &FileAction::Download {
                id: "att-utf8".to_string(),
                out: Some(dl_dir.clone()),
                variant: None,
                width: None,
                fit: None,
                mode: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert!(dl_utf8.is_ok());
        assert!(dl_dir.join("\u{c124}\u{acc4}_\u{c548}.pdf").is_file());

        // 6. Path traversal rejection (../ and ..\\) writes ZERO files
        let dl_trav = execute_file_with_client(
            &FileAction::Download {
                id: "att-traversal".to_string(),
                out: Some(dl_dir.clone()),
                variant: None,
                width: None,
                fit: None,
                mode: None,
            },
            &client,
            PLAN_ID,
            &globals,
            tmp.path(),
        );
        assert_eq!(
            dl_trav.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        let dl_bs = execute_file_with_client(
            &FileAction::Download {
                id: "att-backslash".to_string(),
                out: None,
                variant: None,
                width: None,
                fit: None,
                mode: None,
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert_eq!(
            dl_bs.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        // 7. file rm --yes guard
        let rm_blocked = execute_file_with_client(
            &FileAction::Rm {
                id: "att-1".to_string(),
                yes: false,
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert_eq!(
            rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );
        let rm_ok = execute_file_with_client(
            &FileAction::Rm {
                id: "att-1".to_string(),
                yes: true,
            },
            &client,
            PLAN_ID,
            &globals,
            &dl_dir,
        );
        assert!(rm_ok.is_ok());
    })
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "covers comment, link, assignee, and label endpoints with human key resolution"
)]
async fn comment_link_assignee_and_label_endpoints_and_keys() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(counters)).await;
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWork05".to_string()));
        let globals = non_interactive_globals();

        // 1. comment ls/create/patch/rm
        let c_ls = execute_comment_with_client(
            &CommentAction::Ls {
                entity_type: CommentEntityType::ExecutionTask,
                key: "TASK-12".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(c_ls.is_ok());
        if let Ok((val, _)) = c_ls {
            assert_eq!(val[0]["entityType"], "execution_task");
            assert_eq!(val[0]["entityId"], TASK_ID);
        }

        let c_create = execute_comment_with_client(
            &CommentAction::Create {
                entity_type: CommentEntityType::Record,
                key: "RISK-3".to_string(),
                body: "Mitigation review completed".to_string(),
                parent_id: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(c_create.is_ok());
        if let Ok((val, _)) = c_create {
            assert_eq!(val["entityType"], "record");
            assert_eq!(val["entityId"], RISK_ID);
            assert_eq!(val["body"], "Mitigation review completed");
        }

        let c_patch = execute_comment_with_client(
            &CommentAction::Patch {
                id: "cmt-2".to_string(),
                body: "Revised comment".to_string(),
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(c_patch.is_ok());

        let c_rm_blocked = execute_comment_with_client(
            &CommentAction::Rm {
                id: "cmt-2".to_string(),
                yes: false,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            c_rm_blocked.err().map(|e| e.code),
            Some(ErrorCode::ConfirmationRequired)
        );

        // 2. link ls / create (resolving DOC-3 -> RISK-3) / rm
        let l_create = execute_link_with_client(
            &LinkAction::Create {
                source_type: LinkSourceType::Document,
                source_id: "DOC-3".to_string(),
                target_type: LinkTargetType::Record,
                target_id: "RISK-3".to_string(),
                relation: Some("doc_mention".to_string()),
                meta: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(l_create.is_ok());
        if let Ok((val, _)) = l_create {
            assert_eq!(val["sourceId"], DOC_ID);
            assert_eq!(val["targetId"], RISK_ID);
            assert_eq!(val["relationType"], "doc_mention");
        }

        let l_ls = execute_link_with_client(
            &LinkAction::Ls {
                source_type: Some(LinkSourceType::Document),
                source_id: Some("DOC-3".to_string()),
                target_type: None,
                target_id: None,
                relation: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(l_ls.is_ok());
        if let Ok((val, _)) = l_ls {
            assert_eq!(val.as_array().map(Vec::len), Some(1));
        }

        let l_rm_ok = execute_link_with_client(
            &LinkAction::Rm {
                id: "lnk-1".to_string(),
                yes: true,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(l_rm_ok.is_ok());

        // 3. assignee ls & set
        let a_ls = execute_assignee_with_client(
            &AssigneeAction::Ls {
                entity_type: Some(TagTargetEntityType::Record),
                entity_id: Some("RISK-3".to_string()),
            },
            &client,
            PLAN_ID,
        );
        assert!(a_ls.is_ok());
        if let Ok((val, _)) = a_ls {
            assert_eq!(val[0]["entityType"], "record");
            assert_eq!(val[0]["entityId"], RISK_ID);
        }

        let a_set = execute_assignee_with_client(
            &AssigneeAction::Set {
                entity_type: TagTargetEntityType::Record,
                entity_id: "RISK-3".to_string(),
                assignees: vec!["user-1".to_string(), "user-2".to_string()],
                clear: false,
            },
            &client,
            PLAN_ID,
        );
        assert!(a_set.is_ok());
        if let Ok((val, _)) = a_set {
            assert_eq!(val.as_array().map(Vec::len), Some(2));
            assert_eq!(val[1]["assigneeRef"], "user-2");
        }

        // 4. label ls & set (including --clear)
        let label_list = execute_label_with_client(
            &LabelAction::Ls {
                entity_type: Some(TagTargetEntityType::ExecutionTask),
                entity_id: Some("TASK-12".to_string()),
            },
            &client,
            PLAN_ID,
        );
        assert!(label_list.is_ok());
        if let Ok((val, _)) = label_list {
            assert_eq!(val[0]["entityId"], TASK_ID);
            assert_eq!(val[0]["labelId"], "lbl_backend");
        }

        let lb_set = execute_label_with_client(
            &LabelAction::Set {
                entity_type: TagTargetEntityType::ExecutionTask,
                entity_id: "TASK-12".to_string(),
                label_ids: vec!["lbl_backend".to_string(), "lbl_urgent".to_string()],
                clear: false,
            },
            &client,
            PLAN_ID,
        );
        assert!(lb_set.is_ok());
        if let Ok((val, _)) = lb_set {
            assert_eq!(val.as_array().map(Vec::len), Some(2));
        }

        let lb_clear = execute_label_with_client(
            &LabelAction::Set {
                entity_type: TagTargetEntityType::ExecutionTask,
                entity_id: "TASK-12".to_string(),
                label_ids: Vec::new(),
                clear: true,
            },
            &client,
            PLAN_ID,
        );
        assert!(lb_clear.is_ok());
        if let Ok((val, _)) = lb_clear {
            assert_eq!(val.as_array().map(Vec::len), Some(0));
        }
    })
    .await;
    assert!(res.is_ok());
}

#[test]
fn download_filename_sanitization_rejects_all_path_traversal_vectors() {
    for bad in [
        "",
        "   ",
        ".",
        "..",
        "../secret.txt",
        "../../etc/passwd",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "..\\evil.bat",
        "sub/dir/report.pdf",
        "foo..bar.txt",
        "C:evil.txt",
        "C:\\evil.txt",
        "bad\0name.txt",
        "line\nbreak.txt",
    ] {
        let err = sanitize_download_filename(bad);
        assert_eq!(
            err.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed),
            "unsafe filename '{bad}' must be rejected"
        );
    }

    assert_eq!(
        sanitize_download_filename("report_v2.pdf").ok().as_deref(),
        Some("report_v2.pdf")
    );
    assert_eq!(
        sanitize_download_filename("\u{c544}\u{d0a4}\u{d14d}\u{cc98} \u{cd5c}\u{c885}\u{c548}.pdf")
            .ok()
            .as_deref(),
        Some("\u{c544}\u{d0a4}\u{d14d}\u{cc98} \u{cd5c}\u{c885}\u{c548}.pdf")
    );
    assert_eq!(
        sanitize_download_filename("spec:final?.pdf")
            .ok()
            .as_deref(),
        Some("spec_final_.pdf")
    );

    assert_eq!(
        parse_content_disposition_filename("attachment; filename=\"demo.pdf\"").as_deref(),
        Some("demo.pdf")
    );
    assert_eq!(
        parse_content_disposition_filename(
            "attachment; filename=\"fallback.bin\"; filename*=UTF-8''hello%20world.txt"
        )
        .as_deref(),
        Some("hello world.txt")
    );

    let base = PathBuf::from("/tmp/xplanner-dl-test");
    let resolved = resolve_download_target_path(
        None,
        Some("attachment; filename=\"safe.pdf\""),
        "att-9",
        &base,
    );
    assert_eq!(
        resolved.ok(),
        Some((base.join("safe.pdf"), "safe.pdf".to_string()))
    );
}

#[test]
fn command_catalog_exposes_all_work_commands_and_safety_policies() {
    let root = Cli::command();
    let catalog = introspect_command_tree(&root);
    let names: Vec<&str> = catalog.commands.iter().map(|c| c.name.as_str()).collect();
    for expected in [
        "record", "intake", "doc", "comment", "file", "link", "assignee", "label",
    ] {
        assert!(
            names.contains(&expected),
            "command catalog must contain '{expected}'"
        );
    }

    let find_sub = |parent: &str, child: &str| {
        catalog
            .commands
            .iter()
            .find(|c| c.name == parent)
            .and_then(|p| p.subcommands.iter().find(|s| s.name == child))
    };

    let intake_accept = find_sub("intake", "accept");
    assert!(intake_accept.is_some_and(|c| c.dry_run_supported && !c.destructive));

    let doc_purge = find_sub("doc", "purge");
    assert!(doc_purge.is_some_and(|c| c.destructive && c.required_scope == "admin"));

    let record_guide = find_sub("record", "guide");
    assert!(record_guide.is_some_and(|c| c.required_scope == "none"));

    let doc_guide = find_sub("doc", "guide");
    assert!(doc_guide.is_some_and(|c| c.required_scope == "none"));

    for (parent, child) in [
        ("record", "rm"),
        ("intake", "rm"),
        ("doc", "rm"),
        ("comment", "rm"),
        ("file", "rm"),
        ("link", "rm"),
    ] {
        let sub = find_sub(parent, child);
        assert!(
            sub.is_some_and(|c| c.destructive),
            "{parent} {child} must be marked destructive"
        );
    }
}

#[test]
fn markdown_to_blocknote_converts_all_block_and_inline_constructs() {
    let md = "\
# Top Heading\r\n\
## Sub Heading\r\n\
#### Deep Heading Clamped\r\n\
\r\n\
Paragraph line one\r\n\
continues with **bold**, *italic*, ~~old~~, `inline`, [Docs](https://example.com), and [Evil](javascript:alert(1)).\r\n\
\r\n\
- Bullet item\r\n\
1. Numbered item\r\n\
- [ ] Unchecked item\r\n\
- [x] Checked item\r\n\
\r\n\
> Quoted insight\r\n\
> second line\r\n\
\r\n\
---\r\n\
\r\n\
```ts\r\n\
const x = 1;\r\n\
```\r\n";

    let converted = markdown_to_blocknote(md);
    assert_eq!(converted.blocks.len(), 11);
    assert_eq!(converted.blocks[0]["type"], "heading");
    assert_eq!(converted.blocks[0]["props"]["level"], 1);
    assert_eq!(converted.blocks[1]["props"]["level"], 2);
    assert_eq!(converted.blocks[2]["props"]["level"], 3);

    assert_eq!(converted.blocks[3]["type"], "paragraph");
    let para_nodes = converted.blocks[3]["content"].as_array();
    assert!(para_nodes.is_some_and(|n| n
        .iter()
        .any(|item| item["type"] == "link" && item["href"] == "https://example.com")));
    assert!(para_nodes.is_some_and(|n| !n.iter().any(|item| item["href"]
        .as_str()
        .is_some_and(|h| h.contains("javascript")))));

    assert_eq!(converted.blocks[4]["type"], "bulletListItem");
    assert_eq!(converted.blocks[5]["type"], "numberedListItem");
    assert_eq!(converted.blocks[6]["type"], "checkListItem");
    assert_eq!(converted.blocks[6]["props"]["checked"], false);
    assert_eq!(converted.blocks[7]["type"], "checkListItem");
    assert_eq!(converted.blocks[7]["props"]["checked"], true);
    assert_eq!(converted.blocks[8]["type"], "quote");
    assert_eq!(
        converted.blocks[8]["content"][0]["text"],
        "Quoted insight second line"
    );
    assert_eq!(converted.blocks[9]["type"], "divider");
    assert_eq!(converted.blocks[10]["type"], "codeBlock");
    assert_eq!(converted.blocks[10]["props"]["language"], "ts");
    assert_eq!(converted.blocks[10]["content"][0]["text"], "const x = 1;");

    assert!(converted.plain_text.contains("Top Heading"));
    assert!(converted.plain_text.contains("Bullet item"));
    assert!(converted.plain_text.contains("const x = 1;"));
    assert!(!converted.plain_text.contains("**bold**"));

    let wrapped = plain_text_to_blocks("Alpha\n\nBeta\nGamma");
    assert_eq!(wrapped.len(), 2);
    assert_eq!(wrapped[0]["content"][0]["text"], "Alpha");
    assert_eq!(wrapped[1]["content"][0]["text"], "Beta\nGamma");
}

#[tokio::test]
async fn doc_markdown_file_and_plain_text_auto_wrap() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(counters)).await;
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWorkMd".to_string()));
        let globals = non_interactive_globals();
        let tmp_md = tempfile::tempdir();
        assert!(tmp_md.is_ok());
        let Ok(dir) = tmp_md else {
            return;
        };

        let md_path = dir.path().join("architecture.md");
        let sample_md = "# Release Spec\n\nIntro paragraph with **bold** and `code`.\n\n- [ ] Verify gates\n- [x] Ship binary\n\n```rust\nfn main() {}\n```\n";
        assert!(fs::write(&md_path, sample_md).is_ok());

        let md_created = execute_doc_with_client(
            &DocAction::Create {
                title: "Release Spec".to_string(),
                kind: Some(DocKind::Material),
                visibility: Some(DocVisibility::Plan),
                blocks: None,
                markdown_file: Some(md_path.clone()),
                plain_text: None,
                plain_text_file: None,
                held_at: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(md_created.is_ok());
        if let Ok((val, _)) = md_created {
            assert_eq!(val["blocks"].as_array().map(Vec::len), Some(5));
            assert_eq!(val["blocks"][0]["type"], "heading");
            assert_eq!(val["blocks"][0]["props"]["level"], 1);
            assert_eq!(val["blocks"][2]["type"], "checkListItem");
            assert_eq!(val["blocks"][2]["props"]["checked"], false);
            assert_eq!(val["blocks"][3]["props"]["checked"], true);
            assert_eq!(val["blocks"][4]["type"], "codeBlock");
            assert_eq!(val["blocks"][4]["props"]["language"], "rust");
            assert!(val["plainText"]
                .as_str()
                .is_some_and(|t| t.contains("Release Spec") && t.contains("Verify gates")));
        }

        let md_conflict = execute_doc_with_client(
            &DocAction::Create {
                title: "Conflict".to_string(),
                kind: None,
                visibility: None,
                blocks: Some("[]".to_string()),
                markdown_file: Some(md_path.clone()),
                plain_text: None,
                plain_text_file: None,
                held_at: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert_eq!(
            md_conflict.err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        let md_patched = execute_doc_with_client(
            &DocAction::Patch {
                key: "DOC-3".to_string(),
                title: None,
                visibility: None,
                blocks: None,
                markdown_file: Some(md_path),
                plain_text: None,
                plain_text_file: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(md_patched.is_ok());
        if let Ok((val, _)) = md_patched {
            assert_eq!(val["blocks"].as_array().map(Vec::len), Some(5));
        }
    })
    .await;
    assert!(res.is_ok());
}

#[tokio::test]
async fn doc_plain_text_auto_wraps_into_paragraph_blocks() {
    let counters = Arc::new(MockCounters::default());
    let base = spawn_mock_server(build_work_mock_router(counters)).await;
    let res = tokio::task::spawn_blocking(move || {
        let client = RemoteHttpClient::new(base, Some("xp_pat_TestTokenWorkPt".to_string()));
        let globals = non_interactive_globals();
        let pt_created = execute_doc_with_client(
            &DocAction::Create {
                title: "Plain text memo".to_string(),
                kind: Some(DocKind::Memo),
                visibility: Some(DocVisibility::Plan),
                blocks: None,
                markdown_file: None,
                plain_text: Some("First paragraph\n\nSecond paragraph".to_string()),
                plain_text_file: None,
                held_at: None,
            },
            &client,
            PLAN_ID,
            &globals,
        );
        assert!(pt_created.is_ok());
        if let Ok((val, _)) = pt_created {
            assert_eq!(val["blocks"].as_array().map(Vec::len), Some(2));
            assert_eq!(val["blocks"][0]["type"], "paragraph");
            assert_eq!(val["blocks"][0]["content"][0]["text"], "First paragraph");
            assert_eq!(val["blocks"][1]["content"][0]["text"], "Second paragraph");
        }
    })
    .await;
    assert!(res.is_ok());
}
