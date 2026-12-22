//! Plan attachment HTTP handlers, signed media redirect (`BL-CLI-028`),
//! and local pure-Rust thumbnail serving with disk cache and `ETag` (`BL-CLI-030`).

use axum::extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use xplanner_domain::{AttachmentEntityType, AttachmentMeta};
use xplanner_service::{
    MediaKind, ServiceError, ThumbFit, UploadAttachmentInput, ALLOWED_THUMB_WIDTHS,
};

use crate::{authenticate, ApiError, ApiState};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteAttachmentResponse {
    deleted_seq: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DownloadAttachmentQuery {
    variant: Option<String>,
    #[serde(alias = "width")]
    w: Option<u32>,
    fit: Option<String>,
    mode: Option<String>,
}

/// Headroom above `storage.max_file_size_mb` for multipart boundaries and the text fields.
const MULTIPART_OVERHEAD_BYTES: u64 = 1024 * 1024;

/// Largest upload request body accepted, so a file at the configured limit still fits.
fn upload_body_limit_bytes(max_file_size_mb: u64) -> u64 {
    max_file_size_mb
        .saturating_mul(1024 * 1024)
        .saturating_add(MULTIPART_OVERHEAD_BYTES)
}

/// Registers attachment list/upload/meta/download/delete routes.
pub(crate) fn attachment_routes(max_file_size_mb: u64) -> Router<ApiState> {
    let body_limit =
        usize::try_from(upload_body_limit_bytes(max_file_size_mb)).unwrap_or(usize::MAX);
    Router::new()
        .route(
            "/api/v2/plans/{plan_id}/attachments",
            get(list_attachments)
                .post(upload_attachment)
                .layer(DefaultBodyLimit::max(body_limit)),
        )
        .route(
            "/api/v2/plans/{plan_id}/attachments/{attachment_id}/download",
            get(download_attachment),
        )
        .route(
            "/api/v2/plans/{plan_id}/attachments/{attachment_id}",
            get(get_attachment_meta).delete(delete_attachment),
        )
}

async fn list_attachments(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Vec<AttachmentMeta>>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(
        state.service.list_plan_attachments(&plan_id, &user.id)?,
    ))
}

async fn upload_attachment(
    State(state): State<ApiState>,
    AxumPath(plan_id): AxumPath<String>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<AttachmentMeta>), ApiError> {
    let user = authenticate(&state, &headers)?;
    let max_file_size_mb = state.service.config().storage.max_file_size_mb;
    if let Some(actual_bytes) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&len| len > upload_body_limit_bytes(max_file_size_mb))
    {
        return Err(ApiError(ServiceError::FileTooLarge {
            limit_bytes: max_file_size_mb.saturating_mul(1024 * 1024),
            actual_bytes,
        }));
    }

    let mut entity_type_raw = "plan".to_string();
    let mut entity_id = plan_id.clone();
    let mut file_name: Option<String> = None;
    let mut mime_type = "application/octet-stream".to_string();
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError(ServiceError::Validation(format!("멀티파트 파싱 실패: {e}"))))?
    {
        let name = field.name().unwrap_or_default().to_string();
        match name.as_str() {
            "entityType" => {
                entity_type_raw = field.text().await.map_err(|e| {
                    ApiError(ServiceError::Validation(format!(
                        "entityType 읽기 실패: {e}"
                    )))
                })?;
            }
            "entityId" => {
                entity_id = field.text().await.map_err(|e| {
                    ApiError(ServiceError::Validation(format!("entityId 읽기 실패: {e}")))
                })?;
            }
            "file" => {
                if let Some(orig) = field.file_name() {
                    file_name = Some(orig.to_string());
                }
                if let Some(ct) = field.content_type() {
                    mime_type = ct.to_string();
                }
                let bytes = field.bytes().await.map_err(|e| {
                    ApiError(ServiceError::Validation(format!(
                        "업로드 파일 본문 읽기 실패: {e}"
                    )))
                })?;
                file_bytes = Some(bytes.to_vec());
            }
            _ => {}
        }
    }

    let bytes = file_bytes.ok_or_else(|| {
        ApiError(ServiceError::Validation(
            "업로드할 'file' 필드가 누락되었습니다".to_string(),
        ))
    })?;
    let original_name = file_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unnamed.bin".to_string());
    let entity_type = AttachmentEntityType::parse(entity_type_raw.trim())
        .map_err(|e| ApiError(ServiceError::Validation(e.to_string())))?;

    let meta = state.service.upload_plan_attachment(
        &user.id,
        UploadAttachmentInput {
            plan_id,
            entity_type,
            entity_id,
            original_name,
            mime_type,
            uploaded_by: Some(user.id.clone()),
            updated_seq: 0,
        },
        &bytes,
    )?;

    Ok((StatusCode::CREATED, Json(meta)))
}

fn parse_download_params(
    query: &DownloadAttachmentQuery,
) -> Result<(String, String, Option<ThumbFit>), ServiceError> {
    let variant = query
        .variant
        .as_deref()
        .unwrap_or("original")
        .trim()
        .to_ascii_lowercase();
    let mode = query
        .mode
        .as_deref()
        .unwrap_or(if variant == "thumb" {
            "redirect"
        } else {
            "stream"
        })
        .trim()
        .to_ascii_lowercase();
    if !matches!(variant.as_str(), "original" | "thumb") {
        return Err(ServiceError::invalid_enum(
            "variant",
            &variant,
            &["original", "thumb"],
        ));
    }
    if !matches!(mode.as_str(), "stream" | "redirect" | "json") {
        return Err(ServiceError::invalid_enum(
            "mode",
            &mode,
            &["stream", "redirect", "json"],
        ));
    }
    if let Some(w) = query.w {
        if !ALLOWED_THUMB_WIDTHS.contains(&w) {
            return Err(ServiceError::invalid_enum_u32(
                "width",
                w,
                ALLOWED_THUMB_WIDTHS,
            ));
        }
    }
    let fit = match query.fit.as_deref() {
        Some(raw) => Some(ThumbFit::parse(raw).map_err(|_| {
            ServiceError::invalid_enum("fit", raw.trim(), &["scale-down", "cover"])
        })?),
        None => None,
    };
    Ok((variant, mode, fit))
}

async fn download_attachment(
    State(state): State<ApiState>,
    AxumPath((plan_id, attachment_id)): AxumPath<(String, String)>,
    Query(query): Query<DownloadAttachmentQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let user = authenticate(&state, &headers)?;
    let (variant, mode, fit) = parse_download_params(&query)?;

    if variant == "thumb" || matches!(mode.as_str(), "redirect" | "json") {
        let kind = if variant == "thumb" {
            MediaKind::Img
        } else {
            MediaKind::Raw
        };

        if let Some(signed) = state.service.sign_plan_attachment_media_url(
            &plan_id,
            &attachment_id,
            &user.id,
            kind,
            query.w,
            fit,
        )? {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if mode == "json" {
                return Ok((StatusCode::OK, resp_headers, Json(signed)).into_response());
            }
            if let Ok(loc) = HeaderValue::from_str(&signed.url) {
                resp_headers.insert(header::LOCATION, loc);
                return Ok((StatusCode::FOUND, resp_headers).into_response());
            }
        }
        if mode == "json" {
            return Err(ApiError(ServiceError::Validation(
                "Signed media delivery (storage.media) is not configured on this server"
                    .to_string(),
            )));
        }

        // `[storage.media]` is disabled: serve a pure-Rust locally resized & cached thumbnail (`BL-CLI-030`).
        if variant == "thumb" {
            return serve_local_thumbnail(
                &state,
                &plan_id,
                &attachment_id,
                &user.id,
                query.w,
                fit,
                &headers,
            )
            .await;
        }
    }

    let downloaded = state
        .service
        .download_plan_attachment(&plan_id, &attachment_id, &user.id)?;

    let safe_ascii_name: String = downloaded
        .meta
        .original_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let disposition = format!("attachment; filename=\"{safe_ascii_name}\"");

    let mut resp_headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(&downloaded.meta.mime_type) {
        resp_headers.insert(header::CONTENT_TYPE, ct);
    }
    if let Ok(cd) = HeaderValue::from_str(&disposition) {
        resp_headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    Ok((StatusCode::OK, resp_headers, downloaded.bytes).into_response())
}

async fn serve_local_thumbnail(
    state: &ApiState,
    plan_id: &str,
    attachment_id: &str,
    user_id: &str,
    width: Option<u32>,
    fit: Option<ThumbFit>,
    req_headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let (spec, etag) =
        state
            .service
            .resolve_local_thumbnail_etag(plan_id, attachment_id, user_id, width, fit)?;

    if matches_if_none_match(req_headers, &etag) {
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=300"),
        );
        resp_headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        if let Ok(val) = HeaderValue::from_str(&etag) {
            resp_headers.insert(header::ETAG, val);
        }
        return Ok((StatusCode::NOT_MODIFIED, resp_headers).into_response());
    }

    let _permit = state
        .thumb_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            ApiError(ServiceError::Internal(
                "Thumbnail worker semaphore closed".to_string(),
            ))
        })?;

    let service = state.service.clone();
    let plan_id_owned = plan_id.to_string();
    let attachment_id_owned = attachment_id.to_string();
    let user_id_owned = user_id.to_string();

    let thumb = tokio::task::spawn_blocking(move || {
        service.get_or_generate_local_thumbnail(
            &plan_id_owned,
            &attachment_id_owned,
            &user_id_owned,
            spec,
        )
    })
    .await
    .map_err(|err| {
        ApiError(ServiceError::Internal(format!(
            "Thumbnail task failed: {err}"
        )))
    })??;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(thumb.mime_type),
    );
    resp_headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=300"),
    );
    resp_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(&thumb.etag) {
        resp_headers.insert(header::ETAG, val);
    }
    let transform_hdr = format!(
        "local-rust:{}:{}:{}",
        spec.width,
        spec.fit.as_str(),
        thumb.source.as_str()
    );
    if let Ok(val) = HeaderValue::from_str(&transform_hdr) {
        resp_headers.insert("x-xplanflow-transform", val);
    }

    Ok((StatusCode::OK, resp_headers, thumb.bytes).into_response())
}

fn matches_if_none_match(headers: &HeaderMap, expected_etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|part| {
        let candidate = part.trim();
        candidate == "*"
            || candidate == expected_etag
            || candidate
                .strip_prefix("W/")
                .is_some_and(|weak| weak.trim() == expected_etag)
    })
}

async fn get_attachment_meta(
    State(state): State<ApiState>,
    AxumPath((plan_id, attachment_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<AttachmentMeta>, ApiError> {
    let user = authenticate(&state, &headers)?;
    Ok(Json(state.service.get_plan_attachment_meta(
        &plan_id,
        &attachment_id,
        &user.id,
    )?))
}

async fn delete_attachment(
    State(state): State<ApiState>,
    AxumPath((plan_id, attachment_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<DeleteAttachmentResponse>, ApiError> {
    let user = authenticate(&state, &headers)?;
    let deleted_seq = state
        .service
        .delete_plan_attachment(&plan_id, &attachment_id, &user.id)?;
    Ok(Json(DeleteAttachmentResponse { deleted_seq }))
}
