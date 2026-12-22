//! `xplan api <METHOD> <PATH>` generic HTTP API escape hatch (`BL-CLI-023`).
//!
//! Follows the `gws` / `gh api` pattern:
//! - Reuses active profile or `XPLAN_PAT` credentials to call any v2 endpoint
//! - Automatically attaches `X-Client-Op-Id` (`UUIDv7`) on mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`)
//! - Enforces `--yes` confirmation on non-interactive `DELETE` requests
//! - Blocks absolute URLs (SSRF), path traversal (`..`), and `Authorization`/`Host` header injection

use std::path::Path;

use clap::Args;
use serde_json::Value;

use crate::cmd_work::{parse_json_arg, percent_encode};
use crate::http_client::ClientRuntime;
use crate::protocol::{require_confirmation, CliError, GlobalOpts};
use crate::secret_store::SecretStore;

/// Arguments for `xplan api <METHOD> <PATH>`.
#[derive(Debug, Clone, Args)]
pub(crate) struct ApiArgs {
    /// HTTP method (`GET` | `POST` | `PUT` | `PATCH` | `DELETE`)
    pub(crate) method: String,
    /// Request path (e.g. `/api/v2/workspaces`, `/plans/<id>/brief`, `/healthz`)
    pub(crate) path: String,
    /// Request JSON body (inline JSON string or `@file-path`)
    #[arg(short = 'd', long)]
    pub(crate) data: Option<String>,
    /// URL query parameter (`key=value`, repeatable)
    #[arg(long = "query")]
    pub(crate) query: Vec<String>,
    /// Extra HTTP header (`Name: Value`, repeatable)
    #[arg(short = 'H', long = "header")]
    pub(crate) header: Vec<String>,
    /// Skip `DELETE` confirmation in non-interactive mode
    #[arg(long, default_value_t = false)]
    pub(crate) yes: bool,
}

/// Entry point for `xplan api`.
pub(crate) fn execute_api(
    args: &ApiArgs,
    globals: &GlobalOpts,
    client_config_path: &Path,
    env_pat: Option<&str>,
    secret_store: &dyn SecretStore,
) -> Result<(Value, String), CliError> {
    let method = validate_http_method(&args.method)?;
    let normalized_path = normalize_api_path(&args.path)?;
    let full_path = append_query_params(&normalized_path, &args.query)?;
    let custom_headers = parse_custom_headers(&args.header)?;

    let body = match args.data.as_deref() {
        Some(raw) => {
            if method == "GET" {
                return Err(CliError::validation_failed(
                    "--data request body cannot be used with GET requests",
                ));
            }
            Some(parse_json_arg(raw, "--data")?)
        }
        None => None,
    };

    if method == "DELETE" {
        require_confirmation(
            args.yes,
            globals.is_interactive(),
            &format!("api DELETE {normalized_path}"),
            &format!("Confirm deletion with `xplan api DELETE {normalized_path} --yes`"),
        )?;
    }

    let rt = ClientRuntime::load(
        globals,
        client_config_path.to_path_buf(),
        env_pat.map(str::to_string),
        secret_store,
    )?;

    let is_public_health = method == "GET" && is_health_path(&normalized_path);
    let is_mutating = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");

    let response = if is_public_health {
        let client = rt.public_client()?;
        let header_refs: Vec<(&str, &str)> = custom_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        client.request_json_unauthenticated_with_headers(
            method,
            &full_path,
            body.as_ref(),
            &header_refs,
        )?
    } else {
        let (client, _token) = rt.authenticated_client()?;
        let op_id = is_mutating.then(|| client.next_client_op_id());
        let mut header_refs: Vec<(&str, &str)> = custom_headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if let Some(ref id) = op_id {
            if !header_refs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-client-op-id"))
            {
                header_refs.push(("X-Client-Op-Id", id.as_str()));
            }
        }
        client.request_json_with_headers(method, &full_path, body.as_ref(), &header_refs)?
    };

    let human = serde_json::to_string_pretty(&response).unwrap_or_else(|_| response.to_string());
    Ok((response, human))
}

fn validate_http_method(raw: &str) -> Result<&'static str, CliError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok("GET"),
        "POST" => Ok("POST"),
        "PUT" => Ok("PUT"),
        "PATCH" => Ok("PATCH"),
        "DELETE" => Ok("DELETE"),
        _ => Err(CliError::validation_failed(format!(
            "Unsupported HTTP method: '{}' (allowed: GET, POST, PUT, PATCH, DELETE)",
            raw.trim()
        ))),
    }
}

fn normalize_api_path(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed("Request path cannot be empty"));
    }
    if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
        return Err(CliError::validation_failed(
            "Request path cannot contain control characters",
        ));
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("//")
        || trimmed.contains("://")
    {
        return Err(CliError::validation_failed(
            "Absolute URLs are not allowed for security reasons; pass an API path starting with '/'",
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(CliError::validation_failed(
            "Request path must start with '/' (e.g. /api/v2/workspaces or /plans/<id>/brief)",
        ));
    }

    let path_only = trimmed.split('?').next().unwrap_or(trimmed);
    if path_only.split('/').any(|seg| seg == "..") {
        return Err(CliError::validation_failed(
            "Request path cannot contain parent directory traversal ('..')",
        ));
    }

    if path_only == "/health"
        || path_only == "/healthz"
        || path_only.starts_with("/api/")
        || path_only == "/api"
    {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/api/v2{trimmed}"))
    }
}

fn is_health_path(path: &str) -> bool {
    let path_only = path.split('?').next().unwrap_or(path);
    matches!(path_only, "/health" | "/healthz" | "/api/v2/health")
}

fn append_query_params(base_path: &str, queries: &[String]) -> Result<String, CliError> {
    if queries.is_empty() {
        return Ok(base_path.to_string());
    }
    let mut out = base_path.to_string();
    let mut has_query = base_path.contains('?');
    for entry in queries {
        let Some((key, val)) = entry.split_once('=') else {
            return Err(CliError::validation_failed(format!(
                "Invalid --query format: '{entry}' (expected `key=value`)"
            )));
        };
        let key_trimmed = key.trim();
        if key_trimmed.is_empty() {
            return Err(CliError::validation_failed(format!(
                "--query key cannot be empty: '{entry}'"
            )));
        }
        out.push(if has_query { '&' } else { '?' });
        has_query = true;
        out.push_str(&percent_encode(key_trimmed));
        out.push('=');
        out.push_str(&percent_encode(val.trim()));
    }
    Ok(out)
}

fn parse_custom_headers(headers: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut parsed = Vec::with_capacity(headers.len());
    for entry in headers {
        let Some((name, value)) = entry.split_once(':') else {
            return Err(CliError::validation_failed(format!(
                "Invalid --header format: '{entry}' (expected `Name: Value`)"
            )));
        };
        let name_trimmed = name.trim();
        let value_trimmed = value.trim();
        if name_trimmed.is_empty() {
            return Err(CliError::validation_failed(format!(
                "--header name cannot be empty: '{entry}'"
            )));
        }
        if name_trimmed.contains('\r')
            || name_trimmed.contains('\n')
            || value_trimmed.contains('\r')
            || value_trimmed.contains('\n')
        {
            return Err(CliError::validation_failed(
                "--header values cannot contain newline characters",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("host") {
            return Err(CliError::validation_failed(
                "Host header cannot be overridden via --header for security reasons",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("authorization") {
            return Err(CliError::validation_failed(
                "Authorization header cannot be set directly; use `xplan auth login` or XPLAN_PAT",
            ));
        }
        parsed.push((name_trimmed.to_string(), value_trimmed.to_string()));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;
    use axum::extract::Query;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::collections::HashMap;
    use tempfile::tempdir;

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

    fn make_globals(host: String) -> GlobalOpts {
        GlobalOpts {
            json: true,
            quiet: true,
            profile: Some("default".to_string()),
            workspace: None,
            plan: None,
            locale: Some("en".to_string()),
            host: Some(host),
            host_from_cli: true,
            client_op_id: None,
            config: None,
            log_level: None,
            machine_mode: true,
        }
    }

    #[test]
    fn validates_methods_paths_queries_and_headers() {
        assert_eq!(validate_http_method("get").ok(), Some("GET"));
        assert_eq!(validate_http_method("patch").ok(), Some("PATCH"));
        assert_eq!(
            validate_http_method("TRACE").err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        assert_eq!(
            normalize_api_path("/healthz").ok().as_deref(),
            Some("/healthz")
        );
        assert_eq!(
            normalize_api_path("/api/v2/workspaces").ok().as_deref(),
            Some("/api/v2/workspaces")
        );
        assert_eq!(
            normalize_api_path("/plans/p1/brief").ok().as_deref(),
            Some("/api/v2/plans/p1/brief")
        );
        assert_eq!(
            normalize_api_path("https://evil.example/api")
                .err()
                .map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );
        assert_eq!(
            normalize_api_path("/api/v2/../secret")
                .err()
                .map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );
        assert_eq!(
            normalize_api_path("plans/p1").err().map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );

        assert_eq!(
            append_query_params(
                "/api/v2/workspaces",
                &["limit=10".to_string(), "q=hello world".to_string()]
            )
            .ok()
            .as_deref(),
            Some("/api/v2/workspaces?limit=10&q=hello%20world")
        );
        assert_eq!(
            parse_custom_headers(&["Authorization: Bearer leaked".to_string()])
                .err()
                .map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );
        assert_eq!(
            parse_custom_headers(&["Host: evil.com".to_string()])
                .err()
                .map(|e| e.code),
            Some(ErrorCode::ValidationFailed)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn api_command_executes_healthz_post_with_op_id_and_delete_guard() {
        let app = Router::new()
            .route(
                "/healthz",
                get(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/api/v2/items",
                post(
                    |headers: HeaderMap,
                     Query(q): Query<HashMap<String, String>>,
                     Json(body): Json<Value>| async move {
                        let has_bearer = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.starts_with("Bearer "));
                        let op_id = headers
                            .get("x-client-op-id")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let custom = headers
                            .get("x-custom-tag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        Json(json!({
                            "hasBearer": has_bearer,
                            "clientOpId": op_id,
                            "customTag": custom,
                            "query": q,
                            "body": body,
                        }))
                    },
                ),
            )
            .route(
                "/api/v2/items/1",
                delete(|headers: HeaderMap| async move {
                    let op_id = headers
                        .get("x-client-op-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Json(json!({ "deleted": true, "clientOpId": op_id }))
                }),
            )
            .route(
                "/api/v2/err-leak",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(
                            json!({ "code": "unauthorized", "message": "bad xp_pat_SecretLeak42" }),
                        ),
                    )
                }),
            );

        let base = spawn_mock_server(app).await;
        let res = tokio::task::spawn_blocking(move || {
            let dir = tempdir().ok();
            assert!(dir.is_some());
            if let Some(dir) = dir {
                let cfg_path = dir.path().join("config.toml");
                let globals = make_globals(base);
                let store = InMemorySecretStore::new();

                // 1. Unauthenticated GET /healthz works without PAT
                let health = execute_api(
                    &ApiArgs {
                        method: "GET".to_string(),
                        path: "/healthz".to_string(),
                        data: None,
                        query: Vec::new(),
                        header: Vec::new(),
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    None,
                    &store,
                );
                assert!(health.is_ok());
                if let Ok((val, _)) = health {
                    assert_eq!(val["status"], "ok");
                }

                // 2. Authenticated POST with @file body, --query, --header, and auto clientOpId
                let payload_file = dir.path().join("body.json");
                assert!(std::fs::write(&payload_file, r#"{"name":"alpha"}"#).is_ok());
                let posted = execute_api(
                    &ApiArgs {
                        method: "post".to_string(),
                        path: "/items".to_string(),
                        data: Some(format!("@{}", payload_file.display())),
                        query: vec!["dryRun=true".to_string()],
                        header: vec!["X-Custom-Tag: cli-dx".to_string()],
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    Some("xp_pat_TestApiToken12345"),
                    &store,
                );
                assert!(posted.is_ok());
                if let Ok((val, _)) = posted {
                    assert_eq!(val["hasBearer"], true);
                    assert!(!val["clientOpId"].as_str().unwrap_or("").is_empty());
                    assert_eq!(val["customTag"], "cli-dx");
                    assert_eq!(val["query"]["dryRun"], "true");
                    assert_eq!(val["body"]["name"], "alpha");
                }

                // 3. DELETE blocked without --yes in non-interactive mode
                let blocked_del = execute_api(
                    &ApiArgs {
                        method: "DELETE".to_string(),
                        path: "/items/1".to_string(),
                        data: None,
                        query: Vec::new(),
                        header: Vec::new(),
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    Some("xp_pat_TestApiToken12345"),
                    &store,
                );
                assert_eq!(
                    blocked_del.err().map(|e| e.code),
                    Some(ErrorCode::ConfirmationRequired)
                );

                // 4. DELETE succeeds with --yes and attaches X-Client-Op-Id
                let ok_del = execute_api(
                    &ApiArgs {
                        method: "DELETE".to_string(),
                        path: "/api/v2/items/1".to_string(),
                        data: None,
                        query: Vec::new(),
                        header: Vec::new(),
                        yes: true,
                    },
                    &globals,
                    &cfg_path,
                    Some("xp_pat_TestApiToken12345"),
                    &store,
                );
                assert!(ok_del.is_ok());
                if let Ok((val, _)) = ok_del {
                    assert_eq!(val["deleted"], true);
                    assert!(!val["clientOpId"].as_str().unwrap_or("").is_empty());
                }

                // 5. Error sanitizes xp_pat_
                let leaked = execute_api(
                    &ApiArgs {
                        method: "GET".to_string(),
                        path: "/err-leak".to_string(),
                        data: None,
                        query: Vec::new(),
                        header: Vec::new(),
                        yes: false,
                    },
                    &globals,
                    &cfg_path,
                    Some("xp_pat_SecretLeak42"),
                    &store,
                );
                assert!(leaked.is_err());
                if let Err(err) = leaked {
                    assert!(!err.message.contains("SecretLeak42"));
                    assert!(err.message.contains("xp_pat_***"));
                }
            }
        })
        .await;
        assert!(res.is_ok());
    }
}
