//! S3 호환(AWS S3 / `MinIO` / Cloudflare R2) 오브젝트 스토리지 드라이버.

use std::fmt;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use xplanner_domain::StorageProvider;

use crate::sigv4::{
    presign_get_url, sha256_hex, sign_request, S3Credentials, SignRequestInput,
    EMPTY_PAYLOAD_SHA256,
};
use crate::{BlobError, BlobStore, StorageKey, StoredObject};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_ERROR_BODY_BYTES: usize = 512;

/// S3 호환(AWS S3 / `MinIO` / Cloudflare R2) 스토리지 설정.
#[derive(Clone, Serialize, Deserialize)]
pub struct S3StoreConfig {
    pub bucket: String,
    pub region: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_s3_prefix")]
    pub prefix: String,
    #[serde(default)]
    pub force_path_style: bool,
    #[serde(default = "default_s3_access_key_env")]
    pub access_key_env: String,
    #[serde(default = "default_s3_secret_key_env")]
    pub secret_key_env: String,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default = "default_presigned_ttl")]
    pub presigned_download_ttl_secs: u64,
}

impl fmt::Debug for S3StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StoreConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_env", &self.access_key_env)
            .field("secret_key_env", &self.secret_key_env)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "presigned_download_ttl_secs",
                &self.presigned_download_ttl_secs,
            )
            .finish()
    }
}

fn default_s3_prefix() -> String {
    "attachments".to_string()
}

fn default_s3_access_key_env() -> String {
    "XPLAN_S3_ACCESS_KEY".to_string()
}

fn default_s3_secret_key_env() -> String {
    "XPLAN_S3_SECRET_KEY".to_string()
}

fn default_presigned_ttl() -> u64 {
    300
}

impl Default for S3StoreConfig {
    fn default() -> Self {
        Self {
            bucket: "xplanflow-uploads".to_string(),
            region: "ap-northeast-2".to_string(),
            endpoint: String::new(),
            prefix: default_s3_prefix(),
            force_path_style: false,
            access_key_env: default_s3_access_key_env(),
            secret_key_env: default_s3_secret_key_env(),
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            presigned_download_ttl_secs: default_presigned_ttl(),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    scheme: String,
    host_port: String,
    base_path: String,
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    scheme: String,
    host: String,
    canonical_uri_path: String,
    url: String,
}

/// S3 호환 오브젝트 스토리지 구현체 (순수 Rust AWS `SigV4` + `ureq`/rustls).
#[derive(Clone)]
pub struct S3BlobStore {
    config: S3StoreConfig,
    endpoint: Option<ParsedEndpoint>,
    agent: ureq::Agent,
}

impl fmt::Debug for S3BlobStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3BlobStore")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl S3BlobStore {
    /// 설정을 검증하고 S3 호환 클라이언트를 생성한다.
    pub fn new(config: S3StoreConfig) -> Result<Self, BlobError> {
        let bucket = config.bucket.trim();
        if bucket.is_empty()
            || bucket.contains('/')
            || bucket.contains('\\')
            || bucket.chars().any(char::is_whitespace)
        {
            return Err(BlobError::InvalidS3Config(
                "storage.s3.bucket이 비어 있거나 유효하지 않습니다".to_string(),
            ));
        }
        if config.region.trim().is_empty() {
            return Err(BlobError::InvalidS3Config(
                "storage.s3.region이 비어 있습니다".to_string(),
            ));
        }

        let endpoint = if config.endpoint.trim().is_empty() {
            None
        } else {
            Some(parse_endpoint(config.endpoint.trim())?)
        };

        let agent_config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(agent_config);

        Ok(Self {
            config,
            endpoint,
            agent,
        })
    }

    /// 설정된 S3 구성을 반환한다.
    pub fn config(&self) -> &S3StoreConfig {
        &self.config
    }

    /// 주어진 객체 키에 대한 AWS `SigV4` Presigned GET URL을 생성한다.
    pub fn presigned_get_url(
        &self,
        key: &StorageKey,
        ttl_secs: Option<u64>,
    ) -> Result<String, BlobError> {
        let creds = self.resolve_credentials()?;
        let target = self.resolve_target(key)?;
        let expires = ttl_secs.unwrap_or(self.config.presigned_download_ttl_secs);
        presign_get_url(
            &target.scheme,
            &target.host,
            &target.canonical_uri_path,
            self.config.region.trim(),
            Utc::now(),
            expires,
            &creds,
        )
    }

    /// 자격증명을 설정값 -> 지정 환경변수 -> 표준 AWS 환경변수 순으로 해석한다.
    fn resolve_credentials(&self) -> Result<S3Credentials, BlobError> {
        let access_key_id = self
            .config
            .access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| read_non_empty_env(&self.config.access_key_env))
            .or_else(|| read_non_empty_env("AWS_ACCESS_KEY_ID"))
            .ok_or_else(|| {
                BlobError::InvalidS3Config(format!(
                    "S3 access key가 설정되지 않았습니다 (config.access_key_id 또는 env {})",
                    self.config.access_key_env
                ))
            })?;

        let secret_access_key = self
            .config
            .secret_access_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| read_non_empty_env(&self.config.secret_key_env))
            .or_else(|| read_non_empty_env("AWS_SECRET_ACCESS_KEY"))
            .ok_or_else(|| {
                BlobError::InvalidS3Config(format!(
                    "S3 secret key가 설정되지 않았습니다 (config.secret_access_key 또는 env {})",
                    self.config.secret_key_env
                ))
            })?;

        let session_token = self
            .config
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| read_non_empty_env("AWS_SESSION_TOKEN"));

        Ok(S3Credentials {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }

    fn resolve_target(&self, key: &StorageKey) -> Result<ResolvedTarget, BlobError> {
        // 재검증으로 경로 순회나 슬래시 오염을 차단한다.
        let validated = StorageKey::parse(key.as_str())?;
        let bucket = self.config.bucket.trim();
        let region = self.config.region.trim();

        let (scheme, host, path) = match &self.endpoint {
            Some(ep) => {
                if self.config.force_path_style {
                    let prefix_path = if ep.base_path.is_empty() {
                        String::new()
                    } else {
                        format!("/{}", ep.base_path)
                    };
                    (
                        ep.scheme.clone(),
                        ep.host_port.clone(),
                        format!("{prefix_path}/{bucket}/{}", validated.as_str()),
                    )
                } else {
                    let vhost = format!("{bucket}.{}", ep.host_port);
                    let prefix_path = if ep.base_path.is_empty() {
                        String::new()
                    } else {
                        format!("/{}", ep.base_path)
                    };
                    (
                        ep.scheme.clone(),
                        vhost,
                        format!("{prefix_path}/{}", validated.as_str()),
                    )
                }
            }
            None => {
                if self.config.force_path_style {
                    (
                        "https".to_string(),
                        format!("s3.{region}.amazonaws.com"),
                        format!("/{bucket}/{}", validated.as_str()),
                    )
                } else {
                    (
                        "https".to_string(),
                        format!("{bucket}.s3.{region}.amazonaws.com"),
                        format!("/{}", validated.as_str()),
                    )
                }
            }
        };

        let url = format!("{scheme}://{host}{path}");
        Ok(ResolvedTarget {
            scheme,
            host,
            canonical_uri_path: path,
            url,
        })
    }
}

fn read_non_empty_env(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    std::env::var(trimmed)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_endpoint(raw: &str) -> Result<ParsedEndpoint, BlobError> {
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
        BlobError::InvalidS3Config(format!(
            "endpoint에 http:// 또는 https:// 스킴이 필요합니다: {raw}"
        ))
    })?;

    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return Err(BlobError::InvalidS3Config(format!(
            "지원되지 않는 S3 endpoint 스킴입니다: {scheme}"
        )));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(BlobError::InvalidS3Config(format!(
            "S3 endpoint에 쿼리나 프래그먼트를 포함할 수 없습니다: {raw}"
        )));
    }

    let (host_port, base_path) = match rest.split_once('/') {
        Some((h, p)) => (h.trim(), p.trim_matches('/')),
        None => (rest.trim(), ""),
    };
    if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
        return Err(BlobError::InvalidS3Config(format!(
            "S3 endpoint 호스트가 비어 있거나 올바르지 않습니다: {raw}"
        )));
    }

    Ok(ParsedEndpoint {
        scheme: scheme_lower,
        host_port: host_port.to_string(),
        base_path: base_path.to_string(),
    })
}

fn read_truncated_error_body(mut response: ureq::http::Response<ureq::Body>) -> String {
    match response.body_mut().read_to_string() {
        Ok(text) => {
            if text.len() > MAX_ERROR_BODY_BYTES {
                let mut end = MAX_ERROR_BODY_BYTES;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}...", &text[..end])
            } else {
                text
            }
        }
        Err(_) => String::new(),
    }
}

impl BlobStore for S3BlobStore {
    fn provider(&self) -> StorageProvider {
        StorageProvider::S3
    }

    fn bucket(&self) -> Option<&str> {
        Some(&self.config.bucket)
    }

    fn prefix(&self) -> Option<&str> {
        if self.config.prefix.trim().is_empty() {
            None
        } else {
            Some(&self.config.prefix)
        }
    }

    fn put(&self, plan_id: &str, bytes: &[u8]) -> Result<StoredObject, BlobError> {
        let storage_key = StorageKey::generate(plan_id, Utc::now(), self.prefix())?;
        let creds = self.resolve_credentials()?;
        let target = self.resolve_target(&storage_key)?;
        let sha256 = sha256_hex(bytes);

        let signed = sign_request(
            &SignRequestInput {
                method: "PUT",
                canonical_uri_path: &target.canonical_uri_path,
                query_params: &[],
                host: &target.host,
                region: self.config.region.trim(),
                timestamp: Utc::now(),
                payload_sha256: &sha256,
                extra_headers: &[("content-type", "application/octet-stream")],
            },
            &creds,
        )?;

        let mut req = self
            .agent
            .put(&target.url)
            .header("Host", &target.host)
            .header("Content-Type", "application/octet-stream")
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("Authorization", &signed.authorization);
        if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("x-amz-security-token", token);
        }

        let response = req
            .send(bytes)
            .map_err(|e| BlobError::Transport(format!("S3 PUT 전송 실패: {e}")))?;
        let status = response.status().as_u16();
        if !matches!(status, 200 | 201 | 204) {
            let body = read_truncated_error_body(response);
            return Err(BlobError::HttpStatus {
                status,
                operation: "PUT".to_string(),
                key: storage_key.as_str().to_string(),
                body,
            });
        }

        Ok(StoredObject {
            file_id: storage_key.file_id().to_string(),
            provider: StorageProvider::S3,
            bucket: Some(self.config.bucket.clone()),
            storage_key: storage_key.as_str().to_string(),
            byte_size: bytes.len() as u64,
            sha256,
        })
    }

    fn get(&self, key: &StorageKey) -> Result<Vec<u8>, BlobError> {
        let creds = self.resolve_credentials()?;
        let target = self.resolve_target(key)?;

        let signed = sign_request(
            &SignRequestInput {
                method: "GET",
                canonical_uri_path: &target.canonical_uri_path,
                query_params: &[],
                host: &target.host,
                region: self.config.region.trim(),
                timestamp: Utc::now(),
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                extra_headers: &[],
            },
            &creds,
        )?;

        let mut req = self
            .agent
            .get(&target.url)
            .header("Host", &target.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("Authorization", &signed.authorization);
        if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("x-amz-security-token", token);
        }

        let mut response = req
            .call()
            .map_err(|e| BlobError::Transport(format!("S3 GET 전송 실패: {e}")))?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(BlobError::NotFound(key.as_str().to_string()));
        }
        if status != 200 {
            let body = read_truncated_error_body(response);
            return Err(BlobError::HttpStatus {
                status,
                operation: "GET".to_string(),
                key: key.as_str().to_string(),
                body,
            });
        }

        response
            .body_mut()
            .with_config()
            .limit(256 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| BlobError::Transport(format!("S3 GET 본문 읽기 실패: {e}")))
    }

    fn delete(&self, key: &StorageKey) -> Result<bool, BlobError> {
        let creds = self.resolve_credentials()?;
        let target = self.resolve_target(key)?;

        let signed = sign_request(
            &SignRequestInput {
                method: "DELETE",
                canonical_uri_path: &target.canonical_uri_path,
                query_params: &[],
                host: &target.host,
                region: self.config.region.trim(),
                timestamp: Utc::now(),
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                extra_headers: &[],
            },
            &creds,
        )?;

        let mut req = self
            .agent
            .delete(&target.url)
            .header("Host", &target.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("Authorization", &signed.authorization);
        if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("x-amz-security-token", token);
        }

        let response = req
            .call()
            .map_err(|e| BlobError::Transport(format!("S3 DELETE 전송 실패: {e}")))?;
        let status = response.status().as_u16();
        match status {
            200 | 202 | 204 => Ok(true),
            404 => Ok(false),
            _ => {
                let body = read_truncated_error_body(response);
                Err(BlobError::HttpStatus {
                    status,
                    operation: "DELETE".to_string(),
                    key: key.as_str().to_string(),
                    body,
                })
            }
        }
    }

    fn exists(&self, key: &StorageKey) -> Result<bool, BlobError> {
        let creds = self.resolve_credentials()?;
        let target = self.resolve_target(key)?;

        let signed = sign_request(
            &SignRequestInput {
                method: "HEAD",
                canonical_uri_path: &target.canonical_uri_path,
                query_params: &[],
                host: &target.host,
                region: self.config.region.trim(),
                timestamp: Utc::now(),
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                extra_headers: &[],
            },
            &creds,
        )?;

        let mut req = self
            .agent
            .head(&target.url)
            .header("Host", &target.host)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_sha256)
            .header("Authorization", &signed.authorization);
        if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
            req = req.header("x-amz-security-token", token);
        }

        let response = req
            .call()
            .map_err(|e| BlobError::Transport(format!("S3 HEAD 전송 실패: {e}")))?;
        let status = response.status().as_u16();
        match status {
            200 => Ok(true),
            404 => Ok(false),
            _ => {
                let body = read_truncated_error_body(response);
                Err(BlobError::HttpStatus {
                    status,
                    operation: "HEAD".to_string(),
                    key: key.as_str().to_string(),
                    body,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug, Default)]
    struct MockS3State {
        objects: HashMap<String, Vec<u8>>,
        last_headers: HashMap<String, String>,
        force_status: Option<u16>,
    }

    fn handle_mock_s3_request(
        state: &Arc<Mutex<MockS3State>>,
        method: &str,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    ) -> (&'static str, Vec<u8>) {
        let Ok(mut guard) = state.lock() else {
            return ("HTTP/1.1 500 Internal Server Error", Vec::new());
        };
        let req_sha = headers.get("x-amz-content-sha256").cloned();
        guard.last_headers = headers;

        if let Some(forced) = guard.force_status {
            let line = match forced {
                403 => "HTTP/1.1 403 Forbidden",
                503 => "HTTP/1.1 503 Service Unavailable",
                _ => "HTTP/1.1 500 Internal Server Error",
            };
            return (
                line,
                b"<Error><Code>ServiceUnavailable</Code></Error>".to_vec(),
            );
        }

        match method {
            "PUT" => {
                let expected_sha = sha256_hex(&body);
                if req_sha.as_deref() == Some(expected_sha.as_str()) {
                    guard.objects.insert(path, body);
                    ("HTTP/1.1 200 OK", Vec::new())
                } else {
                    ("HTTP/1.1 400 Bad Request", b"BadDigest".to_vec())
                }
            }
            "GET" => match guard.objects.get(&path) {
                Some(data) => ("HTTP/1.1 200 OK", data.clone()),
                None => ("HTTP/1.1 404 Not Found", b"NoSuchKey".to_vec()),
            },
            "HEAD" => {
                if guard.objects.contains_key(&path) {
                    ("HTTP/1.1 200 OK", Vec::new())
                } else {
                    ("HTTP/1.1 404 Not Found", Vec::new())
                }
            }
            "DELETE" => {
                if guard.objects.remove(&path).is_some() {
                    ("HTTP/1.1 204 No Content", Vec::new())
                } else {
                    ("HTTP/1.1 404 Not Found", Vec::new())
                }
            }
            _ => ("HTTP/1.1 405 Method Not Allowed", Vec::new()),
        }
    }

    async fn serve_mock_connection(mut socket: tokio::net::TcpStream, st: Arc<Mutex<MockS3State>>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end;
        loop {
            let Ok(n) = socket.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }

        let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head_str.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let raw_target = parts.next().unwrap_or_default().to_string();
        let path = raw_target
            .split_once('?')
            .map_or(raw_target.as_str(), |(p, _)| p)
            .to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let Ok(n) = socket.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf[header_end..header_end + content_len].to_vec();
        let (status_line, resp_body) = handle_mock_s3_request(&st, &method, path, headers, body);

        let resp_head = format!(
            "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        let _ = socket.write_all(resp_head.as_bytes()).await;
        if method != "HEAD" && !resp_body.is_empty() {
            let _ = socket.write_all(&resp_body).await;
        }
        let _ = socket.shutdown().await;
    }

    async fn spawn_mock_s3() -> Result<(String, Arc<Mutex<MockS3State>>), Box<dyn std::error::Error>>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(MockS3State::default()));
        let server_state = Arc::clone(&state);

        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&server_state);
                tokio::spawn(serve_mock_connection(socket, st));
            }
        });

        Ok((format!("http://{addr}"), state))
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "integration test uses ? for setup and assertions for roundtrip verification"
    )]
    async fn s3_blob_store_full_roundtrip_and_presigned_download(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (endpoint, state) = spawn_mock_s3().await?;
        let store = S3BlobStore::new(S3StoreConfig {
            bucket: "xplanner-test".to_string(),
            region: "ap-northeast-2".to_string(),
            endpoint,
            prefix: "attachments".to_string(),
            force_path_style: true,
            access_key_id: Some("AKIA_TEST_KEY".to_string()),
            secret_access_key: Some("SECRET_TEST_KEY".to_string()),
            ..S3StoreConfig::default()
        })?;

        let payload = b"hello s3 sigv4 roundtrip payload";
        let store_clone = store.clone();
        let stored = tokio::task::spawn_blocking(move || {
            store_clone.put("01JFA120PLAN00000000000001", payload)
        })
        .await??;

        assert_eq!(stored.provider, StorageProvider::S3);
        assert_eq!(stored.bucket.as_deref(), Some("xplanner-test"));
        assert_eq!(stored.byte_size, payload.len() as u64);
        assert_eq!(stored.sha256, sha256_hex(payload));

        {
            let guard = state.lock().map_err(|_| "mock state mutex poisoned")?;
            let auth = guard
                .last_headers
                .get("authorization")
                .cloned()
                .unwrap_or_default();
            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/"));
            assert!(auth.contains("/ap-northeast-2/s3/aws4_request"));
            assert_eq!(
                guard
                    .last_headers
                    .get("x-amz-content-sha256")
                    .map(String::as_str),
                Some(stored.sha256.as_str())
            );
        }

        let key = StorageKey::parse(&stored.storage_key)?;
        let (s2, k2) = (store.clone(), key.clone());
        assert!(tokio::task::spawn_blocking(move || s2.exists(&k2)).await??);

        let (s3, k3) = (store.clone(), key.clone());
        let downloaded = tokio::task::spawn_blocking(move || s3.get(&k3)).await??;
        assert_eq!(downloaded, payload);

        let presigned = store.presigned_get_url(&key, Some(120))?;
        assert!(presigned.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        let via_presigned = tokio::task::spawn_blocking(move || {
            let mut resp = ureq::get(&presigned).call()?;
            resp.body_mut().read_to_vec()
        })
        .await??;
        assert_eq!(via_presigned, payload);

        let (s_del, k_del) = (store.clone(), key.clone());
        assert!(tokio::task::spawn_blocking(move || s_del.delete(&k_del)).await??);
        let (s_del2, k_del2) = (store.clone(), key.clone());
        assert!(!tokio::task::spawn_blocking(move || s_del2.delete(&k_del2)).await??);
        let (s_ex, k_ex) = (store.clone(), key.clone());
        assert!(!tokio::task::spawn_blocking(move || s_ex.exists(&k_ex)).await??);
        let get_after = tokio::task::spawn_blocking(move || store.get(&key)).await?;
        assert!(matches!(get_after, Err(BlobError::NotFound(_))));
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "integration test verifies 503 errors are never swallowed"
    )]
    async fn s3_blob_store_propagates_503_errors_without_swallowing(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (endpoint, state) = spawn_mock_s3().await?;
        {
            let mut guard = state.lock().map_err(|_| "mock state mutex poisoned")?;
            guard.force_status = Some(503);
        }

        let store = S3BlobStore::new(S3StoreConfig {
            bucket: "xplanner-test".to_string(),
            region: "ap-northeast-2".to_string(),
            endpoint,
            prefix: "attachments".to_string(),
            force_path_style: true,
            access_key_id: Some("AKIA_TEST_KEY".to_string()),
            secret_access_key: Some("SECRET_TEST_KEY".to_string()),
            ..S3StoreConfig::default()
        })?;
        let key =
            StorageKey::parse("attachments/plan1/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d")?;

        let s_put = store.clone();
        let put_503 = tokio::task::spawn_blocking(move || s_put.put("plan1", b"abc")).await?;
        assert!(matches!(
            put_503,
            Err(BlobError::HttpStatus { status: 503, .. })
        ));

        let (s_get, k_get) = (store.clone(), key.clone());
        let get_503 = tokio::task::spawn_blocking(move || s_get.get(&k_get)).await?;
        assert!(matches!(
            get_503,
            Err(BlobError::HttpStatus { status: 503, .. })
        ));

        let (s_head, k_head) = (store.clone(), key.clone());
        let head_503 = tokio::task::spawn_blocking(move || s_head.exists(&k_head)).await?;
        assert!(matches!(
            head_503,
            Err(BlobError::HttpStatus { status: 503, .. })
        ));

        let del_503 = tokio::task::spawn_blocking(move || store.delete(&key)).await?;
        assert!(matches!(
            del_503,
            Err(BlobError::HttpStatus { status: 503, .. })
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert_eq! for URL verification"
    )]
    fn resolves_virtual_hosted_and_path_style_urls_correctly() -> Result<(), BlobError> {
        let key =
            StorageKey::parse("attachments/plan1/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d")?;

        let aws_vhost = S3BlobStore::new(S3StoreConfig {
            bucket: "my-bucket".to_string(),
            region: "ap-northeast-2".to_string(),
            endpoint: String::new(),
            force_path_style: false,
            ..S3StoreConfig::default()
        })?;
        let t1 = aws_vhost.resolve_target(&key)?;
        assert_eq!(
            t1.url,
            "https://my-bucket.s3.ap-northeast-2.amazonaws.com/attachments/plan1/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d"
        );

        let minio_path = S3BlobStore::new(S3StoreConfig {
            bucket: "my-bucket".to_string(),
            region: "us-east-1".to_string(),
            endpoint: "http://127.0.0.1:9000".to_string(),
            force_path_style: true,
            ..S3StoreConfig::default()
        })?;
        let t2 = minio_path.resolve_target(&key)?;
        assert_eq!(
            t2.url,
            "http://127.0.0.1:9000/my-bucket/attachments/plan1/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d"
        );

        let r2_vhost = S3BlobStore::new(S3StoreConfig {
            bucket: "my-bucket".to_string(),
            region: "auto".to_string(),
            endpoint: "https://acct.r2.cloudflarestorage.com".to_string(),
            force_path_style: false,
            ..S3StoreConfig::default()
        })?;
        let t3 = r2_vhost.resolve_target(&key)?;
        assert_eq!(
            t3.url,
            "https://my-bucket.acct.r2.cloudflarestorage.com/attachments/plan1/2026/12/019b2a10-7c42-7f1a-8b3d-9e4f5a6b7c8d"
        );
        Ok(())
    }
}
