//! 순수 Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) 서명 엔진.
//!
//! AWS S3, `MinIO`, Cloudflare R2 등 S3 호환 API 요청 서명과 Presigned GET URL 생성을 담당한다.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::BlobError;

type HmacSha256 = Hmac<Sha256>;

/// 빈 페이로드의 SHA-256 16진수 해시.
pub(crate) const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SERVICE_S3: &str = "s3";
const TERMINATOR: &str = "aws4_request";

/// `SigV4` 서명에 필요한 자격증명.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// `SigV4` 서명 결과 헤더 집합.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub payload_sha256: String,
    pub signed_header_names: String,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
}

/// 요청 서명 입력 파라미터.
#[derive(Debug)]
pub(crate) struct SignRequestInput<'a> {
    pub method: &'a str,
    pub canonical_uri_path: &'a str,
    pub query_params: &'a [(String, String)],
    pub host: &'a str,
    pub region: &'a str,
    pub timestamp: DateTime<Utc>,
    pub payload_sha256: &'a str,
    pub extra_headers: &'a [(&'a str, &'a str)],
}

/// 바이트 슬라이스의 소문자 SHA-256 16진수 문자열을 계산한다.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// AWS `SigV4` 규칙에 따라 문자열을 퍼센트 인코딩한다.
///
/// `encode_slash`가 `false`이면 경로 구분자 `/`는 그대로 유지한다.
pub(crate) fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if is_unreserved {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// 정규화된 URI 경로를 생성한다(항상 `/`로 시작).
pub(crate) fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let normalized = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    aws_uri_encode(&normalized, false)
}

/// 정규화된 쿼리 문자열을 생성한다(키·값 순 사전식 정렬 + RFC 3986 인코딩).
pub(crate) fn canonical_query_string(params: &[(String, String)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// 공백 정규화(선후행 공백 제거 + 연속 공백 1칸 축소).
fn normalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, BlobError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| BlobError::InvalidS3Config(format!("HMAC 키 초기화 실패: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// AWS `SigV4` 서명 키(`kSigning`)를 유도한다.
pub(crate) fn derive_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
) -> Result<Vec<u8>, BlobError> {
    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, SERVICE_S3.as_bytes())?;
    hmac_sha256(&k_service, TERMINATOR.as_bytes())
}

/// S3 요청에 대한 AWS `SigV4` 헤더(`Authorization`, `x-amz-date`, `x-amz-content-sha256`)를 생성한다.
pub(crate) fn sign_request(
    input: &SignRequestInput<'_>,
    creds: &S3Credentials,
) -> Result<SignedHeaders, BlobError> {
    let amz_date = input.timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = input.timestamp.format("%Y%m%d").to_string();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".to_string(), normalize_header_value(input.host));
    headers.insert(
        "x-amz-content-sha256".to_string(),
        input.payload_sha256.to_string(),
    );
    headers.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
        headers.insert(
            "x-amz-security-token".to_string(),
            normalize_header_value(token),
        );
    }
    for (name, value) in input.extra_headers {
        headers.insert(name.to_ascii_lowercase(), normalize_header_value(value));
    }

    let mut canonical_headers = String::new();
    let mut signed_header_list = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        let _ = writeln!(canonical_headers, "{k}:{v}");
        signed_header_list.push(k.as_str());
    }
    let signed_header_names = signed_header_list.join(";");

    let uri = canonical_uri(input.canonical_uri_path);
    let query = canonical_query_string(input.query_params);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method, uri, query, canonical_headers, signed_header_names, input.payload_sha256
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{}/{SERVICE_S3}/{TERMINATOR}", input.region);

    let string_to_sign =
        format!("{ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_signing_key(&creds.secret_access_key, &date_stamp, input.region)?;
    let signature_bytes = hmac_sha256(&signing_key, string_to_sign.as_bytes())?;
    let signature = hex::encode(signature_bytes);

    let authorization = format!(
        "{ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_header_names}, Signature={signature}",
        creds.access_key_id
    );

    Ok(SignedHeaders {
        authorization,
        amz_date,
        payload_sha256: input.payload_sha256.to_string(),
        signed_header_names,
        canonical_request,
        string_to_sign,
        signature,
    })
}

/// S3 객체 다운로드용 `SigV4` Presigned GET URL을 생성한다.
pub(crate) fn presign_get_url(
    scheme: &str,
    host: &str,
    canonical_uri_path: &str,
    region: &str,
    timestamp: DateTime<Utc>,
    expires_secs: u64,
    creds: &S3Credentials,
) -> Result<String, BlobError> {
    if expires_secs == 0 || expires_secs > 604_800 {
        return Err(BlobError::InvalidS3Config(
            "presigned_download_ttl_secs는 1~604800초 범위여야 합니다".to_string(),
        ));
    }

    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{region}/{SERVICE_S3}/{TERMINATOR}");
    let credential = format!("{}/{credential_scope}", creds.access_key_id);

    let mut query_params = vec![
        ("X-Amz-Algorithm".to_string(), ALGORITHM.to_string()),
        ("X-Amz-Credential".to_string(), credential),
        ("X-Amz-Date".to_string(), amz_date.clone()),
        ("X-Amz-Expires".to_string(), expires_secs.to_string()),
        ("X-Amz-SignedHeaders".to_string(), "host".to_string()),
    ];
    if let Some(token) = creds.session_token.as_deref().filter(|t| !t.is_empty()) {
        query_params.push(("X-Amz-Security-Token".to_string(), token.to_string()));
    }

    let uri = canonical_uri(canonical_uri_path);
    let canonical_query = canonical_query_string(&query_params);
    let canonical_headers = format!("host:{}\n", normalize_header_value(host));

    let canonical_request =
        format!("GET\n{uri}\n{canonical_query}\n{canonical_headers}\nhost\n{UNSIGNED_PAYLOAD}");
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let string_to_sign =
        format!("{ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_signing_key(&creds.secret_access_key, &date_stamp, region)?;
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    Ok(format!(
        "{scheme}://{host}{uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    /// AWS 공식 S3 `SigV4` 문서 Example: GET Object 테스트 벡터 검증.
    /// 출처: AWS S3 API Reference — "Signature Calculations for the Authorization Header:
    /// Transferring Payload in a Single Chunk (AWS Signature Version 4)"
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert_eq! for vector verification"
    )]
    fn matches_aws_official_s3_get_object_sigv4_vector() -> Result<(), BlobError> {
        let creds = S3Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
        };
        let ts = Utc
            .with_ymd_and_hms(2013, 5, 24, 0, 0, 0)
            .single()
            .ok_or_else(|| BlobError::InvalidS3Config("invalid test timestamp".to_string()))?;

        let signed = sign_request(
            &SignRequestInput {
                method: "GET",
                canonical_uri_path: "/test.txt",
                query_params: &[],
                host: "examplebucket.s3.amazonaws.com",
                region: "us-east-1",
                timestamp: ts,
                payload_sha256: EMPTY_PAYLOAD_SHA256,
                extra_headers: &[("Range", "bytes=0-9")],
            },
            &creds,
        )?;

        let expected_canonical = concat!(
            "GET\n",
            "/test.txt\n",
            "\n",
            "host:examplebucket.s3.amazonaws.com\n",
            "range:bytes=0-9\n",
            "x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
            "x-amz-date:20130524T000000Z\n",
            "\n",
            "host;range;x-amz-content-sha256;x-amz-date\n",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(signed.canonical_request, expected_canonical);

        let expected_sts = concat!(
            "AWS4-HMAC-SHA256\n",
            "20130524T000000Z\n",
            "20130524/us-east-1/s3/aws4_request\n",
            "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
        assert_eq!(signed.string_to_sign, expected_sts);
        assert_eq!(
            signed.signature,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        Ok(())
    }

    /// AWS 공식 S3 `SigV4` 문서 Example: PUT Object 테스트 벡터 검증.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert_eq! for vector verification"
    )]
    fn matches_aws_official_s3_put_object_sigv4_vector() -> Result<(), BlobError> {
        let creds = S3Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
        };
        let ts = Utc
            .with_ymd_and_hms(2013, 5, 24, 0, 0, 0)
            .single()
            .ok_or_else(|| BlobError::InvalidS3Config("invalid test timestamp".to_string()))?;

        let payload_hash = sha256_hex(b"Welcome to Amazon S3.");
        assert_eq!(
            payload_hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );

        let signed = sign_request(
            &SignRequestInput {
                method: "PUT",
                canonical_uri_path: "/test$file.text",
                query_params: &[],
                host: "examplebucket.s3.amazonaws.com",
                region: "us-east-1",
                timestamp: ts,
                payload_sha256: &payload_hash,
                extra_headers: &[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
            },
            &creds,
        )?;

        assert_eq!(
            signed.signature,
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );
        Ok(())
    }

    /// AWS 공식 S3 `SigV4` Presigned GET URL 테스트 벡터 검증.
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert_eq! for vector verification"
    )]
    fn matches_aws_official_s3_presigned_url_vector() -> Result<(), BlobError> {
        let creds = S3Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
        };
        let ts = Utc
            .with_ymd_and_hms(2013, 5, 24, 0, 0, 0)
            .single()
            .ok_or_else(|| BlobError::InvalidS3Config("invalid test timestamp".to_string()))?;

        let url = presign_get_url(
            "https",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            "us-east-1",
            ts,
            86_400,
            &creds,
        )?;

        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
        Ok(())
    }

    #[test]
    fn debug_redacts_secret_credentials() {
        let creds = S3Credentials {
            access_key_id: "AKIA_PUBLIC".to_string(),
            secret_access_key: "SUPER_SECRET_KEY".to_string(),
            session_token: Some("SUPER_SECRET_TOKEN".to_string()),
        };
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("AKIA_PUBLIC"));
        assert!(!rendered.contains("SUPER_SECRET_KEY"));
        assert!(!rendered.contains("SUPER_SECRET_TOKEN"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
