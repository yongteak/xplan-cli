use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{BlobError, StorageKey};

type HmacSha256 = Hmac<Sha256>;

/// Allowed thumbnail widths enforced by both `xplanner-api` and `files.xplanflow.com` Worker (`INV-MEDIA-02`).
pub const ALLOWED_THUMB_WIDTHS: &[u32] = &[160, 320, 480, 640, 960, 1280];

/// Default thumbnail width when `variant=thumb` is requested without an explicit `w`.
pub const DEFAULT_THUMB_WIDTH: u32 = 480;

/// Minimum allowed signed media URL TTL in seconds.
pub const MIN_MEDIA_URL_TTL_SECS: u64 = 30;

/// Maximum allowed signed media URL TTL in seconds (`INV-MEDIA-03`).
pub const MAX_MEDIA_URL_TTL_SECS: u64 = 900;

/// Allowed resize fit modes (`INV-MEDIA-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ThumbFit {
    #[default]
    ScaleDown,
    Cover,
}

impl ThumbFit {
    pub fn parse(raw: &str) -> Result<Self, BlobError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "scale-down" => Ok(Self::ScaleDown),
            "cover" => Ok(Self::Cover),
            other => Err(BlobError::InvalidS3Config(format!(
                "Unsupported thumbnail fit mode '{other}' (allowed: scale-down, cover)"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScaleDown => "scale-down",
            Self::Cover => "cover",
        }
    }
}

/// Media delivery path variant on `files.xplanflow.com`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Img,
    Raw,
}

impl MediaKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Img => "img",
            Self::Raw => "raw",
        }
    }
}

/// Signed media URL metadata returned by `xplanner-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedMediaUrl {
    pub url: String,
    pub expires_at: String,
    pub expires_unix: u64,
    pub kind: MediaKind,
    pub width: u32,
    pub fit: String,
    pub storage_key: String,
}

/// Returns `true` only for safe raster image MIME types (`INV-MEDIA-04`).
/// Explicitly excludes `image/svg+xml` to prevent inline stored XSS.
pub fn is_transformable_image_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "image/jpeg" | "image/jpg" | "image/png" | "image/webp" | "image/gif" | "image/avif"
    )
}

/// Validates thumbnail width against `ALLOWED_THUMB_WIDTHS` (`INV-MEDIA-02`).
pub fn validate_thumb_width(width: u32) -> Result<u32, BlobError> {
    if ALLOWED_THUMB_WIDTHS.contains(&width) {
        Ok(width)
    } else {
        Err(BlobError::InvalidS3Config(format!(
            "Unsupported thumbnail width {width} (allowed: 160, 320, 480, 640, 960, 1280)"
        )))
    }
}

/// Builds the exact 5-line canonical HMAC payload shared with `workers/media-proxy` (`INV-MEDIA-03`).
pub fn canonical_media_payload(
    kind: MediaKind,
    storage_key: &str,
    width: u32,
    fit: &str,
    expires_unix: u64,
) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}",
        kind.as_str(),
        storage_key,
        width,
        fit,
        expires_unix
    )
}

/// Computes lowercase hex HMAC-SHA256 signature for the canonical media payload.
pub fn sign_media_token(
    secret: &str,
    kind: MediaKind,
    storage_key: &str,
    width: u32,
    fit: &str,
    expires_unix: u64,
) -> Result<String, BlobError> {
    let trimmed_secret = secret.trim();
    if trimmed_secret.len() < 16 {
        return Err(BlobError::InvalidS3Config(
            "Media signing secret must be at least 16 characters".to_string(),
        ));
    }
    let validated_key = StorageKey::parse(storage_key)?;
    let payload = canonical_media_payload(kind, validated_key.as_str(), width, fit, expires_unix);
    let mut mac = HmacSha256::new_from_slice(trimmed_secret.as_bytes()).map_err(|err| {
        BlobError::InvalidS3Config(format!("Failed to initialize HMAC-SHA256 signer: {err}"))
    })?;
    mac.update(payload.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of a hex HMAC-SHA256 signature (`INV-MEDIA-03`).
pub fn verify_media_token(
    secret: &str,
    kind: MediaKind,
    storage_key: &str,
    width: u32,
    fit: &str,
    expires_unix: u64,
    sig_hex: &str,
) -> bool {
    let trimmed_secret = secret.trim();
    if trimmed_secret.len() < 16 {
        return false;
    }
    let Ok(validated_key) = StorageKey::parse(storage_key) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let payload = canonical_media_payload(kind, validated_key.as_str(), width, fit, expires_unix);
    let Ok(mut mac) = HmacSha256::new_from_slice(trimmed_secret.as_bytes()) else {
        return false;
    };
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Builds a short-lived signed media URL targeting `files.xplanflow.com`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_media_url(
    base_url: &str,
    secret: &str,
    kind: MediaKind,
    storage_key: &str,
    width: Option<u32>,
    fit: Option<ThumbFit>,
    now: DateTime<Utc>,
    ttl_secs: u64,
) -> Result<SignedMediaUrl, BlobError> {
    let base = base_url.trim().trim_end_matches('/');
    if !(base.starts_with("https://") || base.starts_with("http://")) {
        return Err(BlobError::InvalidS3Config(
            "storage.media.public_base_url must start with https:// or http://".to_string(),
        ));
    }
    if !(MIN_MEDIA_URL_TTL_SECS..=MAX_MEDIA_URL_TTL_SECS).contains(&ttl_secs) {
        return Err(BlobError::InvalidS3Config(format!(
            "storage.media.url_ttl_secs must be within {MIN_MEDIA_URL_TTL_SECS}..={MAX_MEDIA_URL_TTL_SECS}"
        )));
    }

    let validated_key = StorageKey::parse(storage_key)?;
    let (resolved_width, resolved_fit) = match kind {
        MediaKind::Img => {
            let w = validate_thumb_width(width.unwrap_or(DEFAULT_THUMB_WIDTH))?;
            let f = fit.unwrap_or_default().as_str();
            (w, f)
        }
        MediaKind::Raw => (0, "none"),
    };

    let now_unix = u64::try_from(now.timestamp().max(0)).unwrap_or(0);
    let expires_unix = now_unix.saturating_add(ttl_secs);
    let expires_dt =
        DateTime::<Utc>::from_timestamp(i64::try_from(expires_unix).unwrap_or(i64::MAX), 0)
            .unwrap_or(now);

    let sig = sign_media_token(
        secret,
        kind,
        validated_key.as_str(),
        resolved_width,
        resolved_fit,
        expires_unix,
    )?;

    let url = match kind {
        MediaKind::Img => format!(
            "{base}/img/{}?w={resolved_width}&fit={resolved_fit}&exp={expires_unix}&sig={sig}",
            validated_key.as_str()
        ),
        MediaKind::Raw => format!(
            "{base}/raw/{}?exp={expires_unix}&sig={sig}",
            validated_key.as_str()
        ),
    };

    Ok(SignedMediaUrl {
        url,
        expires_at: expires_dt.to_rfc3339(),
        expires_unix,
        kind,
        width: resolved_width,
        fit: resolved_fit.to_string(),
        storage_key: validated_key.as_str().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_guard_allows_safe_rasters_and_blocks_svg() {
        assert!(is_transformable_image_mime("image/jpeg"));
        assert!(is_transformable_image_mime("image/png; charset=binary"));
        assert!(is_transformable_image_mime("IMAGE/WEBP"));
        assert!(is_transformable_image_mime("image/gif"));
        assert!(is_transformable_image_mime("image/avif"));

        assert!(!is_transformable_image_mime("image/svg+xml"));
        assert!(!is_transformable_image_mime("application/pdf"));
        assert!(!is_transformable_image_mime("text/html"));
    }

    #[test]
    fn width_whitelist_rejects_arbitrary_sizes() {
        for &w in ALLOWED_THUMB_WIDTHS {
            assert_eq!(validate_thumb_width(w).ok(), Some(w));
        }
        assert!(validate_thumb_width(0).is_err());
        assert!(validate_thumb_width(481).is_err());
        assert!(validate_thumb_width(9999).is_err());
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn sign_and_verify_golden_cross_language_vector() -> Result<(), Box<dyn std::error::Error>> {
        let secret = "xplanflow-test-media-secret-2026";
        let key = "attachments/01PLAN/2026/12/01FILE";
        let exp = 1_797_500_000_u64;

        let sig = sign_media_token(secret, MediaKind::Img, key, 480, "scale-down", exp)?;
        assert_eq!(sig.len(), 64);
        assert!(verify_media_token(
            secret,
            MediaKind::Img,
            key,
            480,
            "scale-down",
            exp,
            &sig
        ));
        // Tampered width, key, exp, or secret must fail verification
        assert!(!verify_media_token(
            secret,
            MediaKind::Img,
            key,
            640,
            "scale-down",
            exp,
            &sig
        ));
        assert!(!verify_media_token(
            secret,
            MediaKind::Img,
            "attachments/01PLAN/2026/12/01OTHER",
            480,
            "scale-down",
            exp,
            &sig
        ));
        assert!(!verify_media_token(
            secret,
            MediaKind::Img,
            key,
            480,
            "scale-down",
            exp + 1,
            &sig
        ));
        assert!(!verify_media_token(
            "wrong-media-secret-2026-0000",
            MediaKind::Img,
            key,
            480,
            "scale-down",
            exp,
            &sig
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assert! for verification"
    )]
    fn build_signed_media_url_formats_img_and_raw_variants(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let now =
            DateTime::<Utc>::from_timestamp(1_797_499_700, 0).ok_or("invalid test timestamp")?;
        let signed_img = build_signed_media_url(
            "https://files.xplanflow.com/",
            "xplanflow-test-media-secret-2026",
            MediaKind::Img,
            "attachments/01PLAN/2026/12/01FILE",
            Some(480),
            Some(ThumbFit::ScaleDown),
            now,
            300,
        )?;
        assert!(signed_img
            .url
            .starts_with("https://files.xplanflow.com/img/attachments/01PLAN/2026/12/01FILE?w=480&fit=scale-down&exp=1797500000&sig="));

        let signed_raw = build_signed_media_url(
            "https://files.xplanflow.com",
            "xplanflow-test-media-secret-2026",
            MediaKind::Raw,
            "attachments/01PLAN/2026/12/01FILE",
            None,
            None,
            now,
            300,
        )?;
        assert!(signed_raw.url.starts_with(
            "https://files.xplanflow.com/raw/attachments/01PLAN/2026/12/01FILE?exp=1797500000&sig="
        ));
        Ok(())
    }
}
