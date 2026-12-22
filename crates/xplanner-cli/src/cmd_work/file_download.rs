//! Attachment download flags, thumbnail query builder, and safe filename/path guards (`BL-CLI-015`, `BL-CLI-032`).

use std::path::{Component, Path, PathBuf};

use clap::ValueEnum;

use crate::protocol::CliError;

/// Download variant for `xplan doc file download` (`original` | `thumb`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DownloadVariant {
    Original,
    Thumb,
}

impl DownloadVariant {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Thumb => "thumb",
        }
    }
}

/// Allowed thumbnail widths in pixels (matches server `BL-CLI-028` / `BL-CLI-030` whitelist).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ThumbWidth {
    #[value(name = "160")]
    W160,
    #[value(name = "320")]
    W320,
    #[value(name = "480")]
    W480,
    #[value(name = "640")]
    W640,
    #[value(name = "960")]
    W960,
    #[value(name = "1280")]
    W1280,
}

impl ThumbWidth {
    pub(crate) const fn as_u32(self) -> u32 {
        match self {
            Self::W160 => 160,
            Self::W320 => 320,
            Self::W480 => 480,
            Self::W640 => 640,
            Self::W960 => 960,
            Self::W1280 => 1280,
        }
    }
}

/// Thumbnail resize fit mode (`scale-down` | `cover`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ThumbFitMode {
    #[value(name = "scale-down")]
    ScaleDown,
    #[value(name = "cover")]
    Cover,
}

impl ThumbFitMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ScaleDown => "scale-down",
            Self::Cover => "cover",
        }
    }
}

/// Download delivery mode (`stream` | `redirect` | `json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DownloadMode {
    Stream,
    Redirect,
    Json,
}

impl DownloadMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Redirect => "redirect",
            Self::Json => "json",
        }
    }
}

/// Builds the `/attachments/{id}/download` request path with optional thumbnail/delivery query parameters.
pub(crate) fn build_download_path(
    encoded_plan: &str,
    encoded_id: &str,
    variant: Option<DownloadVariant>,
    width: Option<ThumbWidth>,
    fit: Option<ThumbFitMode>,
    mode: Option<DownloadMode>,
) -> String {
    let base = format!("/api/v2/plans/{encoded_plan}/attachments/{encoded_id}/download");
    let mut params: Vec<String> = Vec::new();
    if let Some(v) = variant {
        params.push(format!("variant={}", v.as_str()));
    }
    if let Some(w) = width {
        params.push(format!("w={}", w.as_u32()));
    }
    if let Some(f) = fit {
        params.push(format!("fit={}", f.as_str()));
    }
    if let Some(m) = mode {
        params.push(format!("mode={}", m.as_str()));
    }
    if params.is_empty() {
        base
    } else {
        format!("{base}?{}", params.join("&"))
    }
}

/// Computes a safe fallback filename when `Content-Disposition` omits a filename (e.g., `inline` thumbnails).
pub(crate) fn build_fallback_download_name(
    id: &str,
    variant: Option<DownloadVariant>,
    width: Option<ThumbWidth>,
    content_type: Option<&str>,
) -> String {
    if variant == Some(DownloadVariant::Thumb) {
        let stem = sanitize_id_stem(id);
        let ext = extension_from_content_type(content_type);
        match width {
            Some(w) => format!("{stem}_thumb_{}.{ext}", w.as_u32()),
            None => format!("{stem}_thumb.{ext}"),
        }
    } else {
        fallback_filename_from_id(id)
    }
}

fn extension_from_content_type(content_type: Option<&str>) -> &'static str {
    let mime = content_type
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase());
    match mime.as_deref() {
        Some("image/webp") => "webp",
        Some("image/png") => "png",
        Some("image/jpeg") => "jpg",
        Some("image/gif") => "gif",
        _ => "bin",
    }
}

fn sanitize_id_stem(id: &str) -> String {
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = safe.trim_matches('_');
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.to_string()
    }
}

fn fallback_filename_from_id(id: &str) -> String {
    format!("{}.bin", sanitize_id_stem(id))
}

/// Extract the original filename from a `Content-Disposition` header (preferring `filename*` over `filename`).
pub(crate) fn parse_content_disposition_filename(header: &str) -> Option<String> {
    let mut plain_name: Option<String> = None;
    let mut ext_name: Option<String> = None;

    for part in header.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if key == "filename*" {
            let unquoted = val.trim_matches('"');
            let encoded = unquoted.split_once("''").map_or(unquoted, |(_, rest)| rest);
            if let Some(decoded) = percent_decode_utf8(encoded) {
                if !decoded.trim().is_empty() {
                    ext_name = Some(decoded);
                }
            }
        } else if key == "filename" {
            let unquoted = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                &val[1..val.len() - 1]
            } else {
                val
            };
            if !unquoted.trim().is_empty() {
                plain_name = Some(unquoted.to_string());
            }
        }
    }

    ext_name.or(plain_name)
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Validate and sanitize a server-supplied download filename, blocking path traversal (`../`, absolute paths, backslashes, NUL bytes, etc.).
pub(crate) fn sanitize_download_filename(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::validation_failed(
            "Download filename must not be empty",
        ));
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(CliError::validation_failed(
            "Download filename contains disallowed control characters",
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed == "." || trimmed == ".." {
        return Err(CliError::validation_failed(format!(
            "Unsafe download filename blocked (path traversal): '{trimmed}'"
        )));
    }
    if trimmed.contains("..") {
        return Err(CliError::validation_failed(format!(
            "Unsafe download filename blocked (parent directory reference): '{trimmed}'"
        )));
    }
    let raw_bytes = trimmed.as_bytes();
    if raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':' {
        return Err(CliError::validation_failed(format!(
            "Unsafe download filename blocked (drive prefix): '{trimmed}'"
        )));
    }

    let sanitized: String = trimmed
        .chars()
        .map(|ch| {
            if matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let final_name = sanitized.trim().trim_end_matches('.');
    if final_name.is_empty() || final_name == "." || final_name == ".." {
        return Err(CliError::validation_failed(format!(
            "Unable to produce a valid download filename from: '{trimmed}'"
        )));
    }

    let mut comps = Path::new(final_name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(final_name.to_string()),
        _ => Err(CliError::validation_failed(format!(
            "Download filename violates single-filename rule: '{trimmed}'"
        ))),
    }
}

/// Resolve a safe output path from `--out` and `Content-Disposition`.
#[allow(dead_code)]
pub(crate) fn resolve_download_target_path(
    out: Option<&Path>,
    content_disposition: Option<&str>,
    attachment_id: &str,
    base_dir: &Path,
) -> Result<(PathBuf, String), CliError> {
    let fallback = fallback_filename_from_id(attachment_id);
    resolve_download_target_path_with_fallback(out, content_disposition, &fallback, base_dir)
}

/// Resolve a safe output path from `--out`, `Content-Disposition`, and a precomputed fallback filename.
pub(crate) fn resolve_download_target_path_with_fallback(
    out: Option<&Path>,
    content_disposition: Option<&str>,
    fallback_name: &str,
    base_dir: &Path,
) -> Result<(PathBuf, String), CliError> {
    let resolve_safe_name = || -> Result<String, CliError> {
        if let Some(cd) = content_disposition {
            if let Some(raw_name) = parse_content_disposition_filename(cd) {
                return sanitize_download_filename(&raw_name);
            }
        }
        Ok(fallback_name.to_string())
    };

    match out {
        None => {
            let safe_name = resolve_safe_name()?;
            Ok((base_dir.join(&safe_name), safe_name))
        }
        Some(out_path) => {
            let is_dir_hint = out_path.is_dir()
                || out_path
                    .to_str()
                    .is_some_and(|s| s.ends_with('/') || s.ends_with('\\'));
            if is_dir_hint {
                if !out_path.is_dir() {
                    return Err(CliError::validation_failed(format!(
                        "Output directory does not exist: {}",
                        out_path.display()
                    )));
                }
                let safe_name = resolve_safe_name()?;
                Ok((out_path.join(&safe_name), safe_name))
            } else {
                let name = out_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CliError::validation_failed(format!(
                            "Invalid output file path: {}",
                            out_path.display()
                        ))
                    })?
                    .to_string();
                Ok((out_path.to_path_buf(), name))
            }
        }
    }
}
