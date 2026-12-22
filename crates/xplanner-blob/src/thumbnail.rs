//! Pure-Rust local thumbnail resizing and atomic disk cache (`BL-CLI-030`).
//!
//! Used by local and self-hosted servers when `[storage.media]` (Cloudflare Worker +
//! Image Transformations) is not configured. Reuses the exact same width whitelist
//! (`ALLOWED_THUMB_WIDTHS`), fit modes (`ThumbFit`), and safe raster MIME guard
//! (`is_transformable_image_mime`) as the Cloudflare edge worker.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use fast_image_resize::images::{Image, ImageRef};
use fast_image_resize::{FilterType, PixelType, ResizeAlg, ResizeOptions, Resizer};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, ImageReader, Limits, RgbaImage};
use uuid::Uuid;

use crate::{
    is_transformable_image_mime, validate_thumb_width, BlobError, ThumbFit, DEFAULT_THUMB_WIDTH,
};

/// Upper bound on decoded image pixel buffer allocation (64 MiB decompression-bomb guard).
pub const MAX_THUMB_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum accepted source image width or height in pixels.
pub const MAX_THUMB_SOURCE_DIMENSION: u32 = 16_384;

/// Default JPEG output quality for opaque thumbnails (matches Cloudflare Worker `quality: 80`).
pub const DEFAULT_THUMB_JPEG_QUALITY: u8 = 80;

/// Validated thumbnail request specification shared across cache lookup and rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThumbSpec {
    pub width: u32,
    pub fit: ThumbFit,
}

impl ThumbSpec {
    /// Validates `width` against `ALLOWED_THUMB_WIDTHS` (defaulting to `480`) and resolves `fit`.
    ///
    /// # Errors
    /// Returns [`BlobError::InvalidS3Config`] when `width` is outside `ALLOWED_THUMB_WIDTHS`.
    pub fn new(width: Option<u32>, fit: Option<ThumbFit>) -> Result<Self, BlobError> {
        let resolved_width = validate_thumb_width(width.unwrap_or(DEFAULT_THUMB_WIDTH))?;
        Ok(Self {
            width: resolved_width,
            fit: fit.unwrap_or_default(),
        })
    }

    /// Computes a deterministic strong HTTP `ETag` for `(sha256, width, fit)`.
    #[must_use]
    pub fn etag(self, sha256: &str) -> String {
        let clean: String = sha256
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(16)
            .collect();
        let prefix = if clean.is_empty() { "unknown" } else { &clean };
        format!("\"thumb-{prefix}-{}-{}\"", self.width, self.fit.as_str())
    }

    fn cache_stem(self, clean_hash: &str) -> String {
        format!("{clean_hash}_{}_{}", self.width, self.fit.as_str())
    }
}

/// Origin of a served local thumbnail (`CacheHit` vs freshly `Generated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThumbSource {
    CacheHit,
    Generated,
}

impl ThumbSource {
    /// Short lowercase token emitted in `X-XPlanFlow-Transform`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CacheHit => "hit",
            Self::Generated => "gen",
        }
    }
}

/// Pure in-memory output of [`render_thumbnail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedThumbnail {
    pub bytes: Vec<u8>,
    pub mime_type: &'static str,
    pub extension: &'static str,
    pub width: u32,
    pub height: u32,
}

/// Cached or freshly rendered thumbnail ready to stream over HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedThumbnail {
    pub bytes: Vec<u8>,
    pub mime_type: &'static str,
    pub width: u32,
    pub height: u32,
    pub etag: String,
    pub source: ThumbSource,
}

/// Resizes a safe raster image in memory using `image` + SIMD `fast_image_resize`.
///
/// - Rejects non-raster / SVG inputs before decoding (`INV-MEDIA-04`).
/// - Enforces [`MAX_THUMB_DECODE_ALLOC_BYTES`] and [`MAX_THUMB_SOURCE_DIMENSION`].
/// - Preserves aspect ratio without upscaling for [`ThumbFit::ScaleDown`], and center-crops
///   a square box without upscaling for [`ThumbFit::Cover`].
/// - Encodes transparent images as PNG (`image/png`) and opaque images as JPEG q80 (`image/jpeg`).
///
/// # Errors
/// Returns [`BlobError::Thumbnail`] when MIME is disallowed, decoding fails, limits are exceeded,
/// or resizing/encoding fails.
pub fn render_thumbnail(
    source_bytes: &[u8],
    source_mime: &str,
    spec: ThumbSpec,
) -> Result<RenderedThumbnail, BlobError> {
    if !is_transformable_image_mime(source_mime) {
        return Err(BlobError::Thumbnail(format!(
            "Dynamic thumbnails are only supported for safe raster images (mime={source_mime})"
        )));
    }
    if source_bytes.is_empty() {
        return Err(BlobError::Thumbnail(
            "Source image payload is empty".to_string(),
        ));
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_THUMB_SOURCE_DIMENSION);
    limits.max_image_height = Some(MAX_THUMB_SOURCE_DIMENSION);
    limits.max_alloc = Some(MAX_THUMB_DECODE_ALLOC_BYTES);

    let mut reader = ImageReader::new(Cursor::new(source_bytes))
        .with_guessed_format()
        .map_err(|err| BlobError::Thumbnail(format!("Failed to detect image format: {err}")))?;
    reader.limits(limits);

    let decoded = reader
        .decode()
        .map_err(|err| BlobError::Thumbnail(format!("Failed to decode raster image: {err}")))?;

    let src_rgba = decoded.to_rgba8();
    let (src_w, src_h) = src_rgba.dimensions();
    if src_w == 0 || src_h == 0 {
        return Err(BlobError::Thumbnail(
            "Decoded image has zero width or height".to_string(),
        ));
    }

    let (dst_w, dst_h) = target_dimensions(src_w, src_h, spec);
    let resized_rgba = resize_rgba(&src_rgba, dst_w, dst_h, spec.fit)?;
    let has_alpha = has_non_opaque_alpha(&resized_rgba);

    let (bytes, mime_type, extension) = if has_alpha {
        (encode_png(&resized_rgba)?, "image/png", "png")
    } else {
        (encode_jpeg(&resized_rgba)?, "image/jpeg", "jpg")
    };

    Ok(RenderedThumbnail {
        bytes,
        mime_type,
        extension,
        width: dst_w,
        height: dst_h,
    })
}

fn target_dimensions(src_w: u32, src_h: u32, spec: ThumbSpec) -> (u32, u32) {
    match spec.fit {
        ThumbFit::ScaleDown => {
            if src_w <= spec.width {
                return (src_w, src_h);
            }
            let dst_w = spec.width;
            let scaled_h =
                (u64::from(src_h) * u64::from(dst_w) + u64::from(src_w) / 2) / u64::from(src_w);
            let dst_h = u32::try_from(scaled_h.max(1)).unwrap_or(1);
            (dst_w, dst_h)
        }
        ThumbFit::Cover => {
            let min_side = src_w.min(src_h);
            let side = spec.width.min(min_side).max(1);
            (side, side)
        }
    }
}

fn resize_rgba(
    src_rgba: &RgbaImage,
    dst_w: u32,
    dst_h: u32,
    fit: ThumbFit,
) -> Result<RgbaImage, BlobError> {
    let (src_w, src_h) = src_rgba.dimensions();
    if src_w == dst_w && src_h == dst_h && fit == ThumbFit::ScaleDown {
        return Ok(src_rgba.clone());
    }

    let src_view = ImageRef::new(src_w, src_h, src_rgba.as_raw(), PixelType::U8x4)
        .map_err(|err| BlobError::Thumbnail(format!("Invalid source pixel buffer: {err}")))?;
    let mut dst_image = Image::new(dst_w, dst_h, PixelType::U8x4);

    let mut options = ResizeOptions::new()
        .resize_alg(ResizeAlg::Convolution(FilterType::Lanczos3))
        .use_alpha(true);
    if fit == ThumbFit::Cover {
        options = options.fit_into_destination(Some((0.5, 0.5)));
    }

    let mut resizer = Resizer::new();
    resizer
        .resize(&src_view, &mut dst_image, Some(&options))
        .map_err(|err| BlobError::Thumbnail(format!("Failed to resize image: {err}")))?;

    RgbaImage::from_raw(dst_w, dst_h, dst_image.into_vec()).ok_or_else(|| {
        BlobError::Thumbnail("Resized pixel buffer length did not match target size".to_string())
    })
}

fn has_non_opaque_alpha(rgba: &RgbaImage) -> bool {
    rgba.as_raw()
        .as_chunks::<4>()
        .0
        .iter()
        .any(|px| px[3] < u8::MAX)
}

fn encode_png(rgba: &RgbaImage) -> Result<Vec<u8>, BlobError> {
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(
            rgba.as_raw(),
            rgba.width(),
            rgba.height(),
            ColorType::Rgba8.into(),
        )
        .map_err(|err| BlobError::Thumbnail(format!("Failed to encode PNG thumbnail: {err}")))?;
    Ok(out)
}

fn encode_jpeg(rgba: &RgbaImage) -> Result<Vec<u8>, BlobError> {
    let pixel_count = usize::try_from(rgba.width())
        .unwrap_or(0)
        .saturating_mul(usize::try_from(rgba.height()).unwrap_or(0));
    let mut rgb = Vec::with_capacity(pixel_count.saturating_mul(3));
    for px in rgba.as_raw().as_chunks::<4>().0 {
        rgb.extend_from_slice(&px[..3]);
    }
    let mut out = Vec::new();
    let mut encoder = JpegEncoder::new_with_quality(&mut out, DEFAULT_THUMB_JPEG_QUALITY);
    encoder
        .encode(&rgb, rgba.width(), rgba.height(), ColorType::Rgb8.into())
        .map_err(|err| BlobError::Thumbnail(format!("Failed to encode JPEG thumbnail: {err}")))?;
    Ok(out)
}

/// Content-addressed local disk cache for rendered thumbnails (`<cache_dir>/<sha256>_<w>_<fit>.<ext>`).
#[derive(Debug, Clone)]
pub struct LocalThumbCache {
    cache_dir: PathBuf,
}

impl LocalThumbCache {
    /// Creates a cache handle rooted at `cache_dir` (directory is created lazily on write).
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
        }
    }

    /// Returns the configured thumbnail cache directory path.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Loads a cached thumbnail or generates, atomically caches, and returns a new one.
    ///
    /// On a cache hit, `load_source` is never called.
    ///
    /// # Errors
    /// Returns [`BlobError`] when `sha256` is invalid, `load_source` fails, rendering fails, or
    /// disk I/O fails.
    pub fn get_or_generate<F>(
        &self,
        sha256: &str,
        source_mime: &str,
        spec: ThumbSpec,
        load_source: F,
    ) -> Result<GeneratedThumbnail, BlobError>
    where
        F: FnOnce() -> Result<Vec<u8>, BlobError>,
    {
        let clean_hash = validate_hash(sha256)?;
        let stem = spec.cache_stem(&clean_hash);
        let etag = spec.etag(&clean_hash);

        for (ext, mime_type) in [("jpg", "image/jpeg"), ("png", "image/png")] {
            let candidate = self.cache_dir.join(format!("{stem}.{ext}"));
            if let Ok(bytes) = fs::read(&candidate) {
                if !bytes.is_empty() {
                    let (width, height) = read_cached_dimensions(&bytes).unwrap_or((spec.width, 0));
                    return Ok(GeneratedThumbnail {
                        bytes,
                        mime_type,
                        width,
                        height,
                        etag,
                        source: ThumbSource::CacheHit,
                    });
                }
            }
        }

        let source_bytes = load_source()?;
        let rendered = render_thumbnail(&source_bytes, source_mime, spec)?;

        fs::create_dir_all(&self.cache_dir)?;
        let target = self
            .cache_dir
            .join(format!("{stem}.{}", rendered.extension));
        write_file_atomically(&target, &rendered.bytes)?;

        Ok(GeneratedThumbnail {
            bytes: rendered.bytes,
            mime_type: rendered.mime_type,
            width: rendered.width,
            height: rendered.height,
            etag,
            source: ThumbSource::Generated,
        })
    }

    /// Removes all cached thumbnails whose filename starts with `<sha256>_`.
    ///
    /// # Errors
    /// Returns [`BlobError::InvalidKey`] if `sha256` is malformed, or [`BlobError::Io`] on
    /// filesystem errors other than a missing cache directory.
    pub fn purge_for_hash(&self, sha256: &str) -> Result<usize, BlobError> {
        let clean_hash = validate_hash(sha256)?;
        if !self.cache_dir.is_dir() {
            return Ok(0);
        }
        let prefix = format!("{clean_hash}_");
        let mut removed = 0usize;
        for entry in fs::read_dir(&self.cache_dir)? {
            let entry = entry?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.starts_with(&prefix) {
                match fs::remove_file(entry.path()) {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(BlobError::Io(err)),
                }
            }
        }
        Ok(removed)
    }
}

fn validate_hash(raw: &str) -> Result<String, BlobError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 8 || trimmed.len() > 128 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BlobError::InvalidKey(format!(
            "Invalid attachment sha256 for thumbnail cache: {raw}"
        )));
    }
    Ok(trimmed)
}

fn read_cached_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?
        .into_dimensions()
        .ok()
}

fn write_file_atomically(target: &Path, bytes: &[u8]) -> Result<(), BlobError> {
    let tmp_name = format!(".thumb-{}.tmp", Uuid::now_v7());
    let tmp_path = target.with_file_name(tmp_name);
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(BlobError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use image::{Rgba, RgbaImage};

    use super::*;

    fn sample_png_bytes(width: u32, height: u32, alpha: u8) -> Result<Vec<u8>, BlobError> {
        let img = RgbaImage::from_fn(width, height, |x, y| {
            let r = u8::try_from((x * 255) / width.max(1)).unwrap_or(0);
            let g = u8::try_from((y * 255) / height.max(1)).unwrap_or(0);
            Rgba([r, g, 128, alpha])
        });
        encode_png(&img)
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for thumbnail behavior"
    )]
    fn render_scale_down_preserves_aspect_without_upscaling_and_chooses_format(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let opaque_png = sample_png_bytes(1000, 500, 255)?;
        let spec = ThumbSpec::new(Some(320), Some(ThumbFit::ScaleDown))?;
        let rendered = render_thumbnail(&opaque_png, "image/png", spec)?;
        assert_eq!(rendered.mime_type, "image/jpeg");
        assert_eq!((rendered.width, rendered.height), (320, 160));

        // Never upscale smaller images
        let small_png = sample_png_bytes(200, 100, 128)?;
        let spec_large = ThumbSpec::new(Some(480), Some(ThumbFit::ScaleDown))?;
        let kept = render_thumbnail(&small_png, "image/png", spec_large)?;
        assert_eq!(kept.mime_type, "image/png");
        assert_eq!((kept.width, kept.height), (200, 100));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for cover crop behavior"
    )]
    fn render_cover_center_crops_square_and_blocks_svg() -> Result<(), Box<dyn std::error::Error>> {
        let wide_png = sample_png_bytes(900, 600, 255)?;
        let spec = ThumbSpec::new(Some(160), Some(ThumbFit::Cover))?;
        let rendered = render_thumbnail(&wide_png, "image/png", spec)?;
        assert_eq!((rendered.width, rendered.height), (160, 160));

        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        assert!(render_thumbnail(svg, "image/svg+xml", spec).is_err());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "test uses ? for setup and assertions for disk cache hit and purge"
    )]
    fn disk_cache_hits_without_reloading_source_and_purges_by_hash(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let cache = LocalThumbCache::new(dir.path().join("thumbs"));
        let source = sample_png_bytes(800, 400, 255)?;
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let spec = ThumbSpec::new(Some(320), Some(ThumbFit::ScaleDown))?;

        let loads = Cell::new(0u32);
        let first = cache.get_or_generate(hash, "image/png", spec, || {
            loads.set(loads.get() + 1);
            Ok(source.clone())
        })?;
        assert_eq!(first.source, ThumbSource::Generated);
        assert_eq!(loads.get(), 1);

        let second = cache.get_or_generate(hash, "image/png", spec, || {
            loads.set(loads.get() + 1);
            Ok(source.clone())
        })?;
        assert_eq!(second.source, ThumbSource::CacheHit);
        assert_eq!(loads.get(), 1);
        assert_eq!(first.bytes, second.bytes);
        assert_eq!(first.etag, second.etag);

        let purged = cache.purge_for_hash(hash)?;
        assert_eq!(purged, 1);
        assert_eq!(cache.purge_for_hash(hash)?, 0);
        Ok(())
    }
}
