//! Pure-Rust PNG generator and JPEG/PNG dimension decoder for live thumbnail E2E tests.
//!
//! Avoids adding extra dev-dependencies to `xplanner-cli` while producing real,
//! spec-compliant PNG bytes that `image` + `fast_image_resize` decode and resize on the server.

use super::TestResult;

/// Generates a valid 24-bit RGB PNG image of `width x height` pixels with a deterministic gradient.
pub(crate) fn encode_test_png(width: u32, height: u32) -> TestResult<Vec<u8>> {
    let img_w = usize::try_from(width).map_err(|_| "width overflow".to_string())?;
    let img_h = usize::try_from(height).map_err(|_| "height overflow".to_string())?;
    let row_bytes = img_w
        .checked_mul(3)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| "PNG row size overflow".to_string())?;
    let mut raw = Vec::with_capacity(row_bytes.saturating_mul(img_h));

    for py in 0..img_h {
        raw.push(0); // PNG filter type 0 (None)
        for px in 0..img_w {
            let red = u8::try_from((px * 255) / img_w.max(1)).unwrap_or(0);
            let green = u8::try_from((py * 255) / img_h.max(1)).unwrap_or(0);
            let blue = u8::try_from(((px + py) * 127) / (img_w + img_h).max(1)).unwrap_or(64);
            raw.push(red);
            raw.push(green);
            raw.push(blue);
        }
    }

    let compressed = zlib_store(&raw);
    let mut png = Vec::with_capacity(compressed.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type: Truecolor RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut png, *b"IHDR", &ihdr)?;
    push_png_chunk(&mut png, *b"IDAT", &compressed)?;
    push_png_chunk(&mut png, *b"IEND", &[])?;
    Ok(png)
}

/// Decodes `(width, height)` from a JPEG or PNG byte stream.
pub(crate) fn decode_image_dimensions(bytes: &[u8]) -> TestResult<(u32, u32)> {
    if bytes.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        return decode_png_dimensions(bytes);
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return decode_jpeg_dimensions(bytes);
    }
    Err(format!(
        "unsupported image header (len={}, first4={:?})",
        bytes.len(),
        bytes.get(..4)
    ))
}

fn decode_png_dimensions(bytes: &[u8]) -> TestResult<(u32, u32)> {
    if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
        return Err("truncated or invalid PNG IHDR chunk".to_string());
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Ok((w, h))
}

fn decode_jpeg_dimensions(bytes: &[u8]) -> TestResult<(u32, u32)> {
    let mut i = 2usize;
    while i + 3 < bytes.len() {
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        if seg_len < 2 || i + seg_len > bytes.len() {
            return Err(format!(
                "invalid JPEG segment length {seg_len} at offset {i}"
            ));
        }
        let is_sof = matches!(
            marker,
            0xC0 | 0xC1
                | 0xC2
                | 0xC3
                | 0xC5
                | 0xC6
                | 0xC7
                | 0xC9
                | 0xCA
                | 0xCB
                | 0xCD
                | 0xCE
                | 0xCF
        );
        if is_sof {
            if seg_len < 7 {
                return Err("truncated JPEG SOF segment".to_string());
            }
            let h = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
            return Ok((w, h));
        }
        i += seg_len;
    }
    Err("JPEG SOF marker not found".to_string())
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) -> TestResult {
    let len = u32::try_from(data.len()).map_err(|_| "PNG chunk length overflow".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let block_count = data.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(data.len() + block_count * 5 + 6);
    out.push(0x78); // CMF: deflate, 32K window
    out.push(0x01); // FLG: no dict, check bits

    let mut offset = 0usize;
    loop {
        let end = (offset + MAX_BLOCK).min(data.len());
        let is_final = end == data.len();
        let chunk = &data[offset..end];
        let len = u16::try_from(chunk.len()).unwrap_or(0);
        out.push(u8::from(is_final));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        offset = end;
        if is_final {
            break;
        }
    }

    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn crc32_ieee(chunk_type: [u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
