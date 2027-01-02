#![allow(dead_code)]

use crate::types::{UiElement, Viewport};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

pub struct DecodedRgb {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

pub fn decode_png_rgb(buf: &[u8]) -> Result<DecodedRgb, String> {
    if buf.len() < 24 || buf[..8] != PNG_SIG {
        return Err("invalid PNG signature".into());
    }
    let mut decoder = png::Decoder::new(std::io::Cursor::new(buf));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| format!("PNG header: {e}"))?;
    let mut raw = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut raw).map_err(|e| format!("PNG frame: {e}"))?;
    let (w, h) = (info.width, info.height);
    if w == 0 || h == 0 {
        return Err("zero-sized PNG".into());
    }
    let stride = (w as usize) * 3;
    let mut pixels = vec![0u8; stride * (h as usize)];
    let src = &raw[..info.buffer_size()];
    match info.color_type {
        png::ColorType::Rgb => {
            let n = pixels.len();
            pixels.copy_from_slice(&src[..n]);
        }
        png::ColorType::Rgba => {
            for (dst, s) in pixels.chunks_exact_mut(3).zip(src.chunks_exact(4)) {
                dst.copy_from_slice(&s[..3]);
            }
        }
        png::ColorType::Grayscale => {
            for (dst, &g) in pixels.chunks_exact_mut(3).zip(src.iter()) {
                dst[0] = g;
                dst[1] = g;
                dst[2] = g;
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for (dst, s) in pixels.chunks_exact_mut(3).zip(src.chunks_exact(2)) {
                dst[0] = s[0];
                dst[1] = s[0];
                dst[2] = s[0];
            }
        }
        png::ColorType::Indexed => return Err("indexed PNG not expanded".into()),
    }
    Ok(DecodedRgb { width: w, height: h, pixels })
}

#[inline]
fn write_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32fast::hash(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

pub fn encode_png_rgb(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 {
        return Err("zero image dimension".into());
    }
    let stride = (width as usize)
        .checked_mul(3)
        .ok_or_else(|| "width overflow".to_string())?;
    let expected = stride
        .checked_mul(height as usize)
        .ok_or_else(|| "image size overflow".to_string())?;
    if rgb.len() < expected {
        return Err(format!("RGB buffer too short: {} < {expected}", rgb.len()));
    }

    // Filter 1 (Sub) via bounds-check-free zip iterators: compact on UI frames and fast.
    let row_out = stride + 1;
    let mut raw = vec![0u8; row_out * (height as usize)];
    for (dst, row) in raw.chunks_exact_mut(row_out).zip(rgb[..expected].chunks_exact(stride)) {
        dst[0] = 1;
        dst[1..4].copy_from_slice(&row[..3]);
        for (o, (&cur, &prev)) in dst[4..].iter_mut().zip(row[3..].iter().zip(&row[..stride - 3])) {
            *o = cur.wrapping_sub(prev);
        }
    }

    let mut encoder = ZlibEncoder::new(Vec::with_capacity(expected / 3 + 1024), Compression::fast());
    encoder.write_all(&raw).map_err(|e| format!("zlib write: {e}"))?;
    let compressed = encoder.finish().map_err(|e| format!("zlib finish: {e}"))?;

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // RGB truecolor

    let mut out = Vec::with_capacity(PNG_SIG.len() + 25 + compressed.len() + 12);
    out.extend_from_slice(&PNG_SIG);
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"IDAT", &compressed);
    write_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

pub fn ppm_to_png(ppm: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let next_token = |pos: &mut usize| -> Result<String, String> {
        loop {
            while *pos < ppm.len() && ppm[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if *pos < ppm.len() && ppm[*pos] == b'#' {
                while *pos < ppm.len() && ppm[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        let start = *pos;
        while *pos < ppm.len() && !ppm[*pos].is_ascii_whitespace() && ppm[*pos] != b'#' {
            *pos += 1;
        }
        if start == *pos {
            return Err("unexpected EOF in PPM header".into());
        }
        std::str::from_utf8(&ppm[start..*pos])
            .map(|s| s.to_string())
            .map_err(|e| format!("PPM header utf8: {e}"))
    };

    if next_token(&mut pos)? != "P6" {
        return Err("not a P6 PPM".into());
    }
    let width: u32 = next_token(&mut pos)?.parse().map_err(|_| "bad PPM width")?;
    let height: u32 = next_token(&mut pos)?.parse().map_err(|_| "bad PPM height")?;
    let maxval: u32 = next_token(&mut pos)?.parse().map_err(|_| "bad PPM maxval")?;
    if maxval != 255 || width == 0 || height == 0 {
        return Err(format!("unsupported PPM maxval {maxval} or dims {width}x{height}"));
    }
    // Exactly one whitespace byte separates maxval from binary payload (consume CRLF pair if present).
    if pos >= ppm.len() || !ppm[pos].is_ascii_whitespace() {
        return Err("missing PPM header terminator".into());
    }
    if ppm[pos] == b'\r' && pos + 1 < ppm.len() && ppm[pos + 1] == b'\n' {
        pos += 2;
    } else {
        pos += 1;
    }
    let need = (width as usize) * (height as usize) * 3;
    if ppm.len() - pos < need {
        return Err(format!("PPM pixel payload short: {} < {need}", ppm.len() - pos));
    }
    encode_png_rgb(width, height, &ppm[pos..pos + need])
}

pub fn probe_image_dims(buf: &[u8]) -> Option<(u32, u32)> {
    if buf.len() >= 24 && buf[..8] == PNG_SIG {
        if &buf[12..16] == b"IHDR" {
            let w = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
            let h = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
            return (w > 0 && h > 0).then_some((w, h));
        }
        return None;
    }
    if buf.len() >= 11 && buf[0] == 0xff && buf[1] == 0xd8 {
        let mut i = 2usize;
        while i + 9 < buf.len() {
            if buf[i] != 0xff {
                i += 1;
                continue;
            }
            let marker = buf[i + 1];
            if marker == 0xd8 || marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
                i += 2;
                continue;
            }
            if marker == 0xd9 || marker == 0xda {
                break;
            }
            let seg_len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            if seg_len < 2 || i + 2 + seg_len > buf.len() {
                break;
            }
            if matches!(marker, 0xc0 | 0xc1 | 0xc2) {
                let h = u16::from_be_bytes([buf[i + 5], buf[i + 6]]) as u32;
                let w = u16::from_be_bytes([buf[i + 7], buf[i + 8]]) as u32;
                return (w > 0 && h > 0).then_some((w, h));
            }
            i += 2 + seg_len;
        }
    }
    None
}

pub fn compute_frame_hash(buf: &[u8]) -> String {
    let digest = Sha256::digest(buf);
    let mut s = String::with_capacity(16);
    for b in &digest[..8] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// 5x7 bitmap font: A-Z, 0-9, @, -, _, #, ., : (MSB-left in low 5 bits of each row).
fn glyph_5x7(ch: char) -> [u8; 7] {
    let c = ch.to_ascii_uppercase();
    match c {
        '0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        '1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        '2' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
        '3' => [0x1f, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0e],
        '4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        '5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        '6' => [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        '7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        '9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
        'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        'D' => [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
        'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'I' => [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0c],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0a],
        'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        '@' => [0x0e, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0e],
        '-' => [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1f],
        '#' => [0x0a, 0x1f, 0x0a, 0x0a, 0x1f, 0x0a, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c],
        ':' => [0x00, 0x0c, 0x0c, 0x00, 0x0c, 0x0c, 0x00],
        ' ' => [0; 7],
        _ => [0x1f, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1f],
    }
}

const SOM_COLORS: [[u8; 3]; 8] = [
    [220, 38, 38],   // red
    [37, 99, 235],   // blue
    [22, 163, 74],   // green
    [234, 88, 12],   // orange
    [147, 51, 234],  // purple
    [13, 148, 136],  // teal
    [190, 24, 93],   // magenta
    [79, 70, 229],   // indigo
];

#[inline]
fn set_px(pixels: &mut [u8], stride: usize, w: i32, h: i32, x: i32, y: i32, color: [u8; 3]) {
    if x < 0 || y < 0 || x >= w || y >= h {
        return;
    }
    let idx = y as usize * stride + (x as usize) * 3;
    pixels[idx] = color[0];
    pixels[idx + 1] = color[1];
    pixels[idx + 2] = color[2];
}

fn fill_rect(pixels: &mut [u8], stride: usize, w: i32, h: i32, x0: i32, y0: i32, rw: i32, rh: i32, color: [u8; 3]) {
    let x_end = (x0 + rw).min(w);
    let y_end = (y0 + rh).min(h);
    for y in y0.max(0)..y_end {
        for x in x0.max(0)..x_end {
            let idx = y as usize * stride + (x as usize) * 3;
            pixels[idx..idx + 3].copy_from_slice(&color);
        }
    }
}

pub fn render_cross_platform_som(
    png_bytes: &[u8],
    elements: &[UiElement],
    viewport: Option<&Viewport>,
) -> Result<(Vec<u8>, usize), String> {
    if elements.is_empty() {
        return Ok((png_bytes.to_vec(), 0));
    }
    let mut img = decode_png_rgb(png_bytes)?;
    let (w, h) = (img.width as i32, img.height as i32);
    if w == 0 || h == 0 {
        return Ok((png_bytes.to_vec(), 0));
    }
    let sx = viewport.map(|v| if v.width > 0 { img.width as f64 / v.width as f64 } else { 1.0 }).unwrap_or(1.0);
    let sy = viewport.map(|v| if v.height > 0 { img.height as f64 / v.height as f64 } else { 1.0 }).unwrap_or(1.0);
    let scale: i32 = if w >= 960 { 2 } else { 1 };
    let pad = 2 * scale;
    let stride = (img.width as usize) * 3;

    let mut drawn = 0usize;
    for (i, el) in elements.iter().take(80).enumerate() {
        let (bx1, by1, bx2, by2) = match el.bounds {
            Some([x1, y1, x2, y2]) => (
                (x1 as f64 * sx).round() as i32,
                (y1 as f64 * sy).round() as i32,
                (x2 as f64 * sx).round() as i32,
                (y2 as f64 * sy).round() as i32,
            ),
            None => {
                let cx = (el.cx as f64 * sx).round() as i32;
                let cy = (el.cy as f64 * sy).round() as i32;
                (cx - 16, cy - 12, cx + 16, cy + 12)
            }
        };
        let x1 = bx1.clamp(0, w - 1);
        let y1 = by1.clamp(0, h - 1);
        let x2 = bx2.clamp(x1, w - 1);
        let y2 = by2.clamp(y1, h - 1);
        let color = SOM_COLORS[i % SOM_COLORS.len()];

        // Crisp 2px bounding box.
        fill_rect(&mut img.pixels, stride, w, h, x1, y1, x2 - x1 + 1, 2, color);
        fill_rect(&mut img.pixels, stride, w, h, x1, (y2 - 1).max(y1), x2 - x1 + 1, 2, color);
        fill_rect(&mut img.pixels, stride, w, h, x1, y1, 2, y2 - y1 + 1, color);
        fill_rect(&mut img.pixels, stride, w, h, (x2 - 1).max(x1), y1, 2, y2 - y1 + 1, color);

        // Filled top-left label pill with white 5x7 text.
        let label: String = if !el.ref_id.trim().is_empty() {
            el.ref_id.trim().chars().take(16).collect()
        } else {
            (i + 1).to_string()
        };
        let nchars = label.chars().count() as i32;
        let pill_w = nchars * 6 * scale - scale + pad * 2;
        let pill_h = 7 * scale + pad * 2;
        let px0 = x1.clamp(0, (w - pill_w).max(0));
        let py0 = y1.clamp(0, (h - pill_h).max(0));
        fill_rect(&mut img.pixels, stride, w, h, px0, py0, pill_w, pill_h, color);
        for (ci, ch) in label.chars().enumerate() {
            let rows = glyph_5x7(ch);
            let gx = px0 + pad + (ci as i32) * 6 * scale;
            let gy = py0 + pad;
            for (ry, bits) in rows.iter().enumerate() {
                for rx in 0..5 {
                    if (bits >> (4 - rx)) & 1 != 0 {
                        for syi in 0..scale {
                            for sxi in 0..scale {
                                set_px(&mut img.pixels, stride, w, h, gx + rx * scale + sxi, gy + ry as i32 * scale + syi, [255, 255, 255]);
                            }
                        }
                    }
                }
            }
        }
        drawn += 1;
    }
    if drawn == 0 {
        return Ok((png_bytes.to_vec(), 0));
    }
    let out = encode_png_rgb(img.width, img.height, &img.pixels)?;
    Ok((out, drawn))
}

pub fn resolve_norm1000_coords(x: f64, y: f64, coord_space: &str, viewport: &Viewport) -> (i32, i32) {
    if coord_space.eq_ignore_ascii_case("norm1000") {
        let vw = viewport.width.max(1) as f64;
        let vh = viewport.height.max(1) as f64;
        let nx = (x.clamp(0.0, 1000.0) / 1000.0 * vw).round().clamp(0.0, vw - 1.0);
        let ny = (y.clamp(0.0, 1000.0) / 1000.0 * vh).round().clamp(0.0, vh - 1.0);
        (nx as i32, ny as i32)
    } else {
        (x.round() as i32, y.round() as i32)
    }
}

fn parse_ref_number(s: &str) -> Option<u64> {
    let mut t = s.trim();
    if let Some(rest) = t.strip_prefix('@').or_else(|| t.strip_prefix('#')) {
        t = rest;
    }
    if let Some(rest) = t.strip_prefix('e').or_else(|| t.strip_prefix('E'))
        .or_else(|| t.strip_prefix('o')).or_else(|| t.strip_prefix('O'))
        .or_else(|| t.strip_prefix('w')).or_else(|| t.strip_prefix('W'))
    {
        if rest.chars().all(|c| c.is_ascii_digit()) && !rest.is_empty() {
            return rest.parse().ok();
        }
        return None;
    }
    if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        t.parse().ok()
    } else {
        None
    }
}

pub fn find_element_by_target(elements: &[UiElement], target: &str) -> Option<UiElement> {
    let raw = target.trim();
    if raw.is_empty() || elements.is_empty() {
        return None;
    }
    let low = raw.to_lowercase();
    let num = parse_ref_number(raw);

    // 1. Exact ref match (@eN, @oN, @wN, #N, N).
    for el in elements {
        let r = el.ref_id.to_lowercase();
        if !r.is_empty() && (r == low || r == format!("@{low}") || r.trim_start_matches('@') == low.trim_start_matches('@')) {
            return Some(el.clone());
        }
        if let Some(n) = num {
            if !r.is_empty() && parse_ref_number(&r) == Some(n) {
                return Some(el.clone());
            }
        }
    }
    // 2. Exact case-insensitive name / id.
    for el in elements {
        if el.name.trim().to_lowercase() == low {
            return Some(el.clone());
        }
        if let Some(id) = &el.id {
            if id.trim().to_lowercase() == low {
                return Some(el.clone());
            }
        }
    }
    // 3. Substring contains on name / id.
    for el in elements {
        if el.name.to_lowercase().contains(&low) {
            return Some(el.clone());
        }
        if let Some(id) = &el.id {
            if id.to_lowercase().contains(&low) {
                return Some(el.clone());
            }
        }
    }
    None
}

pub fn rank_target_candidates(elements: &[UiElement], query: &str, limit: usize) -> Vec<Value> {
    if elements.is_empty() || limit == 0 {
        return Vec::new();
    }
    let q = query.trim().to_lowercase();
    let q_tokens: Vec<&str> = q
        .split(|c: char| c.is_whitespace() || matches!(c, '/' | '_' | '.' | ':' | '-'))
        .filter(|s| !s.is_empty())
        .collect();
    let mut scored: Vec<(i64, usize, Value, String)> = Vec::with_capacity(elements.len());
    for (idx, el) in elements.iter().enumerate() {
        let label = el.name.trim();
        if label.is_empty() {
            continue;
        }
        let low = label.to_lowercase();
        let mut score: i64 = 0;
        if low == q {
            score += 100;
        } else if !q.is_empty() && (low.contains(&q) || (low.chars().count() >= 3 && q.contains(&low))) {
            score += 60;
        }
        for tok in &q_tokens {
            if tok.chars().count() >= 2 && low.contains(tok) {
                score += 20;
            }
        }
        if score == 0 {
            score = 1;
        }
        let short_name: String = label.chars().take(80).collect();
        let key = format!("{}|{}", el.ref_id, short_name);
        scored.push((
            score,
            idx,
            json!({
                "ref": el.ref_id,
                "role": el.role,
                "name": short_name,
                "cx": el.cx,
                "cy": el.cy,
                "score": score,
            }),
            key,
        ));
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(limit.min(scored.len()));
    for (_, _, item, key) in scored {
        if !seen.insert(key) {
            continue;
        }
        out.push(item);
        if out.len() >= limit {
            break;
        }
    }
    out
}

pub fn compute_ui_diff(prev: &[UiElement], curr: &[UiElement]) -> Value {
    let sig = |e: &UiElement| format!("{}|{}", e.role, e.name.trim());
    let prev_set: HashSet<String> = prev.iter().map(sig).filter(|s| s != "|").collect();
    let next_set: HashSet<String> = curr.iter().map(sig).filter(|s| s != "|").collect();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for el in curr {
        let s = sig(el);
        if s != "|" && !prev_set.contains(&s) {
            added.push(json!({ "ref": el.ref_id, "role": el.role, "name": el.name, "cx": el.cx, "cy": el.cy }));
        }
    }
    for el in prev {
        let s = sig(el);
        if s != "|" && !next_set.contains(&s) {
            removed.push(json!({ "ref": el.ref_id, "role": el.role, "name": el.name }));
        }
    }
    let added_count = added.len();
    let removed_count = removed.len();
    added.truncate(20);
    removed.truncate(20);
    json!({
        "added": added,
        "removed": removed,
        "added_count": added_count,
        "removed_count": removed_count,
        "changed_count": added_count + removed_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_el(ref_id: &str, role: &str, name: &str, cx: i32, cy: i32, bounds: Option<[i32; 4]>) -> UiElement {
        UiElement {
            ref_id: ref_id.into(),
            role: role.into(),
            name: name.into(),
            cx,
            cy,
            bounds,
            value: None,
            id: None,
            states: Vec::new(),
            platform: "android".into(),
        }
    }

    fn vp(w: u32, h: u32) -> Viewport {
        Viewport { width: w, height: h, unit: "px".into(), scale: 1.0 }
    }

    #[test]
    fn test_png_roundtrip_and_variants() {
        let (w, h) = (97u32, 53u32);
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        for (i, b) in rgb.iter_mut().enumerate() {
            *b = ((i * 37 + (i / 11)) % 256) as u8;
        }
        let png = encode_png_rgb(w, h, &rgb).unwrap();
        assert_eq!(&png[..8], &PNG_SIG);
        assert_eq!(probe_image_dims(&png), Some((w, h)));
        let dec = decode_png_rgb(&png).unwrap();
        assert_eq!((dec.width, dec.height), (w, h));
        assert_eq!(dec.pixels, rgb);

        // RGBA decode drops alpha cleanly.
        let mut rgba_raw = Vec::with_capacity((w * h * 4) as usize);
        for px in rgb.chunks_exact(3) {
            rgba_raw.extend_from_slice(px);
            rgba_raw.push(128);
        }
        let mut rgba_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut rgba_png, w, h);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            let mut wr = enc.write_header().unwrap();
            wr.write_image_data(&rgba_raw).unwrap();
        }
        let dec2 = decode_png_rgb(&rgba_png).unwrap();
        assert_eq!(dec2.pixels, rgb);
    }

    #[test]
    fn test_ppm_to_png_and_probe_jpeg() {
        let rgb = [255u8, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30];
        let mut ppm = b"P6\n# generated test image\n  2\t2 # trailing comment\n255\n".to_vec();
        ppm.extend_from_slice(&rgb);
        let png = ppm_to_png(&ppm).unwrap();
        let dec = decode_png_rgb(&png).unwrap();
        assert_eq!((dec.width, dec.height), (2, 2));
        assert_eq!(dec.pixels, rgb);

        // JPEG SOF0 and SOF2 after APP0 + DQT segments.
        for sof in [0xc0u8, 0xc2u8] {
            let mut jpg = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10];
            jpg.extend_from_slice(&[0u8; 14]);
            jpg.extend_from_slice(&[0xff, 0xdb, 0x00, 0x43]);
            jpg.extend_from_slice(&[1u8; 65]);
            jpg.extend_from_slice(&[0xff, sof, 0x00, 0x11, 0x08, 0x04, 0x38, 0x07, 0x80, 0x03]);
            jpg.extend_from_slice(&[0u8; 12]);
            assert_eq!(probe_image_dims(&jpg), Some((1920, 1080)));
        }
        assert_eq!(compute_frame_hash(b"abc").len(), 16);
        assert_eq!(compute_frame_hash(b"abc"), compute_frame_hash(b"abc"));
        assert_ne!(compute_frame_hash(b"abc"), compute_frame_hash(b"abd"));
    }

    #[test]
    fn test_norm1000_and_find_and_rank_and_diff() {
        let v = vp(1080, 2400);
        assert_eq!(resolve_norm1000_coords(500.0, 500.0, "norm1000", &v), (540, 1200));
        assert_eq!(resolve_norm1000_coords(1000.0, 1000.0, "norm1000", &v), (1079, 2399));
        assert_eq!(resolve_norm1000_coords(-50.0, 2000.0, "norm1000", &v), (0, 2399));
        assert_eq!(resolve_norm1000_coords(10.6, 20.4, "pixel", &v), (11, 20));

        let mut e1 = mk_el("@e1", "button", "Submit Order", 100, 200, Some([50, 180, 150, 220]));
        e1.id = Some("btn-submit".into());
        let mut e2 = mk_el("@o2", "text", "Search Bar", 300, 400, None);
        e2.id = Some("search-box".into());
        let e3 = mk_el("@w3", "window", "Settings", 500, 600, Some([0, 0, 1000, 1000]));
        let els = vec![e1, e2, e3];

        assert_eq!(find_element_by_target(&els, "@e1").unwrap().name, "Submit Order");
        assert_eq!(find_element_by_target(&els, "@o2").unwrap().name, "Search Bar");
        assert_eq!(find_element_by_target(&els, "@w3").unwrap().name, "Settings");
        assert_eq!(find_element_by_target(&els, "#3").unwrap().name, "Settings");
        assert_eq!(find_element_by_target(&els, "1").unwrap().ref_id, "@e1");
        assert_eq!(find_element_by_target(&els, "submit order").unwrap().ref_id, "@e1");
        assert_eq!(find_element_by_target(&els, "btn-submit").unwrap().ref_id, "@e1");
        assert_eq!(find_element_by_target(&els, "settings").unwrap().ref_id, "@w3");
        assert_eq!(find_element_by_target(&els, "submit").unwrap().ref_id, "@e1");
        assert!(find_element_by_target(&els, "nonexistent_xyz").is_none());

        let ranked = rank_target_candidates(&els, "submit order", 2);
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0]["ref"], "@e1");
        assert!(ranked[0]["score"].as_i64().unwrap() >= 100);
        assert!(ranked[0].get("cx").is_some() && ranked[0].get("cy").is_some());

        // 1-2 char OCR noise labels must not score 60 via reverse-substring match on long queries.
        let noisy = vec![
            mk_el("@o1", "ocr", "a", 10, 10, None),
            mk_el("@o2", "ocr", "ne", 20, 20, None),
            mk_el("@e3", "button", "Settings", 30, 30, None),
        ];
        let ranked_noisy = rank_target_candidates(&noisy, "NonExistentButton_foo_bar", 3);
        assert_eq!(ranked_noisy[0]["score"], 1);
        assert_eq!(ranked_noisy[1]["score"], 1);

        let next = vec![
            mk_el("@e1", "button", "Submit Order", 100, 200, None),
            mk_el("@e9", "button", "Cancel", 200, 200, None),
        ];
        let diff = compute_ui_diff(&els, &next);
        assert_eq!(diff["added_count"], 1);
        assert_eq!(diff["removed_count"], 2);
        assert_eq!(diff["changed_count"], 3);
        assert_eq!(diff["added"][0]["name"], "Cancel");
    }

    #[test]
    fn test_1080p_png_and_som_benchmark() {
        let (w, h) = (1920u32, 1080u32);
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 3) as usize;
                // UI-like flat blocks with texture.
                let block = ((x / 120) + (y / 80)) % 2;
                rgb[i] = ((x % 120) as u8).wrapping_add((block * 40) as u8);
                rgb[i + 1] = ((y % 80) as u8).wrapping_mul(2);
                rgb[i + 2] = if block == 0 { 240 } else { 30 };
            }
        }
        let t_enc = std::time::Instant::now();
        let png = encode_png_rgb(w, h, &rgb).unwrap();
        let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        let mut els = Vec::new();
        for i in 0..80i32 {
            let x = 20 + (i % 10) * 185;
            let y = 30 + (i / 10) * 125;
            els.push(mk_el(&format!("@e{}", i + 1), "button", &format!("Item {i}"), x + 80, y + 40, Some([x, y, x + 160, y + 90])));
        }
        let vp1080 = vp(1920, 1080);
        let t_som = std::time::Instant::now();
        let (annotated, drawn) = render_cross_platform_som(&png, &els, Some(&vp1080)).unwrap();
        let som_ms = t_som.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(drawn, 80);
        let dec = decode_png_rgb(&annotated).unwrap();
        assert_eq!((dec.width, dec.height), (w, h));
        assert_ne!(dec.pixels, rgb, "SoM must modify pixels");
        println!(
            "1080p benchmark: encode={enc_ms:.2} ms, decode+SoM(80)+encode={som_ms:.2} ms, total={:.2} ms, png_size={} KB",
            enc_ms + som_ms,
            annotated.len() / 1024
        );
    }
}
