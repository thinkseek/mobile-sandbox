// Zero-dependency Node 22 PNG coordinate-grid & last-tap crosshair annotator.
// Gives vision-only VLMs exact pixel grounding (100px labeled ruler + previous-tap feedback)
// without ADB/UIAutomator overhead. Fails safe by returning the original buffer for unsupported PNGs.

import zlib from "node:zlib";

const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

// Standard 5x7 bitmap glyphs for digits 0-9 (5 bits wide per row, MSB left).
const DIGITS_5X7 = {
  "0": [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
  "1": [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
  "2": [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
  "3": [0x1f, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0e],
  "4": [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
  "5": [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
  "6": [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
  "7": [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
  "8": [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
  "9": [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
};

function makeChunk(type, data) {
  const tBuf = Buffer.from(type, "ascii");
  const len = Buffer.allocUnsafe(4);
  len.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([tBuf, data]);
  const crc = Buffer.allocUnsafe(4);
  crc.writeUInt32BE(zlib.crc32(crcInput) >>> 0, 0);
  return Buffer.concat([len, crcInput, crc]);
}

const MAX_PNG_PIXELS = 8_388_608;

function isValidDecodedPng(img) {
  return Boolean(
    img
    && typeof img === "object"
    && Buffer.isBuffer(img.pixels)
    && Number.isInteger(img.width)
    && Number.isInteger(img.height)
    && img.width >= 64 && img.width <= 4096
    && img.height >= 64 && img.height <= 4096
    && img.width * img.height <= MAX_PNG_PIXELS
    && (img.colorType === 2 || img.colorType === 6)
    && img.bpp === (img.colorType === 6 ? 4 : 3)
    && img.stride === img.width * img.bpp
    && img.pixels.length >= img.stride * img.height,
  );
}

export function decodePngRgb(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIG)) return null;
  let width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
  const idats = [];
  let off = 8;
  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString("ascii");
    const dataStart = off + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > buf.length) return null;
    if (type === "IHDR") {
      if (len < 13) return null;
      width = buf.readUInt32BE(dataStart);
      height = buf.readUInt32BE(dataStart + 4);
      bitDepth = buf[dataStart + 8];
      colorType = buf[dataStart + 9];
      interlace = buf[dataStart + 12];
    } else if (type === "IDAT") {
      idats.push(buf.subarray(dataStart, dataEnd));
    } else if (type === "IEND") {
      break;
    }
    off = dataEnd + 4;
  }
  if (!width || !height || width < 64 || height < 64 || width > 4096 || height > 4096 || width * height > MAX_PNG_PIXELS || bitDepth !== 8 || interlace !== 0) return null;
  if (colorType !== 2 && colorType !== 6) return null;
  if (idats.length === 0) return null;
  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  const expectedRawLen = (stride + 1) * height;
  const idatBuf = idats.length === 1 ? idats[0] : Buffer.concat(idats);
  let raw;
  try {
    raw = zlib.inflateSync(idatBuf, { maxOutputLength: expectedRawLen });
  } catch {
    return null;
  }
  if (raw.length < expectedRawLen) return null;

  const pixels = Buffer.allocUnsafe(stride * height);
  for (let y = 0; y < height; y++) {
    const rowIn = y * (stride + 1);
    const filter = raw[rowIn];
    const srcOff = rowIn + 1;
    const dstOff = y * stride;
    const prevOff = dstOff - stride;
    switch (filter) {
      case 0:
        raw.copy(pixels, dstOff, srcOff, srcOff + stride);
        break;
      case 1:
        for (let x = 0; x < bpp; x++) pixels[dstOff + x] = raw[srcOff + x];
        for (let x = bpp; x < stride; x++) pixels[dstOff + x] = (raw[srcOff + x] + pixels[dstOff + x - bpp]) & 0xff;
        break;
      case 2:
        if (y === 0) {
          raw.copy(pixels, dstOff, srcOff, srcOff + stride);
        } else {
          for (let x = 0; x < stride; x++) pixels[dstOff + x] = (raw[srcOff + x] + pixels[prevOff + x]) & 0xff;
        }
        break;
      case 3:
        if (y === 0) {
          for (let x = 0; x < bpp; x++) pixels[dstOff + x] = raw[srcOff + x];
          for (let x = bpp; x < stride; x++) pixels[dstOff + x] = (raw[srcOff + x] + (pixels[dstOff + x - bpp] >> 1)) & 0xff;
        } else {
          for (let x = 0; x < bpp; x++) pixels[dstOff + x] = (raw[srcOff + x] + (pixels[prevOff + x] >> 1)) & 0xff;
          for (let x = bpp; x < stride; x++) pixels[dstOff + x] = (raw[srcOff + x] + ((pixels[dstOff + x - bpp] + pixels[prevOff + x]) >> 1)) & 0xff;
        }
        break;
      case 4:
        if (y === 0) {
          for (let x = 0; x < bpp; x++) pixels[dstOff + x] = raw[srcOff + x];
          for (let x = bpp; x < stride; x++) pixels[dstOff + x] = (raw[srcOff + x] + pixels[dstOff + x - bpp]) & 0xff;
        } else {
          for (let x = 0; x < bpp; x++) pixels[dstOff + x] = (raw[srcOff + x] + pixels[prevOff + x]) & 0xff;
          for (let x = bpp; x < stride; x++) {
            const a = pixels[dstOff + x - bpp];
            const b = pixels[prevOff + x];
            const c = pixels[prevOff + x - bpp];
            const p = a + b - c;
            const pa = p >= a ? p - a : a - p;
            const pb = p >= b ? p - b : b - p;
            const pc = p >= c ? p - c : c - p;
            const pr = pa <= pb && pa <= pc ? a : (pb <= pc ? b : c);
            pixels[dstOff + x] = (raw[srcOff + x] + pr) & 0xff;
          }
        }
        break;
      default:
        return null;
    }
  }
  return { width, height, colorType, bpp, stride, pixels };
}

export function downsampleRgb({ width, height, colorType = 2, stride, pixels }, targetWidth, targetHeight) {
  const tw = Math.max(1, Math.min(width, Math.trunc(Number(targetWidth) || width)));
  const th = Math.max(1, Math.min(height, Math.trunc(Number(targetHeight) || height)));
  const bpp = colorType === 6 ? 4 : 3;
  const srcStride = stride || width * bpp;
  if (tw === width && th === height) return { width, height, colorType, bpp, stride: srcStride, pixels };
  const dstStride = tw * bpp;
  const out = Buffer.allocUnsafe(dstStride * th);
  const xMap = new Int32Array(tw);
  for (let x = 0; x < tw; x++) xMap[x] = Math.floor((x * width) / tw) * bpp;
  for (let y = 0; y < th; y++) {
    const srcRow = Math.floor((y * height) / th) * srcStride;
    const dstRow = y * dstStride;
    if (bpp === 3) {
      for (let x = 0; x < tw; x++) {
        const si = srcRow + xMap[x];
        const di = dstRow + x * 3;
        out[di] = pixels[si];
        out[di + 1] = pixels[si + 1];
        out[di + 2] = pixels[si + 2];
      }
    } else {
      for (let x = 0; x < tw; x++) {
        const si = srcRow + xMap[x];
        const di = dstRow + x * 4;
        out[di] = pixels[si];
        out[di + 1] = pixels[si + 1];
        out[di + 2] = pixels[si + 2];
        out[di + 3] = pixels[si + 3];
      }
    }
  }
  return { width: tw, height: th, colorType, bpp, stride: dstStride, pixels: out };
}

export function encodePng({ width, height, colorType, stride, pixels }, { level = 1, filter = 1 } = {}) {
  const ihdr = Buffer.allocUnsafe(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = colorType;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const bpp = colorType === 6 ? 4 : 3;
  const raw = Buffer.allocUnsafe((stride + 1) * height);
  if (filter === 0) {
    // Filter 0 uses native Buffer.copy (~5-10x faster than JS byte loops on 1080p frames).
    for (let y = 0; y < height; y++) {
      const dstOff = y * (stride + 1);
      raw[dstOff] = 0;
      pixels.copy(raw, dstOff + 1, y * stride, (y + 1) * stride);
    }
  } else {
    // Filter type 1 (Sub) compresses small mobile UI screenshots cleanly.
    for (let y = 0; y < height; y++) {
      const srcOff = y * stride;
      const dstOff = y * (stride + 1);
      raw[dstOff] = 1;
      for (let x = 0; x < bpp; x++) raw[dstOff + 1 + x] = pixels[srcOff + x];
      for (let x = bpp; x < stride; x++) raw[dstOff + 1 + x] = (pixels[srcOff + x] - pixels[srcOff + x - bpp]) & 0xff;
    }
  }
  const compressed = zlib.deflateSync(raw, { level });
  return Buffer.concat([PNG_SIG, makeChunk("IHDR", ihdr), makeChunk("IDAT", compressed), makeChunk("IEND", Buffer.alloc(0))]);
}

function blendPixel(img, x, y, r, g, b, a) {
  if (x < 0 || y < 0 || x >= img.width || y >= img.height) return;
  const idx = y * img.stride + x * img.bpp;
  const inv = 1 - a;
  img.pixels[idx] = Math.round(img.pixels[idx] * inv + r * a);
  img.pixels[idx + 1] = Math.round(img.pixels[idx + 1] * inv + g * a);
  img.pixels[idx + 2] = Math.round(img.pixels[idx + 2] * inv + b * a);
}

function drawLabel(img, text, x0, y0, scale = 1) {
  const s = String(text);
  const sc = Math.max(1, Math.trunc(scale));
  const pad = sc;
  const w = s.length * (6 * sc) + pad * 2 - sc;
  const h = 7 * sc + pad * 2;
  const bx = Math.max(0, Math.min(img.width - w, Math.round(x0)));
  const by = Math.max(0, Math.min(img.height - h, Math.round(y0)));
  for (let dy = 0; dy < h; dy++) {
    for (let dx = 0; dx < w; dx++) blendPixel(img, bx + dx, by + dy, 10, 14, 24, 0.80);
  }
  for (let ci = 0; ci < s.length; ci++) {
    const rows = DIGITS_5X7[s[ci]];
    if (!rows) continue;
    const cx = bx + pad + ci * (6 * sc);
    const cy = by + pad;
    for (let ry = 0; ry < 7; ry++) {
      const bits = rows[ry];
      for (let rx = 0; rx < 5; rx++) {
        if ((bits >> (4 - rx)) & 1) {
          for (let sy = 0; sy < sc; sy++) {
            for (let sx = 0; sx < sc; sx++) {
              blendPixel(img, cx + rx * sc + sx, cy + ry * sc + sy, 0, 245, 255, 0.98);
            }
          }
        }
      }
    }
  }
}

export function isBlankTransitionFrame(pngOrDecoded) {
  try {
    const img = isValidDecodedPng(pngOrDecoded) ? pngOrDecoded : decodePngRgb(pngOrDecoded);
    if (!img) return false;
    // Fine 4px interior scan (skip top 8% status bar & bottom 8% nav bar) to detect true
    // solid-color Activity transition blanks without false-flagging minimalist text/button UIs.
    const x0 = Math.floor(img.width * 0.06), x1 = Math.floor(img.width * 0.94);
    const y0 = Math.floor(img.height * 0.08), y1 = Math.floor(img.height * 0.92);
    const step = 4;
    const refIdx = y0 * img.stride + x0 * img.bpp;
    const rr = img.pixels[refIdx], rg = img.pixels[refIdx + 1], rb = img.pixels[refIdx + 2];
    let total = 0, ink = 0;
    for (let y = y0; y < y1; y += step) {
      const rowOff = y * img.stride;
      for (let x = x0; x < x1; x += step) {
        const idx = rowOff + x * img.bpp;
        const diff = Math.abs(img.pixels[idx] - rr) + Math.abs(img.pixels[idx + 1] - rg) + Math.abs(img.pixels[idx + 2] - rb);
        if (diff > 28) ink += 1;
        total += 1;
      }
    }
    if (total === 0) return false;
    // Require near-zero visible ink (<0.15% and <=20 sampled pixels) to classify as a blank frame.
    return ink <= 20 && (ink / total) < 0.0015;
  } catch {
    return false;
  }
}

function cloneDecodedOrDecode(pngBuf, decoded) {
  return isValidDecodedPng(decoded)
    ? { ...decoded, pixels: Buffer.from(decoded.pixels.subarray(0, decoded.stride * decoded.height)) }
    : decodePngRgb(pngBuf);
}

function drawLastTapCrosshair(img, lastTap) {
  if (!lastTap || !Number.isFinite(Number(lastTap.x)) || !Number.isFinite(Number(lastTap.y))) return;
  const tx = Math.max(0, Math.min(img.width - 1, Math.round(Number(lastTap.x))));
  const ty = Math.max(0, Math.min(img.height - 1, Math.round(Number(lastTap.y))));
  for (let d = -18; d <= 18; d++) {
    for (const o of [-1, 0, 1]) {
      blendPixel(img, tx + d, ty + o, 255, o === 0 ? 32 : 255, o === 0 ? 48 : 255, o === 0 ? 0.95 : 0.75);
      blendPixel(img, tx + o, ty + d, 255, o === 0 ? 32 : 255, o === 0 ? 48 : 255, o === 0 ? 0.95 : 0.75);
    }
  }
  for (let dy = -12; dy <= 12; dy++) {
    for (let dx = -12; dx <= 12; dx++) {
      const dist = Math.hypot(dx, dy);
      if (dist >= 9.5 && dist <= 11.8) blendPixel(img, tx + dx, ty + dy, 255, 24, 48, 0.95);
    }
  }
}

export function annotateSomScreenshot(pngBuf, { elements = [], lastTap = null, decoded = null } = {}) {
  try {
    const interactive = Array.isArray(elements)
      ? elements.filter((el) => el && Number.isInteger(el.id) && el.id > 0
          && (el.clickable || el.editable || el.checkable || el.long_clickable || el.role === "button" || el.role === "input" || el.role === "scroll"))
      : [];
    const hasTap = Boolean(lastTap && Number.isFinite(Number(lastTap.x)) && Number.isFinite(Number(lastTap.y)));
    if (!interactive.length && !hasTap) return pngBuf;
    const img = cloneDecodedOrDecode(pngBuf, decoded);
    if (!img) return pngBuf;
    const scale = img.width >= 720 ? 2 : 1;
    for (const el of interactive) {
      const b = Array.isArray(el.bounds) && el.bounds.length === 4 ? el.bounds : null;
      const bx = b ? b[0] : (Number(el.cx) || 0);
      const by = b ? b[1] : (Number(el.cy) || 0);
      if (b) {
        const x1 = Math.max(0, Math.min(img.width - 1, Math.round(b[0])));
        const y1 = Math.max(0, Math.min(img.height - 1, Math.round(b[1])));
        const x2 = Math.max(0, Math.min(img.width - 1, Math.round(b[2])));
        const y2 = Math.max(0, Math.min(img.height - 1, Math.round(b[3])));
        for (let x = x1; x <= x2; x += 2) {
          blendPixel(img, x, y1, 0, 225, 245, 0.55);
          blendPixel(img, x, y2, 0, 225, 245, 0.55);
        }
        for (let y = y1; y <= y2; y += 2) {
          blendPixel(img, x1, y, 0, 225, 245, 0.55);
          blendPixel(img, x2, y, 0, 225, 245, 0.55);
        }
      }
      drawLabel(img, el.id, bx, by, scale);
    }
    if (hasTap) drawLastTapCrosshair(img, lastTap);
    return encodePng(img);
  } catch {
    return pngBuf;
  }
}

export function annotateVisionScreenshot(pngBuf, { gridStep = 100, lastTap = null, useGrid = true, decoded = null } = {}) {
  if (!useGrid) return pngBuf;
  try {
    const img = cloneDecodedOrDecode(pngBuf, decoded);
    if (!img) return pngBuf;
    const step = Math.max(50, Math.min(300, Math.trunc(Number(gridStep) || 100)));
    const labelScale = img.width >= 480 ? 2 : 1;
    const labelH = 7 * labelScale + labelScale * 2;

    // 1. Subtle dashed coordinate grid (cyan with dark shadow so visible on both white and black UIs).
    for (let x = step; x < img.width; x += step) {
      for (let y = 0; y < img.height; y++) {
        if ((y & 7) < 4) {
          blendPixel(img, x, y, 0, 210, 230, 0.34);
          blendPixel(img, x + 1, y, 0, 0, 0, 0.16);
        }
      }
      drawLabel(img, x, x - 9 * labelScale, 2, labelScale);
      drawLabel(img, x, x - 9 * labelScale, img.height - labelH - 2, labelScale);
    }
    for (let y = step; y < img.height; y += step) {
      for (let x = 0; x < img.width; x++) {
        if ((x & 7) < 4) {
          blendPixel(img, x, y, 0, 210, 230, 0.34);
          blendPixel(img, x, y + 1, 0, 0, 0, 0.16);
        }
      }
      drawLabel(img, y, 2, y - Math.floor(labelH / 2), labelScale);
    }

    // 2. High-contrast red crosshair showing exact pixel where the previous tap landed.
    drawLastTapCrosshair(img, lastTap);

    return encodePng(img);
  } catch {
    return pngBuf;
  }
}
