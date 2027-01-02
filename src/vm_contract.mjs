// Single-source-of-truth 5-platform capability matrix, canonical perception/coordinate
// normalization, fuzzy target diagnostics, UI diffing, and cross-platform SoM overlay.

import crypto from "node:crypto";
import { annotateSomScreenshot } from "./png_overlay.mjs";
import { countLogCrashes } from "./vm_verifier.mjs";

export const PLATFORM_CAPABILITIES = Object.freeze({
  android: Object.freeze({
    platform: "android",
    actions: Object.freeze([
      "capabilities", "baseline", "screenshot", "snapshot", "foreground",
      "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
      "type", "key", "hotkey", "button", "launch", "clipboard", "location",
      "logs", "processes", "apps", "network",
      "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
    ]),
    perception: Object.freeze({ ui_tree: "uiautomator", som: true, norm1000: true, viewport_unit: "px" }),
    checkpoint: Object.freeze({ kind: "grpc-live-memory", preserves_memory: true }),
    default_viewport: Object.freeze({ width: 540, height: 960, unit: "px", scale_factor: 1 }),
    notes: Object.freeze(["hotkey supports navigation keys only (home/back/recent/enter/escape/power/volume)"]),
  }),
  ios: Object.freeze({
    platform: "ios",
    actions: Object.freeze([
      "capabilities", "baseline", "screenshot", "snapshot", "foreground",
      "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
      "type", "key", "hotkey", "button", "launch", "clipboard", "location",
      "logs", "processes", "apps", "network",
      "checkpoint", "verify", "record", "batch",
    ]),
    perception: Object.freeze({ ui_tree: "ax-tree", som: true, norm1000: true, viewport_unit: "pt" }),
    checkpoint: Object.freeze({ kind: "x86sim-saved", preserves_memory: false }),
    default_viewport: Object.freeze({ width: 402, height: 874, unit: "pt", scale_factor: 2 }),
    notes: Object.freeze(["exec, file_push, and file_pull are unavailable without an app-container bridge"]),
  }),
  macos: Object.freeze({
    platform: "macos",
    actions: Object.freeze([
      "capabilities", "baseline", "screenshot", "snapshot", "foreground",
      "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
      "type", "key", "hotkey", "button", "launch", "clipboard", "location",
      "logs", "processes", "apps", "network",
      "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
    ]),
    perception: Object.freeze({ ui_tree: "ocr+cgwindowlist", som: true, norm1000: true, viewport_unit: "pt" }),
    checkpoint: Object.freeze({ kind: "x86sim-saved", preserves_memory: false }),
    default_viewport: Object.freeze({ width: 1280, height: 800, unit: "pt", scale_factor: 2 }),
    notes: Object.freeze(["retail macOS merges CGWindowList (@wN) + host Tesseract OCR (@oN); icon-only buttons require vision/SoM"]),
  }),
  windows: Object.freeze({
    platform: "windows",
    actions: Object.freeze([
      "capabilities", "baseline", "screenshot", "snapshot", "foreground",
      "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
      "type", "key", "hotkey", "button", "launch", "clipboard",
      "logs", "processes", "apps", "network",
      "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
    ]),
    perception: Object.freeze({ ui_tree: "uiautomation", som: true, norm1000: true, viewport_unit: "px" }),
    checkpoint: Object.freeze({ kind: "cow-disk-or-qmp", preserves_memory: false }),
    default_viewport: Object.freeze({ width: 1920, height: 1080, unit: "px", scale_factor: 1 }),
    notes: Object.freeze(["location spoofing is unsupported on desktop Windows; apps maps to active GUI processes"]),
  }),
  linux: Object.freeze({
    platform: "linux",
    actions: Object.freeze([
      "capabilities", "baseline", "screenshot", "snapshot", "foreground",
      "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
      "type", "key", "hotkey", "button", "launch", "clipboard",
      "logs", "processes", "apps", "network",
      "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
    ]),
    perception: Object.freeze({ ui_tree: "at-spi2", som: true, norm1000: true, viewport_unit: "px" }),
    checkpoint: Object.freeze({ kind: "cow-disk-or-qmp", preserves_memory: false }),
    default_viewport: Object.freeze({ width: 1920, height: 1080, unit: "px", scale_factor: 1 }),
    notes: Object.freeze(["location spoofing is unsupported on desktop Linux; apps maps to active GUI windows/processes"]),
  }),
});

export function getPlatformCapabilities(platform) {
  return PLATFORM_CAPABILITIES[String(platform || "").toLowerCase()] || null;
}

// Fast zero-dependency header parser for PNG IHDR and JPEG SOF0/SOF2 dimensions.
export function probeImageDimensions(buf, format = "png") {
  if (!Buffer.isBuffer(buf) || buf.length < 24) return { width: 0, height: 0 };
  if (format === "png" || (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47)) {
    if (buf.length >= 24 && buf.toString("ascii", 12, 16) === "IHDR") {
      return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
    }
    return { width: 0, height: 0 };
  }
  if (format === "jpeg" || (buf[0] === 0xff && buf[1] === 0xd8)) {
    let i = 2;
    while (i + 9 < buf.length) {
      if (buf[i] !== 0xff) { i += 1; continue; }
      const marker = buf[i + 1];
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { i += 2; continue; }
      if (marker === 0xd9 || marker === 0xda) break;
      const segLen = buf.readUInt16BE(i + 2);
      if (segLen < 2 || i + 2 + segLen > buf.length) break;
      if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
        return { width: buf.readUInt16BE(i + 7), height: buf.readUInt16BE(i + 5) };
      }
      i += 2 + segLen;
    }
  }
  return { width: 0, height: 0 };
}

export function computeFrameHash(buf) {
  if (!Buffer.isBuffer(buf) || !buf.length) return "";
  return crypto.createHash("sha256").update(buf).digest("hex").slice(0, 16);
}

export function resolveSlotViewport(platform, { lastViewport = null, pixelWidth = 0, pixelHeight = 0 } = {}) {
  const cap = getPlatformCapabilities(platform);
  const def = cap?.default_viewport || { width: 1920, height: 1080, unit: "px", scale_factor: 1 };
  const logicalW = Number(lastViewport?.width) > 0
    ? Number(lastViewport.width)
    : (def.unit === "px" && pixelWidth > 0 ? pixelWidth : def.width);
  const logicalH = Number(lastViewport?.height) > 0
    ? Number(lastViewport.height)
    : (def.unit === "px" && pixelHeight > 0 ? pixelHeight : def.height);
  const scale = (pixelWidth > 0 && logicalW > 0)
    ? Math.round((pixelWidth / logicalW) * 100) / 100
    : def.scale_factor;
  return {
    width: logicalW,
    height: logicalH,
    unit: lastViewport?.unit || def.unit,
    scale_factor: scale > 0 ? scale : def.scale_factor,
    ...(pixelWidth > 0 && pixelHeight > 0 ? { pixel_width: pixelWidth, pixel_height: pixelHeight } : {}),
  };
}

export function normalizeSnapshotElements(elements, platform = "") {
  if (!Array.isArray(elements)) return [];
  return elements.map((el, idx) => {
    if (!el || typeof el !== "object") return null;
    const ref = el.ref || (el.id !== undefined ? `@e${el.id}` : `@e${idx + 1}`);
    const role = String(el.role || el.type || el.class || "element");
    const name = String(el.name || el.text || el.desc || el.title || el.value || el.automation_id || el.id || "").trim();
    let bounds = null;
    if (Array.isArray(el.bounds) && el.bounds.length === 4) {
      bounds = el.bounds.map((v) => Math.round(Number(v) || 0));
    } else if (Number.isFinite(Number(el.x)) && Number.isFinite(Number(el.y)) && Number.isFinite(Number(el.w)) && Number.isFinite(Number(el.h))) {
      const x1 = Math.round(Number(el.x)), y1 = Math.round(Number(el.y));
      bounds = [x1, y1, x1 + Math.round(Number(el.w)), y1 + Math.round(Number(el.h))];
    }
    if (bounds && (bounds[2] <= 0 || bounds[3] <= 0 || bounds[2] <= bounds[0] || bounds[3] <= bounds[1])) {
      return null;
    }
    let cx = Number.isFinite(Number(el.cx)) ? Math.round(Number(el.cx)) : null;
    let cy = Number.isFinite(Number(el.cy)) ? Math.round(Number(el.cy)) : null;
    if ((cx === null || cy === null) && bounds) {
      cx = Math.round((bounds[0] + bounds[2]) / 2);
      cy = Math.round((bounds[1] + bounds[3]) / 2);
    }
    if (!bounds && cx !== null && cy !== null) {
      bounds = [Math.max(0, cx - 18), Math.max(0, cy - 12), cx + 18, cy + 12];
    }
    return {
      ...el,
      ref,
      role,
      name,
      ...(bounds ? { bounds } : {}),
      ...(cx !== null ? { cx } : {}),
      ...(cy !== null ? { cy } : {}),
      ...(platform ? { platform } : {}),
    };
  }).filter(Boolean);
}

export function normalizeForegroundResult(res, platform, viewport = null) {
  if (!res || typeof res !== "object") return res;
  const plat = res.platform || platform;
  let app = String(res.app || res.process || res.bundle_id || res.package || res.wm_class || "").trim();
  let title = String(res.title || res.activity || app || res.header || "").trim();
  if (plat === "windows" && !app && res.ok !== false && Number(res.hwnd) === 0) {
    app = "explorer";
    if (!title) title = "Desktop";
  }
  const bundleId = String(res.bundle_id || res.package || "").trim();
  return {
    ...res,
    platform: plat,
    ...(app ? { app } : {}),
    ...(title ? { title } : {}),
    ...(bundleId ? { bundle_id: bundleId } : {}),
    ...(viewport ? { viewport } : {}),
  };
}

function itemMatchesFilter(item, needleLower) {
  if (typeof item === "string") return item.toLowerCase().includes(needleLower);
  try {
    return JSON.stringify(item).toLowerCase().includes(needleLower);
  } catch {
    return String(item).toLowerCase().includes(needleLower);
  }
}

function parsePositiveLimit(raw, max) {
  if (raw === undefined || raw === null || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return null;
  return Math.max(1, Math.min(max, Math.trunc(n)));
}

function isSystemAppEntry(platform, item) {
  if (!item || typeof item !== "object") return null;
  if (platform === "ios") {
    const kind = String(item.kind || "").toLowerCase();
    const bid = String(item.bundle_id || "");
    return kind === "system" || bid.startsWith("com.apple.");
  }
  if (platform === "macos") {
    const p = String(item.path || "");
    const bid = String(item.bundle_id || "");
    return p.startsWith("/System/") || bid.startsWith("com.apple.");
  }
  if (platform === "windows") {
    const src = String(item.source || "").toLowerCase();
    const p = String(item.path || "").toLowerCase();
    return src === "system" || p.includes("\\windows\\");
  }
  return null;
}

export function normalizeAppsResult(res, platform, opts = {}) {
  if (!res || typeof res !== "object") return res;
  const plat = res.platform || platform;
  let apps = Array.isArray(res.apps) ? res.apps.slice() : null;
  if (!apps) {
    if (Array.isArray(res.packages)) {
      apps = res.packages
        .filter((p) => typeof p === "string" && p.length > 0)
        .map((p) => ({ name: p, package: p }));
    } else if (Array.isArray(res.gui) && res.gui.length > 0) {
      apps = res.gui.slice();
    } else if (Array.isArray(res.top)) {
      apps = res.top.slice();
    } else {
      apps = [];
    }
  }
  const extra = {};
  const scope = String(opts?.scope || "").trim().toLowerCase();
  if ((scope === "third-party" || scope === "system") && plat !== "android") {
    const wantSys = scope === "system";
    if (apps.some((item) => isSystemAppEntry(plat, item) !== null)) {
      apps = apps.filter((item) => isSystemAppEntry(plat, item) === wantSys);
      extra.scope = scope;
    }
  }
  const filter = String(opts?.filter || "").trim();
  if (filter) {
    const needle = filter.toLowerCase();
    apps = apps.filter((item) => itemMatchesFilter(item, needle));
    extra.filter = filter;
  }
  const lim = parsePositiveLimit(opts?.lines ?? opts?.limit, 500);
  if (lim !== null && apps.length > lim) {
    extra.total = apps.length;
    apps = apps.slice(0, lim);
  }
  const count = !Object.keys(extra).length && Array.isArray(res.apps) && Number.isFinite(Number(res.count))
    ? Number(res.count)
    : apps.length;
  return {
    ...res,
    ...extra,
    platform: plat,
    apps,
    count,
  };
}

export function normalizeProcessesResult(res, platform, opts = {}) {
  if (!res || typeof res !== "object") return res;
  const plat = res.platform || platform;
  let processes = Array.isArray(res.processes) ? res.processes.slice() : null;
  if (!processes) {
    processes = [];
    const seenPids = new Set();
    const seenKeys = new Set();
    for (const key of ["gui", "top", "windows"]) {
      if (!Array.isArray(res[key])) continue;
      for (const item of res[key]) {
        if (item && typeof item === "object") {
          const pid = Number(item.pid);
          if (Number.isInteger(pid) && pid > 0) {
            if (seenPids.has(pid)) continue;
            seenPids.add(pid);
          } else {
            const k = `${String(item.name || "")}|${String(item.title || "")}|${String(item.wm_class || "")}`;
            if (k !== "||") {
              if (seenKeys.has(k)) continue;
              seenKeys.add(k);
            }
          }
        }
        processes.push(item);
      }
    }
  }
  const extra = {};
  const filter = String(opts?.filter || "").trim();
  if (filter) {
    const needle = filter.toLowerCase();
    processes = processes.filter((item) => itemMatchesFilter(item, needle));
    extra.filter = filter;
  }
  const lim = parsePositiveLimit(opts?.lines ?? opts?.limit, 500);
  if (lim !== null && processes.length > lim) {
    extra.total = processes.length;
    processes = processes.slice(0, lim);
  }
  const count = !Object.keys(extra).length && Array.isArray(res.processes) && Number.isFinite(Number(res.count))
    ? Number(res.count)
    : processes.length;
  return {
    ...res,
    ...extra,
    platform: plat,
    processes,
    count,
  };
}

export function normalizeLogsResult(res, platform, opts = {}) {
  if (!res || typeof res !== "object") return res;
  const plat = res.platform || platform;
  let entries = Array.isArray(res.entries) ? res.entries.slice() : null;
  if (!entries) {
    const raw = typeof res.logs === "string" ? res.logs : (typeof res.output === "string" ? res.output : "");
    entries = raw ? raw.split(/\r?\n/).filter((l) => l.trim().length > 0) : [];
  }
  const extra = {};
  const filter = String(opts?.filter || "").trim();
  if (filter) {
    const needle = filter.toLowerCase();
    entries = entries.filter((item) => itemMatchesFilter(item, needle));
    extra.filter = filter;
  }
  const lim = parsePositiveLimit(opts?.lines ?? opts?.limit, 200);
  if (lim !== null && entries.length > lim) {
    entries = entries.slice(-lim);
  }
  const count = entries.length;
  const next = {
    ...res,
    ...extra,
    platform: plat,
    entries,
    count,
  };
  if (filter) {
    next.crashes = countLogCrashes({ ok: res.ok !== false, entries }, plat).crashes;
  } else if (res.crashes === undefined || res.crashes === null || !Number.isFinite(Number(res.crashes))) {
    next.crashes = countLogCrashes(next, plat).crashes;
  }
  return next;
}

export function normalizeNetworkResult(res, platform, opts = {}) {
  if (!res || typeof res !== "object") return res;
  const plat = res.platform || platform;
  let connections;
  let synthesized = false;
  if (Array.isArray(res.connections)) {
    connections = res.connections.slice();
  } else if (typeof res.connections === "string") {
    synthesized = true;
    const trimmed = res.connections.trim();
    if (!trimmed) {
      connections = [];
    } else if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed);
        connections = Array.isArray(parsed) ? parsed : (parsed && typeof parsed === "object" ? [parsed] : []);
      } catch {
        connections = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      }
    } else {
      connections = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    }
  } else if (typeof res.output === "string") {
    synthesized = true;
    const trimmed = res.output.trim();
    if (!trimmed || /^no requests\b/i.test(trimmed)) {
      connections = [];
    } else {
      connections = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    }
  } else {
    synthesized = true;
    connections = [];
  }
  const extra = {};
  const filter = String(opts?.filter || "").trim();
  if (filter) {
    const needle = filter.toLowerCase();
    connections = connections.filter((item) => itemMatchesFilter(item, needle));
    extra.filter = filter;
  }
  const lim = parsePositiveLimit(opts?.lines ?? opts?.limit, 500);
  if (lim !== null && connections.length > lim) {
    extra.total = connections.length;
    connections = connections.slice(0, lim);
  }
  const count = !synthesized && !Object.keys(extra).length && Number.isFinite(Number(res.count))
    ? Number(res.count)
    : connections.length;
  return {
    ...res,
    ...extra,
    platform: plat,
    connections,
    count,
  };
}

export function normalizeClipboardResult(res, platform) {
  if (!res || typeof res !== "object") return res;
  return {
    ...res,
    platform: res.platform || platform,
  };
}

export function resolveNorm1000Coords(payload, viewport) {
  if (!payload || String(payload.coord_space || payload.coordSpace || "").toLowerCase() !== "norm1000") {
    return payload;
  }
  const vw = Math.max(1, Number(viewport?.width) || 1000);
  const vh = Math.max(1, Number(viewport?.height) || 1000);
  const scaleX = (v) => (Number.isFinite(Number(v)) ? Math.round((Math.max(0, Math.min(1000, Number(v))) / 1000) * vw) : v);
  const scaleY = (v) => (Number.isFinite(Number(v)) ? Math.round((Math.max(0, Math.min(1000, Number(v))) / 1000) * vh) : v);
  return {
    ...payload,
    ...(payload.x !== undefined ? { x: scaleX(payload.x) } : {}),
    ...(payload.y !== undefined ? { y: scaleY(payload.y) } : {}),
    ...(payload.x1 !== undefined ? { x1: scaleX(payload.x1) } : {}),
    ...(payload.y1 !== undefined ? { y1: scaleY(payload.y1) } : {}),
    ...(payload.x2 !== undefined ? { x2: scaleX(payload.x2) } : {}),
    ...(payload.y2 !== undefined ? { y2: scaleY(payload.y2) } : {}),
    width: vw,
    height: vh,
    _norm1000_applied: true,
  };
}

export function computeUiDiff(prevElements = [], nextElements = []) {
  const sig = (e) => `${String(e?.role || "")}|${String(e?.name || e?.text || "").trim()}`;
  const prevSet = new Set((prevElements || []).map(sig).filter((s) => s !== "|"));
  const nextSet = new Set((nextElements || []).map(sig).filter((s) => s !== "|"));
  const added = [];
  const removed = [];
  for (const el of nextElements || []) {
    const s = sig(el);
    if (s !== "|" && !prevSet.has(s)) {
      added.push({ ref: el.ref, role: el.role, name: el.name || el.text || "", cx: el.cx, cy: el.cy });
    }
  }
  for (const el of prevElements || []) {
    const s = sig(el);
    if (s !== "|" && !nextSet.has(s)) {
      removed.push({ ref: el.ref, role: el.role, name: el.name || el.text || "" });
    }
  }
  return {
    added: added.slice(0, 20),
    removed: removed.slice(0, 20),
    added_count: added.length,
    removed_count: removed.length,
    changed_count: added.length + removed.length,
  };
}

export function rankTargetCandidates(elements, target, limit = 5) {
  if (!Array.isArray(elements) || !elements.length) return [];
  const q = String(target || "").trim().toLowerCase();
  const qTokens = q.split(/[\s/_.:-]+/).filter(Boolean);
  const scored = [];
  for (const el of elements) {
    const label = String(el?.name || el?.text || el?.desc || el?.value || "").trim();
    if (!label) continue;
    const low = label.toLowerCase();
    let score = 0;
    if (low === q) score += 100;
    else if (q && (low.includes(q) || (low.length >= 3 && q.includes(low)))) score += 60;
    for (const tok of qTokens) {
      if (tok.length >= 2 && low.includes(tok)) score += 20;
    }
    if (score === 0) {
      // Fallback: keep top visible labeled elements so agents always see what is on screen.
      score = 1;
    }
    scored.push({
      score,
      item: { ref: el.ref || "", role: el.role || "", name: label.slice(0, 80), cx: el.cx, cy: el.cy },
    });
  }
  scored.sort((a, b) => b.score - a.score);
  const seen = new Set();
  const out = [];
  for (const { item } of scored) {
    const k = `${item.ref}|${item.name}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(item);
    if (out.length >= limit) break;
  }
  return out;
}

export function renderCrossPlatformSom(pngBuf, elements, viewport) {
  if (!Buffer.isBuffer(pngBuf) || !Array.isArray(elements) || !elements.length) return pngBuf;
  const dims = probeImageDimensions(pngBuf, "png");
  if (!dims.width || !dims.height) return pngBuf;
  const sx = viewport?.width > 0 ? dims.width / viewport.width : 1;
  const sy = viewport?.height > 0 ? dims.height / viewport.height : 1;
  const somEls = [];
  let seq = 0;
  for (const el of elements) {
    const b = Array.isArray(el?.bounds) && el.bounds.length === 4 ? el.bounds : null;
    if (!b && (!Number.isFinite(Number(el?.cx)) || !Number.isFinite(Number(el?.cy)))) continue;
    seq += 1;
    const scaledBounds = b
      ? [Math.round(b[0] * sx), Math.round(b[1] * sy), Math.round(b[2] * sx), Math.round(b[3] * sy)]
      : null;
    const cx = Number.isFinite(Number(el.cx)) ? Math.round(Number(el.cx) * sx) : Math.round((scaledBounds[0] + scaledBounds[2]) / 2);
    const cy = Number.isFinite(Number(el.cy)) ? Math.round(Number(el.cy) * sy) : Math.round((scaledBounds[1] + scaledBounds[3]) / 2);
    somEls.push({
      id: seq,
      clickable: true,
      role: "button",
      bounds: scaledBounds || [Math.max(0, cx - 16), Math.max(0, cy - 12), cx + 16, cy + 12],
      cx,
      cy,
    });
    if (somEls.length >= 60) break;
  }
  if (!somEls.length) return pngBuf;
  return annotateSomScreenshot(pngBuf, { elements: somEls });
}
