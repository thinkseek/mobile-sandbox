// Hybrid perception layer combining fast gRPC frames with compact UIAutomator node tables
// (eliminates blind coordinate guessing while preserving low token overhead and frame-hash skipping).

import crypto from "node:crypto";
import { runAdb } from "./grpc_client.mjs";

const ATTR_RE = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
const BOUNDS_RE = /^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$/;

function decodeXmlEntities(s) {
  return String(s || "")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)));
}

export function frameDigest(buf) {
  return crypto.createHash("sha256").update(buf || Buffer.alloc(0)).digest("hex").slice(0, 16);
}

/**
 * Parses Android UIAutomator XML into a compact list of interactive/labeled elements.
 * Scales bounds to `(targetWidth, targetHeight)` when `sourceWidth/sourceHeight` differ.
 */
export function parseUiHierarchy(xml, {
  maxElements = 60,
  sourceWidth = 0,
  sourceHeight = 0,
  targetWidth = 0,
  targetHeight = 0,
} = {}) {
  const nodes = [];
  const raw = String(xml || "");
  if (sourceWidth <= 0 || sourceHeight <= 0) {
    const rootBounds = raw.match(/<node\b[^>]*\bbounds="\[0,0\]\[(\d+),(\d+)\]"/);
    if (rootBounds) {
      sourceWidth = Number(rootBounds[1]);
      sourceHeight = Number(rootBounds[2]);
    }
  }
  const sx = sourceWidth > 0 && targetWidth > 0 ? targetWidth / sourceWidth : 1;
  const sy = sourceHeight > 0 && targetHeight > 0 ? targetHeight / sourceHeight : 1;
  let tagStart = 0;
  while (nodes.length < maxElements) {
    const idx = raw.indexOf("<node ", tagStart);
    if (idx < 0) break;
    const end = raw.indexOf(">", idx);
    if (end < 0) break;
    tagStart = end + 1;

    const attrs = Object.create(null);
    ATTR_RE.lastIndex = 0;
    const slice = raw.slice(idx + 6, end);
    let m;
    while ((m = ATTR_RE.exec(slice)) !== null) attrs[m[1]] = decodeXmlEntities(m[2]);

    const bm = BOUNDS_RE.exec(attrs.bounds || "");
    if (!bm) continue;
    const x1 = Number(bm[1]), y1 = Number(bm[2]), x2 = Number(bm[3]), y2 = Number(bm[4]);
    if (x2 <= x1 || y2 <= y1) continue;

    const text = (attrs.text || "").trim();
    const desc = (attrs["content-desc"] || "").trim();
    const resId = (attrs["resource-id"] || "").trim().split("/").pop() || "";
    const clickable = attrs.clickable === "true";
    const editable = attrs.class === "android.widget.EditText" || attrs.editable === "true";
    const scrollable = attrs.scrollable === "true";
    if (!text && !desc && !clickable && !editable) continue;

    const cx = Math.round(((x1 + x2) / 2) * sx);
    const cy = Math.round(((y1 + y2) / 2) * sy);
    nodes.push({
      id: nodes.length + 1,
      text: text.slice(0, 64),
      desc: desc.slice(0, 64),
      res_id: resId.slice(0, 48),
      role: editable ? "input" : scrollable ? "scroll" : clickable ? "button" : "text",
      clickable,
      editable,
      cx,
      cy,
      bounds: [Math.round(x1 * sx), Math.round(y1 * sy), Math.round(x2 * sx), Math.round(y2 * sy)],
    });
  }
  return nodes;
}

export function formatElementTable(elements, maxChars = 2400) {
  if (!Array.isArray(elements) || !elements.length) return "(no interactive accessibility nodes)";
  const lines = [];
  let len = 0;
  for (const el of elements) {
    const label = el.text || el.desc || el.res_id || el.role;
    const extra = el.text && el.desc && el.desc !== el.text ? ` (${el.desc})` : "";
    const line = `[${el.id}] ${el.role} "${label}"${extra} @(${el.cx},${el.cy})`;
    if (len + line.length + 1 > maxChars) break;
    lines.push(line);
    len += line.length + 1;
  }
  return lines.join("\n");
}

export async function dumpAndroidHierarchy({ adbBin, serial = "", timeoutMs = 1800, execAdb = runAdb } = {}) {
  try {
    const { stdout } = await execAdb(
      ["exec-out", "sh", "-c", "uiautomator dump /dev/tty 2>/dev/null || (uiautomator dump /data/local/tmp/ms-ui.xml >/dev/null 2>&1 && cat /data/local/tmp/ms-ui.xml)"],
      { adbBin, serial, timeoutMs },
    );
    const start = stdout.indexOf("<?xml");
    const alt = stdout.indexOf("<hierarchy");
    const off = start >= 0 ? start : alt;
    return off >= 0 ? stdout.slice(off) : "";
  } catch {
    return "";
  }
}

export class FrameChangeTracker {
  constructor() { this.lastHash = ""; }
  check(buf) {
    const hash = frameDigest(buf);
    const changed = hash !== this.lastHash;
    this.lastHash = hash;
    return { hash, changed };
  }
}
