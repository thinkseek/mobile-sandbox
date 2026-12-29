// Hybrid perception layer combining fast gRPC frames with compact UIAutomator node tables
// (eliminates blind coordinate guessing while preserving low token overhead and frame-hash skipping).

import crypto from "node:crypto";
import { runAdb } from "./grpc_client.mjs";

const ATTR_RE = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
const BOUNDS_RE = /^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$/;

function decodeXmlEntities(s) {
  return String(s || "").replace(/&(?:#(\d+)|#x([0-9a-fA-F]+)|(quot|apos|lt|gt|amp));/g, (match, dec, hex, named) => {
    if (dec !== undefined) {
      const cp = Number(dec);
      return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    if (hex !== undefined) {
      const cp = parseInt(hex, 16);
      return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    if (named === "quot") return '"';
    if (named === "apos") return "'";
    if (named === "lt") return "<";
    if (named === "gt") return ">";
    if (named === "amp") return "&";
    return match;
  });
}

function findXmlTagEnd(raw, startIdx) {
  let quote = "";
  for (let i = startIdx; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      return i;
    }
  }
  return -1;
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
    const end = findXmlTagEnd(raw, idx + 6);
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

/**
 * Extracts full, untruncated `text` and `content-desc` strings from every UIAutomator
 * `<node ...>` for evidence verification (never bounded by the 120-node / 64-char action view).
 */
export function extractAllUiText(xml, { maxChars = 512 * 1024 } = {}) {
  const raw = String(xml || "");
  if (raw.length > maxChars * 4) {
    return { text: "", nodeCount: 0, truncated: true };
  }
  const parts = [];
  let len = 0;
  let nodeCount = 0;
  let tagStart = 0;
  while (true) {
    const idx = raw.indexOf("<node ", tagStart);
    if (idx < 0) break;
    const end = findXmlTagEnd(raw, idx + 6);
    if (end < 0) {
      return { text: parts.join("\n"), nodeCount, truncated: true };
    }
    tagStart = end + 1;
    nodeCount += 1;

    ATTR_RE.lastIndex = 0;
    const slice = raw.slice(idx + 6, end);
    let m;
    while ((m = ATTR_RE.exec(slice)) !== null) {
      if (m[1] !== "text" && m[1] !== "content-desc") continue;
      const val = decodeXmlEntities(m[2]).trim();
      if (!val) continue;
      if (len + val.length + 1 > maxChars) {
        return { text: parts.join("\n"), nodeCount, truncated: true };
      }
      parts.push(val);
      len += val.length + 1;
    }
  }
  const hasHierarchyRoot = /<hierarchy\b/i.test(raw) && /<\/hierarchy\s*>/i.test(raw);
  const daemonTruncated = !hasHierarchyRoot || /<hierarchy\b[^>]*\btruncated="true"/i.test(raw);
  return { text: parts.join("\n"), nodeCount, truncated: daemonTruncated };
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

const DEFAULT_DUMP_TIMEOUT_MS = 1800;
const FILE_DUMP_TIMEOUT_MS = Number(process.env.MOBILE_SANDBOX_UI_FILE_MS) || 12000;
const RECOVERY_DUMP_TIMEOUT_MS = Number(process.env.MOBILE_SANDBOX_UI_RECOVERY_MS) || 25000;
const UI_DUMP_REMOTE_FILE = "/data/local/tmp/ms-ui.xml";
// Remember serials (e.g. Android 14 emulators) where `uiautomator dump /dev/tty` fails so
// subsequent steps go straight to the fast file dump instead of burning 1.8s on every turn.
const STDOUT_UNSUPPORTED_SERIALS = new Set();

export function resetUiDumpCache(serial = "") {
  if (serial) STDOUT_UNSUPPORTED_SERIALS.delete(String(serial));
  else STDOUT_UNSUPPORTED_SERIALS.clear();
}

function extractHierarchyXml(stdout) {
  const text = String(stdout || "");
  const hier = text.indexOf("<hierarchy");
  if (hier < 0) return "";
  const decl = text.indexOf("<?xml");
  const off = decl >= 0 && decl < hier ? decl : hier;
  return text.slice(off);
}

async function execUiDump(execAdb, shellCommand, { adbBin, serial, timeoutMs }) {
  const { stdout, stderr } = await execAdb(
    ["exec-out", "sh", "-c", shellCommand],
    { adbBin, serial, timeoutMs },
  );
  const xml = extractHierarchyXml(stdout);
  return { xml, stderr: String(stderr || "") };
}

/**
 * Dumps the current UI hierarchy with a bounded two-strategy fallback:
 * 1. fast `uiautomator dump --compressed /dev/tty` straight to stdout (short timeout; skipped
 *    on subsequent turns for serials where stdout is known unsupported, e.g. Android 14);
 * 2. write to a private device file (stale file removed first so a failed
 *    dump can never be followed by a stale hierarchy `cat`) with a longer
 *    timeout;
 * 3. if the instrumentation appears wedged (typical after an `exec-out`
 *    timeout leaves `uiautomator` running), kill it and retry once.
 *
 * Returns `{ xml, method, attempts, latency_ms }`. `xml` is "" on total failure.
 */
export async function dumpAndroidHierarchyDetailed({
  adbBin, serial = "", timeoutMs = DEFAULT_DUMP_TIMEOUT_MS,
  fileTimeoutMs = FILE_DUMP_TIMEOUT_MS, recoveryTimeoutMs = RECOVERY_DUMP_TIMEOUT_MS,
  preferFile = false,
  execAdb = runAdb,
} = {}) {
  const startedAt = Date.now();
  const attempts = [];
  const serialKey = String(serial || "").trim();
  const record = (method, timeout, xml, error) => {
    attempts.push({
      method, timeout_ms: timeout, ok: Boolean(xml), bytes: xml.length,
      error: error ? String(error?.message || error).slice(0, 200) : "",
    });
  };
  const fileDumpCmd = [
    `rm -f ${UI_DUMP_REMOTE_FILE}`,
    `uiautomator dump --compressed ${UI_DUMP_REMOTE_FILE} >/dev/null 2>&1 || uiautomator dump ${UI_DUMP_REMOTE_FILE} >/dev/null 2>&1`,
    `cat ${UI_DUMP_REMOTE_FILE} 2>/dev/null`,
  ].join("; ");

  const skipStdout = Boolean(preferFile) || (serialKey && STDOUT_UNSUPPORTED_SERIALS.has(serialKey));

  // 1) Fast path: XML on stdout.
  if (!skipStdout) {
    try {
      const { xml, stderr } = await execUiDump(
        execAdb, "uiautomator dump --compressed /dev/tty 2>/dev/null",
        { adbBin, serial, timeoutMs },
      );
      if (xml) {
        record("stdout", timeoutMs, xml);
        return { xml, method: "stdout", attempts, latency_ms: Date.now() - startedAt };
      }
      record("stdout", timeoutMs, xml, new Error(stderr.trim() || "empty hierarchy output"));
    } catch (err) {
      record("stdout", timeoutMs, "", err);
    }
  }

  // 2) File path with a longer budget (cold TCG dumps can take >10 s).
  try {
    const { xml, stderr } = await execUiDump(execAdb, fileDumpCmd, { adbBin, serial, timeoutMs: fileTimeoutMs });
    if (xml) {
      if (serialKey && !skipStdout) STDOUT_UNSUPPORTED_SERIALS.add(serialKey);
      record("file", fileTimeoutMs, xml);
      return { xml, method: "file", attempts, latency_ms: Date.now() - startedAt };
    }
    record("file", fileTimeoutMs, xml, new Error(stderr.trim() || "empty hierarchy file"));
  } catch (err) {
    record("file", fileTimeoutMs, "", err);
  }

  // 3) Recover a wedged uiautomator instrumentation, then retry the file dump once.
  // Bracket regex avoids pkill matching its own `sh -c` wrapper command line.
  try {
    await execAdb(["shell", "pkill", "-f", "[u]iautomator"], { adbBin, serial, timeoutMs: 3000 });
  } catch { /* best effort */ }
  try {
    const { xml, stderr } = await execUiDump(
      execAdb, `sleep 2; ${fileDumpCmd}`,
      { adbBin, serial, timeoutMs: recoveryTimeoutMs },
    );
    if (xml) {
      record("file_after_reset", recoveryTimeoutMs, xml);
      return { xml, method: "file_after_reset", attempts, latency_ms: Date.now() - startedAt };
    }
    record("file_after_reset", recoveryTimeoutMs, xml, new Error(stderr.trim() || "empty hierarchy after reset"));
  } catch (err) {
    record("file_after_reset", recoveryTimeoutMs, "", err);
  }

  return { xml: "", method: "failed", attempts, latency_ms: Date.now() - startedAt };
}

export async function dumpAndroidHierarchy(options = {}) {
  const { xml } = await dumpAndroidHierarchyDetailed(options);
  return xml;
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
