// Hybrid perception layer combining fast gRPC frames with compact UIAutomator node tables
// (eliminates blind coordinate guessing while preserving low token overhead and frame-hash skipping).

import crypto from "node:crypto";
import { runAdb } from "./grpc_client.mjs";

const ATTR_RE = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
const BOUNDS_RE = /^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$/;
const SENSITIVE_NODE_BYPASS_RE =
  /(captcha|recaptcha|hcaptcha|turnstile|one[- ]time\s+(code|passcode)|verification\s+code|\botp\b|two[- ]factor|\b2fa\b|\bmfa\b|(enter|type|input|fill|submit)\s+(?:the\s+|my\s+|your\s+|a\s+)?(?:login\s+|account\s+)?(?:password|passcode|pin|cvv|card\s+number)|credit\s+card|pay\s+now|confirm\s+payment|验证码|滑块验证|人机验证|图形验证|输入密码|短信验证码|刷脸|指纹支付|确认支付|立即付款|转账确认|扫码登录|bypass\s+(captcha|login|auth|payment))/i;
const CREDENTIAL_FIELD_RE = /\b(password|passcode|pwd|pin|cvv|otp)\b/i;
const BENIGN_CREDENTIAL_HELPER_RE =
  /\b(forgot|reset|recover|show|hide|toggle|reveal|view)\s+(?:my\s+|your\s+)?(?:password|passcode|pin)\b/i;
const SENSITIVE_XML_FAST_RE =
  /password="true"|password|passcode|passwd|pwd|pin|cvv|otp|captcha|recaptcha|hcaptcha|turnstile|one[- ]time|two[- ]factor|2fa|mfa|credit\s+card|pay\s+now|confirm\s+payment|verification\s+code|验证码|滑块验证|人机验证|图形验证|密码|支付|付款|转账|刷脸|扫码登录/i;

export function normalizeCredentialIdentifier(str) {
  return String(str || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[/_.:-]+/g, " ");
}

export function isSensitiveUiNode(node, action = "") {
  if (!node) return false;
  if (node.password === true || node.sensitive === true) return true;
  const rawResId = node.res_id || node.resId || "";
  const idText = normalizeCredentialIdentifier(rawResId);
  const labelText = [node.text, node.desc].filter(Boolean).join(" ");
  const normLabel = normalizeCredentialIdentifier(labelText);
  const combined = [labelText, rawResId, idText].filter(Boolean).join("\n");
  if (SENSITIVE_NODE_BYPASS_RE.test(combined)) return true;
  if (CREDENTIAL_FIELD_RE.test(idText) || CREDENTIAL_FIELD_RE.test(normLabel)) {
    const isEditable = node.editable === true || node.role === "input";
    const isBenignTap = action === "tap" && !isEditable
      && (BENIGN_CREDENTIAL_HELPER_RE.test(normLabel) || BENIGN_CREDENTIAL_HELPER_RE.test(idText));
    if (!isBenignTap) return true;
  }
  return false;
}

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
 * Hashes interior screen pixels (skipping the top 8% Android status bar: clock, battery, icons)
 * when given a decoded RGB/RGBA frame, avoiding false frame-change signals on clock ticks.
 */
export function interiorFrameDigest(decodedOrBuf) {
  if (
    decodedOrBuf && typeof decodedOrBuf === "object" && !Buffer.isBuffer(decodedOrBuf)
    && Buffer.isBuffer(decodedOrBuf.pixels)
    && Number.isInteger(decodedOrBuf.height) && decodedOrBuf.height > 0
    && Number.isInteger(decodedOrBuf.stride) && decodedOrBuf.stride > 0
    && decodedOrBuf.pixels.length >= decodedOrBuf.stride * decodedOrBuf.height
  ) {
    const y0 = Math.floor(decodedOrBuf.height * 0.08);
    return frameDigest(decodedOrBuf.pixels.subarray(y0 * decodedOrBuf.stride, decodedOrBuf.height * decodedOrBuf.stride));
  }
  return frameDigest(decodedOrBuf);
}

function resolveHierarchyScale(raw, { sourceWidth = 0, sourceHeight = 0, targetWidth = 0, targetHeight = 0 } = {}) {
  const explicitSource = sourceWidth > 0 && sourceHeight > 0;
  let xmlW = 0, xmlH = 0;
  for (const rm of raw.matchAll(/<node\b[^>]*\bbounds="\[0,0\]\[(\d+),(\d+)\]"/g)) {
    const rw = Number(rm[1]), rh = Number(rm[2]);
    if (rw * rh > xmlW * xmlH) { xmlW = rw; xmlH = rh; }
  }
  if (!explicitSource) {
    if (xmlW > 0 && xmlH > 0) {
      sourceWidth = xmlW;
      sourceHeight = xmlH;
    }
  } else if (
    (xmlW > sourceWidth && xmlH > sourceHeight)
    || (xmlW >= sourceHeight && xmlH >= sourceWidth && (xmlW > sourceWidth || xmlH > sourceHeight))
  ) {
    sourceWidth = xmlW;
    sourceHeight = xmlH;
  }
  const clipBounds = explicitSource && sourceWidth > 0 && sourceHeight > 0;
  const sx = sourceWidth > 0 && targetWidth > 0 ? targetWidth / sourceWidth : 1;
  const sy = sourceHeight > 0 && targetHeight > 0 ? targetHeight / sourceHeight : 1;
  return { sourceWidth, sourceHeight, clipBounds, sx, sy };
}

/**
 * Scans the full UIAutomator XML (without maxElements/scanCap truncation) for all `password="true"`
 * and credential-labeled nodes so coordinate/focus safety gates cannot be bypassed on dense screens.
 */
export function extractPasswordNodes(xml, {
  sourceWidth = 0,
  sourceHeight = 0,
  targetWidth = 0,
  targetHeight = 0,
} = {}) {
  const raw = String(xml || "");
  if (!raw || !SENSITIVE_XML_FAST_RE.test(raw)) return [];
  const { sourceWidth: sw, sourceHeight: sh, clipBounds, sx, sy } = resolveHierarchyScale(raw, {
    sourceWidth, sourceHeight, targetWidth, targetHeight,
  });
  const out = [];
  let pos = 0;
  while (pos < raw.length) {
    const nextOpen = raw.indexOf("<node ", pos);
    if (nextOpen < 0) break;
    const end = findXmlTagEnd(raw, nextOpen + 6);
    if (end < 0) break;
    pos = end + 1;
    const selfClosing = raw[end - 1] === "/";
    const slice = raw.slice(nextOpen + 6, selfClosing ? end - 1 : end);
    if (!SENSITIVE_XML_FAST_RE.test(slice)) continue;
    const attrs = Object.create(null);
    ATTR_RE.lastIndex = 0;
    let m;
    while ((m = ATTR_RE.exec(slice)) !== null) attrs[m[1]] = decodeXmlEntities(m[2]);
    const password = attrs.password === "true";
    const rawText = (attrs.text || "").trim();
    const rawDesc = (attrs["content-desc"] || "").trim();
    const resId = (attrs["resource-id"] || "").trim().split("/").pop() || "";
    const editable = attrs.class === "android.widget.EditText" || attrs.editable === "true";
    const rawCandidate = {
      text: rawText.slice(0, 64),
      desc: rawDesc.slice(0, 64),
      res_id: resId.slice(0, 48),
      editable,
      focused: attrs.focused === "true",
      password,
    };
    const sensitive = password || isSensitiveUiNode(rawCandidate);
    if (!sensitive) continue;
    const maskSecret = password || editable;
    const candidate = {
      ...rawCandidate,
      text: maskSecret ? "" : rawCandidate.text,
      desc: maskSecret ? "" : rawCandidate.desc,
      sensitive: maskSecret,
    };
    const bm = BOUNDS_RE.exec(attrs.bounds || "");
    if (!bm) continue;
    const x1 = Number(bm[1]), y1 = Number(bm[2]), x2 = Number(bm[3]), y2 = Number(bm[4]);
    const offScreen = x2 <= 0 || y2 <= 0 || (clipBounds && (x1 >= sw || y1 >= sh));
    if (x2 <= x1 || y2 <= y1 || offScreen) continue;
    const cx1 = clipBounds ? Math.max(0, Math.min(sw, x1)) : Math.max(0, x1);
    const cy1 = clipBounds ? Math.max(0, Math.min(sh, y1)) : Math.max(0, y1);
    const cx2 = clipBounds ? Math.max(0, Math.min(sw, x2)) : x2;
    const cy2 = clipBounds ? Math.max(0, Math.min(sh, y2)) : y2;
    out.push({
      ...candidate,
      bounds: [Math.round(cx1 * sx), Math.round(cy1 * sy), Math.round(cx2 * sx), Math.round(cy2 * sy)],
    });
  }
  return out;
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
  const raw = String(xml || "");
  const resolved = resolveHierarchyScale(raw, { sourceWidth, sourceHeight, targetWidth, targetHeight });
  sourceWidth = resolved.sourceWidth;
  sourceHeight = resolved.sourceHeight;
  const { clipBounds, sx, sy } = resolved;

  // Lightweight tree scan so clickable empty wrappers + single child label collapse cleanly.
  const entries = [];
  const stack = [];
  const scanCap = Math.max(maxElements * 8, 500);
  let pos = 0;
  while (pos < raw.length && entries.length < scanCap) {
    const nextOpen = raw.indexOf("<node ", pos);
    const nextClose = raw.indexOf("</node>", pos);
    if (nextClose >= 0 && (nextOpen < 0 || nextClose < nextOpen)) {
      if (stack.length) stack.pop();
      pos = nextClose + 7;
      continue;
    }
    if (nextOpen < 0) break;
    const end = findXmlTagEnd(raw, nextOpen + 6);
    if (end < 0) break;
    pos = end + 1;
    const selfClosing = raw[end - 1] === "/";
    const slice = raw.slice(nextOpen + 6, selfClosing ? end - 1 : end);

    const attrs = Object.create(null);
    ATTR_RE.lastIndex = 0;
    let m;
    while ((m = ATTR_RE.exec(slice)) !== null) attrs[m[1]] = decodeXmlEntities(m[2]);

    const bm = BOUNDS_RE.exec(attrs.bounds || "");
    let entry = null;
    if (bm) {
      const x1 = Number(bm[1]), y1 = Number(bm[2]), x2 = Number(bm[3]), y2 = Number(bm[4]);
      const offScreen = x2 <= 0 || y2 <= 0
        || (clipBounds && (x1 >= sourceWidth || y1 >= sourceHeight));
      if (x2 > x1 && y2 > y1 && !offScreen) {
        const password = attrs.password === "true";
        const rawText = (attrs.text || "").trim();
        const rawDesc = (attrs["content-desc"] || "").trim();
        const resId = (attrs["resource-id"] || "").trim().split("/").pop() || "";
        const clickable = attrs.clickable === "true";
        const editable = attrs.class === "android.widget.EditText" || attrs.editable === "true";
        const maskSecret = password || (editable && isSensitiveUiNode({
          password, text: rawText, desc: rawDesc, res_id: resId, editable,
        }));
        const text = maskSecret ? "" : rawText;
        const desc = maskSecret ? "" : rawDesc;
        const scrollable = attrs.scrollable === "true";
        const enabled = attrs.enabled !== "false";
        const checkable = attrs.checkable === "true";
        const checked = attrs.checked === "true";
        const selected = attrs.selected === "true";
        const focused = attrs.focused === "true";
        const longClickable = attrs["long-clickable"] === "true";
        const interactive = clickable || editable || scrollable || checkable || longClickable;
        if (text || desc || interactive) {
          const cx1 = clipBounds ? Math.max(0, Math.min(sourceWidth, x1)) : Math.max(0, x1);
          const cy1 = clipBounds ? Math.max(0, Math.min(sourceHeight, y1)) : Math.max(0, y1);
          const cx2 = clipBounds ? Math.max(0, Math.min(sourceWidth, x2)) : x2;
          const cy2 = clipBounds ? Math.max(0, Math.min(sourceHeight, y2)) : y2;
          const cx = Math.round(((cx1 + cx2) / 2) * sx);
          const cy = Math.round(((cy1 + cy2) / 2) * sy);
          entry = {
            order: entries.length,
            interactive,
            isEmptyWrapper: (clickable || checkable || longClickable) && !editable && !scrollable && !text && !desc,
            childLabels: [],
            hasInteractiveChild: false,
            dropped: false,
            node: {
              id: 0,
              text: text.slice(0, 64),
              desc: desc.slice(0, 64),
              res_id: resId.slice(0, 48),
              role: editable ? "input" : scrollable ? "scroll" : (clickable || checkable || longClickable) ? "button" : "text",
              clickable,
              editable,
              scrollable,
              enabled,
              checkable,
              checked,
              selected,
              focused,
              long_clickable: longClickable,
              password,
              sensitive: maskSecret,
              cx,
              cy,
              bounds: [Math.round(cx1 * sx), Math.round(cy1 * sy), Math.round(cx2 * sx), Math.round(cy2 * sy)],
            },
          };
          entries.push(entry);
          // Track direct/nested child labels under nearest open empty clickable wrapper.
          for (let i = stack.length - 1; i >= 0; i -= 1) {
            const anc = stack[i];
            if (!anc) continue;
            if (interactive) anc.hasInteractiveChild = true;
            if (anc.isEmptyWrapper) {
              if (!interactive && (text || desc)) anc.childLabels.push(entry);
              break;
            }
          }
        }
      }
    }
    if (!selfClosing) stack.push(entry);
  }

  // Collapse clickable empty wrapper + single non-interactive child label into one node.
  for (const e of entries) {
    if (e.isEmptyWrapper && !e.hasInteractiveChild && e.childLabels.length === 1) {
      const child = e.childLabels[0];
      e.node.text = child.node.text;
      e.node.desc = child.node.desc;
      if (!e.node.res_id && child.node.res_id) e.node.res_id = child.node.res_id;
      if (child.node.password) e.node.password = true;
      if (child.node.sensitive) e.node.sensitive = true;
      child.dropped = true;
    }
  }

  // Prioritize interactive nodes over static labels before hitting maxElements, preserving document order.
  const active = entries.filter((e) => !e.dropped);
  const interactiveList = active.filter((e) => e.interactive);
  const staticList = active.filter((e) => !e.interactive);
  const selected = interactiveList.length >= maxElements
    ? interactiveList.slice(0, maxElements)
    : [...interactiveList, ...staticList.slice(0, maxElements - interactiveList.length)];
  selected.sort((a, b) => a.order - b.order);
  return selected.map((e, i) => ({ ...e.node, id: i + 1 }));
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
    let isPassword = false;
    let isEditable = false;
    let resId = "";
    let nodeText = "";
    let nodeDesc = "";
    while ((m = ATTR_RE.exec(slice)) !== null) {
      if (m[1] === "password") isPassword = decodeXmlEntities(m[2]) === "true";
      else if (m[1] === "editable") isEditable = isEditable || decodeXmlEntities(m[2]) === "true";
      else if (m[1] === "class") isEditable = isEditable || decodeXmlEntities(m[2]) === "android.widget.EditText";
      else if (m[1] === "resource-id") resId = decodeXmlEntities(m[2]).trim().split("/").pop() || "";
      else if (m[1] === "text") nodeText = decodeXmlEntities(m[2]).trim();
      else if (m[1] === "content-desc") nodeDesc = decodeXmlEntities(m[2]).trim();
    }
    if (isPassword || (isEditable && isSensitiveUiNode({
      password: false, text: nodeText, desc: nodeDesc, res_id: resId, editable: true,
    }))) continue;
    for (const val of [nodeText, nodeDesc]) {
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
    const flags = [
      el.checked ? "[checked]" : "",
      el.selected ? "[selected]" : "",
      el.focused ? "[focused]" : "",
      el.enabled === false ? "[disabled]" : "",
    ].filter(Boolean).join(" ");
    const line = `[${el.id}] ${el.role} "${label}"${extra}${flags ? ` ${flags}` : ""} @(${el.cx},${el.cy})`;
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
const STDOUT_FAILURE_COUNTS = new Map();
const STDOUT_UNSUPPORTED_RE = /\/dev\/tty|not supported|permission denied|unknown option|no such file|inaccessible/i;

export function resetUiDumpCache(serial = "") {
  if (serial) {
    const key = String(serial);
    STDOUT_UNSUPPORTED_SERIALS.delete(key);
    STDOUT_FAILURE_COUNTS.delete(key);
  } else {
    STDOUT_UNSUPPORTED_SERIALS.clear();
    STDOUT_FAILURE_COUNTS.clear();
  }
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
  let stdoutErr = null;
  if (!skipStdout) {
    try {
      const { xml, stderr } = await execUiDump(
        execAdb, "uiautomator dump --compressed /dev/tty 2>/dev/null",
        { adbBin, serial, timeoutMs },
      );
      if (xml) {
        if (serialKey) STDOUT_FAILURE_COUNTS.delete(serialKey);
        record("stdout", timeoutMs, xml);
        return { xml, method: "stdout", attempts, latency_ms: Date.now() - startedAt };
      }
      stdoutErr = new Error(stderr.trim() || "empty hierarchy output");
      record("stdout", timeoutMs, xml, stdoutErr);
    } catch (err) {
      stdoutErr = err;
      record("stdout", timeoutMs, "", err);
    }
  }

  // 2) File path with a longer budget (cold TCG dumps can take >10 s).
  try {
    const { xml, stderr } = await execUiDump(execAdb, fileDumpCmd, { adbBin, serial, timeoutMs: fileTimeoutMs });
    if (xml) {
      if (serialKey && !skipStdout) {
        const msg = String(stdoutErr?.message || "");
        if (STDOUT_UNSUPPORTED_RE.test(msg)) {
          STDOUT_UNSUPPORTED_SERIALS.add(serialKey);
          STDOUT_FAILURE_COUNTS.delete(serialKey);
        } else {
          const nextCount = (STDOUT_FAILURE_COUNTS.get(serialKey) || 0) + 1;
          if (nextCount >= 2) {
            STDOUT_UNSUPPORTED_SERIALS.add(serialKey);
            STDOUT_FAILURE_COUNTS.delete(serialKey);
          } else {
            STDOUT_FAILURE_COUNTS.set(serialKey, nextCount);
          }
        }
      }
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
