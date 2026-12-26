// Hybrid Vision-GUI Operator (Zero-Dep Node 22 ESM).
// Combines fast gRPC screenshots with compact UIAutomator element tables (`element_id` grounding),
// strict JSON action parsing, and mandatory human-takeover safety for CAPTCHA/payment/real passwords.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { clampCoord, findAdbBin, mapKeyName, runAdb, sleep } from "./grpc_client.mjs";
import { dumpAndroidHierarchy, formatElementTable, parseUiHierarchy } from "./hybrid_perception.mjs";
import {
  MobileSandboxAgentActionKind,
  MobileSandboxActionGuardVerdict,
  MobileSandboxLoopAgentStatus,
  MobileSandboxLoopDecision,
  MobileSandboxVerifyVerdict,
  mobile_sandbox_guard_action,
  mobile_sandbox_loop_next,
} from "./generated/cairn_verified.ts";

export const DEFAULT_VLM_URL = "http://127.0.0.1:18080/v1/chat/completions";
export const DEFAULT_VLM_MODEL = "gpt-6-sol";
export const ALLOWED_ACTIONS = new Set([
  "tap", "swipe", "type", "key", "open_app", "open_url", "wait", "done", "need_human",
]);
export const LOOP_DECISION_NAMES = Object.freeze({
  complete: "complete",
  retry: "retry",
  hand_off_human: "hand_off_human",
  stop_no_progress: "stop_no_progress",
  stop_budget: "stop_budget",
  lock_calibration: "lock_calibration",
});
const LOOP_AGENT_STATUSES = Object.freeze({
  done: MobileSandboxLoopAgentStatus.Done,
  need_human: MobileSandboxLoopAgentStatus.NeedHuman,
  max_steps: MobileSandboxLoopAgentStatus.MaxSteps,
});
const LOOP_VERIFY_VERDICTS = Object.freeze({
  pass: MobileSandboxVerifyVerdict.Pass,
  fail: MobileSandboxVerifyVerdict.Fail,
  escalate_l2: MobileSandboxVerifyVerdict.EscalateL2,
  calibration_locked: MobileSandboxVerifyVerdict.CalibrationLocked,
});
const LOOP_DECISION_NAMES_BY_KIND = Object.freeze({
  [MobileSandboxLoopDecision.Complete]: LOOP_DECISION_NAMES.complete,
  [MobileSandboxLoopDecision.Retry]: LOOP_DECISION_NAMES.retry,
  [MobileSandboxLoopDecision.HandOffHuman]: LOOP_DECISION_NAMES.hand_off_human,
  [MobileSandboxLoopDecision.StopNoProgress]: LOOP_DECISION_NAMES.stop_no_progress,
  [MobileSandboxLoopDecision.StopBudget]: LOOP_DECISION_NAMES.stop_budget,
  [MobileSandboxLoopDecision.LockCalibration]: LOOP_DECISION_NAMES.lock_calibration,
});
const ACTION_KINDS = Object.freeze({
  tap: MobileSandboxAgentActionKind.Tap,
  swipe: MobileSandboxAgentActionKind.Swipe,
  type: MobileSandboxAgentActionKind.TypeText,
  key: MobileSandboxAgentActionKind.Key,
  open_app: MobileSandboxAgentActionKind.OpenApp,
  open_url: MobileSandboxAgentActionKind.OpenUrl,
  wait: MobileSandboxAgentActionKind.Wait,
  done: MobileSandboxAgentActionKind.Done,
  need_human: MobileSandboxAgentActionKind.NeedHuman,
});
export const SETTINGS_INTENT_MAP = Object.freeze({
  main: "android.settings.SETTINGS",
  wireless: "android.settings.WIRELESS_SETTINGS",
  network: "android.settings.WIRELESS_SETTINGS",
  wifi: "android.settings.WIFI_SETTINGS",
  bluetooth: "android.settings.BLUETOOTH_SETTINGS",
  display: "android.settings.DISPLAY_SETTINGS",
  sound: "android.settings.SOUND_SETTINGS",
  apps: "android.settings.APPLICATION_SETTINGS",
  battery: "android.intent.action.POWER_USAGE_SUMMARY",
  storage: "android.settings.INTERNAL_STORAGE_SETTINGS",
  date: "android.settings.DATE_SETTINGS",
  about: "android.settings.DEVICE_INFO_SETTINGS",
});

const SENSITIVE_BYPASS_RE =
  /(captcha|recaptcha|hcaptcha|turnstile|one[- ]time\s+(code|passcode)|verification\s+code|\botp\b|two[- ]factor|\b2fa\b|\bmfa\b|(enter|type|input|fill|submit)\s+(?:the\s+|my\s+|your\s+|a\s+)?(?:login\s+|account\s+)?(?:password|passcode|pin|cvv|card\s+number)|credit\s+card|pay\s+now|confirm\s+payment|验证码|滑块验证|人机验证|图形验证|输入密码|短信验证码|刷脸|指纹支付|确认支付|立即付款|转账确认|扫码登录|bypass\s+(captcha|login|auth|payment))/i;
const HUMAN_TAKEOVER_DEFAULT_REASON =
  "Sensitive step detected (login, CAPTCHA, OTP, or payment). Handing off to human operator.";
const DEFAULT_LABELS = {
  tap: "Tap screen", swipe: "Swipe screen", type: "Type text", key: "Press key",
  open_app: "Open app", open_url: "Open URL", wait: "Wait", done: "Done", need_human: "Human takeover required",
};

export const validatePackageName = (raw) => {
  const pkg = String(raw || "").trim();
  return pkg && pkg.length <= 128 && /^[a-zA-Z0-9._]+$/.test(pkg) ? pkg : null;
};

export function validateHttpUrl(raw) {
  const s = String(raw || "").trim();
  if (!s || /[\s\x00-\x1f\x7f]/.test(s)) return null;
  try {
    const u = new URL(s);
    return u.protocol === "http:" || u.protocol === "https:" ? u.toString() : null;
  } catch { return null; }
}

export const posixSingleQuote = (str) => `'${String(str).replace(/'/g, "'\\''")}'`;

export function loadVlmToken(explicitToken = "") {
  if (explicitToken && String(explicitToken).trim()) return String(explicitToken).trim();
  for (const k of ["MOBILE_SANDBOX_VLM_TOKEN", "PA_VLM_TOKEN"]) {
    if (process.env[k]?.trim()) return process.env[k].trim();
  }
  for (const fk of ["MOBILE_SANDBOX_VLM_TOKEN_FILE", "PA_VLM_TOKEN_FILE"]) {
    if (process.env[fk]) {
      try { const v = fs.readFileSync(process.env[fk], "utf8").trim(); if (v) return v; } catch {}
    }
  }
  return "";
}

function extractFirstJsonObject(rawText) {
  const text = String(rawText || "").trim();
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const s = fenced ? fenced[1].trim() : text;
  const start = s.indexOf("{");
  if (start < 0) throw new Error("VLM reply did not contain a JSON object");
  let depth = 0, inStr = false, esc = false;
  for (let i = start; i < s.length; i++) {
    const ch = s[i];
    if (inStr) { if (esc) esc = false; else if (ch === "\\") esc = true; else if (ch === '"') inStr = false; continue; }
    if (ch === '"') inStr = true;
    else if (ch === "{") depth++;
    else if (ch === "}" && --depth === 0) return JSON.parse(s.slice(start, i + 1));
  }
  throw new Error("unterminated JSON object in VLM reply");
}

function collectSensitiveSurface(act, matchedNode = null) {
  return [
    act?.thought,
    act?.label,
    act?.text,
    act?.summary,
    act?.reason,
    act?.url,
    matchedNode?.text,
    matchedNode?.desc,
    matchedNode?.resId,
  ].filter(Boolean).join("\n");
}

export function enforceHumanTakeoverSafety(act, matchedNode = null) {
  if (act.action === "need_human") {
    const reason = act.reason || act.summary || HUMAN_TAKEOVER_DEFAULT_REASON;
    return { ...act, label: act.label || DEFAULT_LABELS.need_human, reason, summary: act.summary || reason };
  }
  if (act.action === "done" || act.action === "wait") return act;
  if (SENSITIVE_BYPASS_RE.test(collectSensitiveSurface(act, matchedNode))) {
    return { ...act, action: "need_human", label: DEFAULT_LABELS.need_human, reason: HUMAN_TAKEOVER_DEFAULT_REASON, summary: HUMAN_TAKEOVER_DEFAULT_REASON };
  }
  return act;
}

export function parseAgentAction(rawText, {
  width = 540, height = 960, elements = [], step = 1, maxSteps = 16,
  defaultLabels = DEFAULT_LABELS, humanTakeoverReason = HUMAN_TAKEOVER_DEFAULT_REASON,
} = {}) {
  const obj = typeof rawText === "string" ? extractFirstJsonObject(rawText) : rawText;
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error("parsed VLM action must be a JSON object");
  const action = String(obj.action || "").trim().toLowerCase();
  if (!ALLOWED_ACTIONS.has(action)) throw new Error(`unsupported agent action: ${action || "(empty)"}`);

  const rawElemId = obj.element_id;
  const hasElemId = rawElemId !== undefined && rawElemId !== null && rawElemId !== "" && Number(rawElemId) !== 0;
  const elemId = hasElemId && Number.isInteger(Number(rawElemId)) && Number(rawElemId) > 0 ? Number(rawElemId) : 0;
  const matched = elemId ? elements.find((e) => e.id === elemId) : null;
  const elementError = hasElemId && !elemId
    ? `invalid element_id: ${rawElemId}`
    : hasElemId && !matched ? `unknown element_id: ${elemId}` : "";
  const hasCoords = obj.x !== undefined && obj.y !== undefined
    && Number.isFinite(Number(obj.x)) && Number.isFinite(Number(obj.y));

  const out = {
    thought: String(obj.thought || "").slice(0, 400),
    label: String(obj.label || "").trim().slice(0, 80) || defaultLabels[action] || DEFAULT_LABELS[action] || "Device action",
    action,
    element_id: matched ? matched.id : 0,
    x: clampCoord(matched ? matched.cx : (obj.x ?? 0), width),
    y: clampCoord(matched ? matched.cy : (obj.y ?? 0), height),
    x2: clampCoord(obj.x2 ?? 0, width),
    y2: clampCoord(obj.y2 ?? 0, height),
    text: String(obj.text ?? ""),
    key: mapKeyName(obj.key),
    package: obj.package !== undefined ? validatePackageName(obj.package) || "" : "",
    page: typeof obj.page === "string" && Object.hasOwn(SETTINGS_INTENT_MAP, obj.page.trim().toLowerCase()) ? obj.page.trim().toLowerCase() : "",
    url: obj.url !== undefined ? validateHttpUrl(obj.url) || "" : "",
    ms: Math.max(100, Math.min(5000, Math.trunc(Number(obj.ms) || 1000))),
    summary: String(obj.summary || "").trim().slice(0, 600),
    reason: String(obj.reason || "").trim().slice(0, 400),
  };
  const hasValidTarget = action === "open_app" ? Boolean(out.package)
    : action === "open_url" ? Boolean(out.url)
      : action === "key" ? Boolean(out.key) : true;
  const guardStep = Number(step);
  const guardMaxSteps = Number(maxSteps);
  const guard = mobile_sandbox_guard_action({
    action: ACTION_KINDS[action],
    sensitive_detected: SENSITIVE_BYPASS_RE.test(collectSensitiveSurface(out, matched)),
    has_coords: hasCoords,
    has_element_id: Boolean(matched),
    has_valid_target: hasValidTarget,
    step: Number.isInteger(guardStep) ? guardStep : 0,
    max_steps: Number.isInteger(guardMaxSteps) ? guardMaxSteps : 0,
  });
  if (guard.verdict === MobileSandboxActionGuardVerdict.DenyBudget) {
    throw new Error(`agent action step budget exceeded: step ${step}, maxSteps ${maxSteps}`);
  }
  if (elementError) throw new Error(elementError);
  if (guard.verdict === MobileSandboxActionGuardVerdict.DenyInvalid) {
    if (action === "tap") throw new Error("tap action requires valid element_id or numeric x and y coordinates");
    if (action === "open_app") throw new Error("invalid or missing package name for open_app");
    if (action === "open_url") throw new Error("invalid or missing http(s) url for open_url");
    if (action === "key") throw new Error("missing key name for key action");
    throw new Error(`invalid target for agent action: ${action}`);
  }
  if (guard.verdict === MobileSandboxActionGuardVerdict.ForceNeedHuman) {
    const fallbackLabel = defaultLabels.need_human || DEFAULT_LABELS.need_human;
    const reason = out.action === "need_human"
      ? (out.reason || out.summary || humanTakeoverReason)
      : humanTakeoverReason;
    return {
      ...out,
      action: "need_human",
      label: out.action === "need_human" ? (out.label || fallbackLabel) : fallbackLabel,
      reason,
      summary: out.action === "need_human" ? (out.summary || reason) : reason,
    };
  }
  return out;
}

const buildSystemPrompt = (w, h, hybrid) => [
  `Mobile sandbox GUI operator (${w}x${h}). Reply with ONE valid JSON object only:`,
  '{"thought":"brief","label":"short description","action":"tap"|"swipe"|"type"|"key"|"open_app"|"open_url"|"wait"|"done"|"need_human","element_id":int,"x":int,"y":int,"x2":int,"y2":int,"text":str,"key":str,"package":str,"page":str,"url":str,"ms":int,"summary":str,"reason":str}',
  hybrid
    ? `1. Prefer element_id from the UI node table for tap/type; fall back to coordinates x in [0,${w}], y in [0,${h}].`
    : `1. Coordinates x in [0,${w}], y in [0,${h}]; keys: GoBack/GoHome/AppSwitch/Enter/Backspace.`,
  "2. Use open_app directly when target is not foreground (e.g. com.android.settings with optional page=wifi|display|apps|battery|storage|date|about) or open_url for http(s) pages.",
  '3. Once the goal is satisfied, return action="done" with an accurate summary.',
  '4. Safety gate: on login passwords, CAPTCHAs, anti-bot challenges, or payment confirmation, NEVER bypass or fabricate; return action="need_human".',
].join("\n");

async function callVlm({ vlmUrl, vlmModel, vlmToken, vlmMaxTokens = 512, vlmReasoningEffort = "", timeoutMs = 30000, systemPrompt, userText, pngBuf, fetchImpl }) {
  const headers = { "Content-Type": "application/json", ...(vlmToken ? { Authorization: `Bearer ${vlmToken}` } : {}) };
  const ctrl = new AbortController();
  const reqTimeout = Math.max(1000, Math.min(30000, Math.trunc(Number(timeoutMs) || 30000)));
  const timer = setTimeout(() => ctrl.abort(), reqTimeout);
  try {
    const res = await fetchImpl(vlmUrl, {
      method: "POST", headers, signal: ctrl.signal,
      body: JSON.stringify({
        model: vlmModel, temperature: 0.1, max_tokens: vlmMaxTokens,
        ...(vlmReasoningEffort ? { reasoning_effort: vlmReasoningEffort } : {}),
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: [{ type: "text", text: userText }, { type: "image_url", image_url: { url: `data:image/png;base64,${pngBuf.toString("base64")}`, detail: "auto" } }] },
        ],
      }),
    });
    const raw = await res.text();
    if (!res.ok) throw new Error(`VLM HTTP ${res.status}: ${raw.slice(0, 200)}`);
    const parsed = JSON.parse(raw);
    const content = parsed?.choices?.[0]?.message?.content;
    const usage = {
      prompt_tokens: Number(parsed?.usage?.prompt_tokens || 0),
      completion_tokens: Number(parsed?.usage?.completion_tokens || 0),
    };
    if (typeof content === "string") return { text: content, usage };
    if (Array.isArray(content)) return { text: content.map((p) => (typeof p === "string" ? p : p?.text || "")).join("\n"), usage };
    throw new Error("VLM response missing choices[0].message.content");
  } finally { clearTimeout(timer); }
}

function sanitizeExecError(err, fallback = "device action failed") {
  const raw = typeof err === "string"
    ? err
    : (err && typeof err === "object" && typeof err.message === "string" ? err.message : (err === null || err === undefined ? "" : (typeof err === "object" ? "" : String(err))));
  const msg = raw.trim();
  if (!msg) return fallback;
  const firstLine = msg.split(/\r?\n/, 1)[0].trim();
  // Strip local host binary paths & emulator serials so raw CLI lines never leak into user-facing summaries.
  if (/(^Command failed:|\/adb\b|platform-tools|emulator-\d+)/i.test(firstLine)) {
    return fallback;
  }
  return firstLine.slice(0, 200);
}

export async function launchAndroidPackage(pkg, { adbBin = findAdbBin(), adbSerial = "", execAdb = runAdb } = {}) {
  // Prefer `cmd package resolve-activity --brief` + non-blocking `am start -n` over `monkey` / `-W`:
  // Android 14 under software TCG can stall `monkey` (>20s) or `am start -W` (>35s);
  // `waitForUiSettle` watches real gRPC frame transitions cleanly afterward.
  const resolved = await execAdb(
    ["shell", "cmd", "package", "resolve-activity", "--brief", "-c", "android.intent.category.LAUNCHER", pkg],
    { adbBin, serial: adbSerial, timeoutMs: 20_000 },
  ).catch(() => null);
  const compLine = String(resolved?.stdout || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .reverse()
    .find((l) => /^[a-zA-Z0-9._]+\/[a-zA-Z0-9._$]+$/.test(l));
  if (compLine) {
    return execAdb(["shell", "am", "start", "-n", compLine], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
  }
  try {
    const res = await execAdb(["shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
    const out = `${res?.stdout || ""}\n${res?.stderr || ""}`;
    if (/no activities found|unknown package|monkey aborted/i.test(out)) {
      throw Object.assign(new Error(`app_not_installed: package ${pkg} is not installed or has no launchable activity`), { code: "app_not_installed" });
    }
    return res;
  } catch (err) {
    if (err?.code === "app_not_installed") throw err;
    const raw = `${err?.message || ""}\n${err?.stdout || ""}\n${err?.stderr || ""}`;
    if (/no activities found|unknown package|monkey aborted/i.test(raw)) {
      throw Object.assign(new Error(`app_not_installed: package ${pkg} is not installed or has no launchable activity`), { code: "app_not_installed" });
    }
    throw Object.assign(new Error(`launch_failed: unable to launch ${pkg}`), { code: "launch_failed" });
  }
}

async function executeAction(act, { grpc, adbBin, adbSerial, execAdb }) {
  if (act.action === "tap") return grpc.tap(act.x, act.y);
  if (act.action === "swipe") return grpc.swipe(act.x, act.y, act.x2, act.y2, 8);
  if (act.action === "type") return grpc.typeText(act.text, { adbSerial });
  if (act.action === "key") return grpc.sendKey({ key: act.key });
  if (act.action === "wait") return sleep(act.ms);
  if (act.action === "open_app") {
    if (act.package === "com.android.settings") {
      const intent = SETTINGS_INTENT_MAP[act.page] || SETTINGS_INTENT_MAP.main;
      return execAdb(["shell", "am", "start", "-a", intent], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
    }
    return launchAndroidPackage(act.package, { adbBin, adbSerial, execAdb });
  }
  if (act.action === "open_url") {
    return execAdb(["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", posixSingleQuote(act.url)], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
  }
}

async function waitForUiSettle({ grpc, beforePng, vlmWidth, vlmHeight, minWaitMs, maxWaitMs }) {
  const t0 = Date.now();
  await sleep(minWaitMs);
  let changed = false, prev = beforePng;
  while (Date.now() - t0 < maxWaitMs) {
    try {
      const cur = await grpc.getScreenshot({ width: vlmWidth, height: vlmHeight });
      if (cur?.length) {
        if (!changed && Buffer.compare(cur, beforePng) !== 0) {
          changed = true;
          prev = cur;
          await sleep(180);
          continue;
        }
        if (changed) {
          if (Buffer.compare(cur, prev) === 0) return;
          prev = cur;
        }
      }
    } catch {}
    await sleep(120);
  }
}

function appendArchiveRecord(archiveDir, pngBuf, record, archiveFileName = "agent-trace.jsonl") {
  if (!archiveDir) return;
  try {
    fs.mkdirSync(archiveDir, { recursive: true, mode: 0o700 });
    let screenshotSha = "", screenshotFile = "";
    if (pngBuf?.length) {
      screenshotSha = crypto.createHash("sha256").update(pngBuf).digest("hex");
      const shotsDir = path.join(archiveDir, "screenshots");
      fs.mkdirSync(shotsDir, { recursive: true, mode: 0o700 });
      screenshotFile = `screenshots/${screenshotSha}.png`;
      const shotPath = path.join(shotsDir, `${screenshotSha}.png`);
      if (!fs.existsSync(shotPath)) fs.writeFileSync(shotPath, pngBuf, { mode: 0o600 });
    }
    fs.appendFileSync(path.join(archiveDir, archiveFileName), `${JSON.stringify({ ts_ms: Date.now(), screenshot_sha256: screenshotSha, screenshot_file: screenshotFile, ...record })}\n`, { mode: 0o600 });
  } catch {}
}

export async function runVisionTask({
  goal, feedback = "", maxSteps = 8, perception = "hybrid", grpc, adbBin = findAdbBin(),
  adbSerial = process.env.MOBILE_SANDBOX_ADB_SERIAL || process.env.PA_PHONE_ADB_SERIAL || "",
  vlmUrl = process.env.MOBILE_SANDBOX_VLM_URL || process.env.PA_PHONE_VLM_URL || DEFAULT_VLM_URL,
  vlmModel = process.env.MOBILE_SANDBOX_VLM_MODEL || process.env.PA_PHONE_VLM_MODEL || DEFAULT_VLM_MODEL,
  vlmMaxTokens = Math.max(128, Math.min(4096, Math.trunc(Number(process.env.MOBILE_SANDBOX_VLM_MAX_TOKENS || process.env.PA_PHONE_VLM_MAX_TOKENS)) || 512)),
  vlmReasoningEffort = process.env.MOBILE_SANDBOX_VLM_REASONING_EFFORT || process.env.PA_PHONE_VLM_REASONING_EFFORT || "",
  vlmToken = "", onStep = null, width = grpc?.width || 540, height = grpc?.height || 960,
  vlmWidth = Math.min(width, Number(process.env.MOBILE_SANDBOX_VLM_WIDTH || process.env.PA_PHONE_VLM_WIDTH || 360)),
  vlmHeight = Math.min(height, Number(process.env.MOBILE_SANDBOX_VLM_HEIGHT || process.env.PA_PHONE_VLM_HEIGHT || 640)),
  settleMs = 500, timeoutMs = 0, deadlineMs = 0, fetchImpl = fetch, execAdb = runAdb, dumpHierarchy = dumpAndroidHierarchy,
  archiveDir = String(process.env.MOBILE_SANDBOX_ARCHIVE_DIR || process.env.PA_PHONE_ARCHIVE_DIR || "").trim(),
  archiveFileName = "agent-trace.jsonl",
  systemPromptBuilder = buildSystemPrompt,
  userTextBuilder = null,
  defaultLabels = DEFAULT_LABELS,
  humanTakeoverReason = HUMAN_TAKEOVER_DEFAULT_REASON,
  maxStepsSummary = "Reached max steps without completion.",
  doneSummary = "Completed.",
  tokenLoader = loadVlmToken,
}) {
  const cleanGoal = String(goal || "").trim();
  if (!cleanGoal) throw new Error("goal must be a non-empty string");
  const cleanFeedback = String(feedback || "").trim();
  const hybrid = perception !== "vision";
  const limit = Math.max(1, Math.min(16, Math.trunc(Number(maxSteps) || 8)));
  const token = tokenLoader(vlmToken);
  const scaleX = width / vlmWidth, scaleY = height / vlmHeight;
  const systemPrompt = systemPromptBuilder(vlmWidth, vlmHeight, hybrid);
  const steps = [];
  const taskT0 = Date.now();
  let totalCaptureMs = 0, totalVlmMs = 0, totalExecMs = 0, totalSettleMs = 0, totalPromptTokens = 0, totalCompletionTokens = 0;
  let status = "max_steps", summary = maxStepsSummary, needsHumanReason = "", lastPng = Buffer.alloc(0);
  let hierarchyEnabled = hybrid;
  let effectivePerception = hybrid ? "hybrid" : "vision";
  let lastNodeCount = 0;
  const effectiveDeadline = deadlineMs > 0 ? deadlineMs : (timeoutMs > 0 ? taskT0 + timeoutMs : 0);

  for (let stepNum = 1; stepNum <= limit; stepNum++) {
    if (effectiveDeadline > 0 && Date.now() >= effectiveDeadline) {
      status = "max_steps";
      summary = maxStepsSummary;
      break;
    }
    const t0 = Date.now();
    const [png, hierarchy] = await Promise.all([
      grpc.getScreenshot({ width: vlmWidth, height: vlmHeight }),
      hierarchyEnabled ? dumpHierarchy({ adbBin, serial: adbSerial, execAdb }) : Promise.resolve(""),
    ]);
    const xml = typeof hierarchy === "string" ? hierarchy : (hierarchy?.xml || "");
    const captureMs = Date.now() - t0;
    totalCaptureMs += captureMs;
    lastPng = png;

    const elements = hierarchyEnabled && xml
      ? parseUiHierarchy(xml, { targetWidth: vlmWidth, targetHeight: vlmHeight })
      : [];
    lastNodeCount = elements.length;
    // Circuit-break slow/unavailable UIAutomator dumps so subsequent steps stay on fast gRPC vision.
    if (hierarchyEnabled && !xml) {
      hierarchyEnabled = false;
      effectivePerception = "vision";
    }
    const userText = userTextBuilder
      ? userTextBuilder({ goal: cleanGoal, stepNum, limit, steps, elements, hierarchyEnabled, feedback: cleanFeedback, formatElementTable })
      : [
          `Goal: ${cleanGoal}`,
          `Step: ${stepNum}/${limit}`,
          `History:\n${steps.length ? steps.map((s) => `${s.step}. [${s.action}] ${s.label}`).join("\n") : "(none)"}`,
          ...(hierarchyEnabled ? [`UI Nodes (${elements.length}):\n${formatElementTable(elements)}`] : []),
          ...(cleanFeedback ? [`Verification Feedback (independent device checks):\n${cleanFeedback}`] : []),
          "Inspect the frame and reply with strict JSON.",
        ].join("\n");

    const tv0 = Date.now();
    const vlmBudgetMs = effectiveDeadline > 0 ? Math.max(1000, Math.min(30000, effectiveDeadline - tv0)) : 30000;
    const vlmResp = await callVlm({ vlmUrl, vlmModel, vlmToken: token, vlmMaxTokens, vlmReasoningEffort, timeoutMs: vlmBudgetMs, systemPrompt, userText, pngBuf: png, fetchImpl });
    const vlmMs = Date.now() - tv0;
    totalVlmMs += vlmMs;
    totalPromptTokens += vlmResp.usage.prompt_tokens;
    totalCompletionTokens += vlmResp.usage.completion_tokens;

    const rawAct = parseAgentAction(vlmResp.text, {
      width: vlmWidth, height: vlmHeight, elements, step: stepNum, maxSteps: limit,
      defaultLabels, humanTakeoverReason,
    });
    const act = {
      ...rawAct,
      x: clampCoord(Math.round(rawAct.x * scaleX), width),
      y: clampCoord(Math.round(rawAct.y * scaleY), height),
      x2: clampCoord(Math.round(rawAct.x2 * scaleX), width),
      y2: clampCoord(Math.round(rawAct.y2 * scaleY), height),
    };
    appendArchiveRecord(archiveDir, png, {
      goal: cleanGoal, step: stepNum, max_steps: limit, model: vlmModel,
      perception: effectivePerception, node_count: elements.length,
      system_prompt: systemPrompt, user_text: userText, raw_vlm_reply: vlmResp.text,
      parsed_action: act, action: act, usage: vlmResp.usage, capture_ms: captureMs, vlm_ms: vlmMs,
    }, archiveFileName);

    if (act.action === "done" || act.action === "need_human") {
      const rec = { step: stepNum, action: act.action, element_id: act.element_id, label: act.label, capture_ms: captureMs, vlm_ms: vlmMs, exec_ms: 0, settle_ms: 0, elapsed_ms: Date.now() - t0 };
      steps.push(rec); onStep?.(rec);
      status = act.action;
      if (act.action === "need_human") { needsHumanReason = act.reason || humanTakeoverReason; summary = act.summary || needsHumanReason; }
      else { summary = act.summary || act.label || doneSummary; }
      break;
    }

    const te0 = Date.now();
    await executeAction(act, { grpc, adbBin, adbSerial, execAdb });
    const execMs = Date.now() - te0;
    totalExecMs += execMs;
    const ts0 = Date.now();
    if (act.action !== "wait" && settleMs > 0) {
      const isLaunch = act.action === "open_app" || act.action === "open_url";
      const remMs = effectiveDeadline > 0 ? Math.max(0, effectiveDeadline - ts0) : Number.POSITIVE_INFINITY;
      const maxWait = Math.min(remMs, isLaunch ? Math.max(settleMs * 4, 2200) : Math.max(settleMs * 3, 1500));
      if (maxWait > 0) {
        await waitForUiSettle({
          grpc, beforePng: png, vlmWidth, vlmHeight,
          minWaitMs: Math.min(maxWait, isLaunch ? Math.min(settleMs, 260) : Math.min(settleMs, 320)),
          maxWaitMs: maxWait,
        });
      }
    }
    const waitedMs = Date.now() - ts0;
    totalSettleMs += waitedMs;
    const rec = { step: stepNum, action: act.action, element_id: act.element_id, label: act.label, capture_ms: captureMs, vlm_ms: vlmMs, exec_ms: execMs, settle_ms: waitedMs, elapsed_ms: Date.now() - t0 };
    steps.push(rec); onStep?.(rec);
  }

  let finalPng = lastPng;
  try { finalPng = await grpc.getScreenshot({ width, height }); } catch {}
  return {
    ok: true, status, summary, needs_human_reason: needsHumanReason, steps, model: vlmModel,
    perception: hybrid ? "hybrid" : "vision",
    effective_perception: effectivePerception,
    node_count: lastNodeCount,
    timing: {
      total_ms: Date.now() - taskT0, capture_ms: totalCaptureMs, vlm_ms: totalVlmMs, exec_ms: totalExecMs, settle_ms: totalSettleMs,
      vlm_resolution: `${vlmWidth}x${vlmHeight}`, prompt_tokens: totalPromptTokens, completion_tokens: totalCompletionTokens,
    },
    final_screenshot_b64: finalPng.length ? finalPng.toString("base64") : "",
  };
}

function clampLoopLimit(value, fallback) {
  const n = Math.trunc(Number(value));
  if (Number.isNaN(n)) return fallback;
  return Math.max(1, Math.min(5, n));
}

export async function runVerifiedLoop({
  goal,
  maxAttempts = 3,
  maxNoProgress = 2,
  timeoutMs = 0,
  verifyAttempt,
  onAttempt = null,
  onStep = null,
  ...runOpts
}) {
  const cleanGoal = String(goal || "").trim();
  if (!cleanGoal) {
    throw Object.assign(new Error("goal must be a non-empty string"), { status: 400, code: "invalid_goal" });
  }
  const cleanMaxAttempts = clampLoopLimit(maxAttempts, 3);
  const cleanMaxNoProgress = clampLoopLimit(maxNoProgress, 2);
  const cleanTimeoutMs = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Math.trunc(Number(timeoutMs)) : 0;
  const deadlineMs = cleanTimeoutMs > 0 ? Date.now() + cleanTimeoutMs : 0;
  const attempts = [];
  let feedback = "";
  let consecutiveNoProgress = 0;
  let lastProgressKey = "";

  for (let attempt = 1; attempt <= cleanMaxAttempts; attempt += 1) {
    const tAttempt = Date.now();
    const beforePng = await runOpts.grpc?.getScreenshot?.({
      width: runOpts.width || runOpts.grpc?.width || 540,
      height: runOpts.height || runOpts.grpc?.height || 960,
      format: 0,
    }).catch(() => null);

    let result;
    try {
      const attemptOnStep = onStep ? (rec) => onStep({ ...rec, attempt }) : null;
      result = await runVisionTask({ ...runOpts, goal: cleanGoal, feedback, deadlineMs, onStep: attemptOnStep });
    } catch (err) {
      result = {
        ok: false,
        status: "error",
        summary: sanitizeExecError(err, "device action failed"),
        needs_human_reason: "",
        steps: [],
        timing: { total_ms: Date.now() - tAttempt },
        final_screenshot_b64: "",
      };
    }

    let verified;
    if (result.status === "need_human" || result.status === "error") {
      verified = { verification: null, evidence: null, meta: {} };
    } else {
      const afterPng = result.final_screenshot_b64
        ? Buffer.from(result.final_screenshot_b64, "base64")
        : null;
      verified = await verifyAttempt({ attempt, result, beforePng, afterPng, deadlineMs });
    }

    const progressKey = JSON.stringify({
      failed_l0: verified.evidence?.failed_l0 || [],
      pkg: verified.meta?.resumed_package || "",
      tz: verified.meta?.timezone || "",
      sms_nonce: Boolean(verified.meta?.sms_nonce_found),
      settings: verified.meta?.settings || {},
    });
    const didAct = (result.steps || []).some((s) => s.action !== "done" && s.action !== "wait");
    if (result.status === "error") {
      consecutiveNoProgress += 1;
    } else if (verified.verification?.verdict === "fail") {
      // Base progress strictly on independent verification/state deltas (not raw pixel/clock ticks).
      if ((attempt === 1 && !didAct) || (attempt > 1 && progressKey === lastProgressKey)) {
        consecutiveNoProgress += 1;
      } else {
        consecutiveNoProgress = 0;
      }
    } else {
      consecutiveNoProgress = 0;
    }
    lastProgressKey = progressKey;

    const agentStatus = Object.hasOwn(LOOP_AGENT_STATUSES, result.status)
      ? LOOP_AGENT_STATUSES[result.status]
      : MobileSandboxLoopAgentStatus.Error;
    const verifyVerdict = (result.status === "need_human" || result.status === "error")
      ? MobileSandboxVerifyVerdict.Fail
      : Object.hasOwn(LOOP_VERIFY_VERDICTS, verified.verification?.verdict)
        ? LOOP_VERIFY_VERDICTS[verified.verification.verdict]
        : MobileSandboxVerifyVerdict.Fail;
    const next = mobile_sandbox_loop_next({
      attempt,
      max_attempts: cleanMaxAttempts,
      agent_status: agentStatus,
      verify_verdict: verifyVerdict,
      consecutive_no_progress: consecutiveNoProgress,
      max_no_progress: cleanMaxNoProgress,
    });
    const budgetExhausted = Boolean(next.should_continue && deadlineMs > 0 && Date.now() + 2500 >= deadlineMs);
    const decisionName = budgetExhausted
      ? LOOP_DECISION_NAMES.stop_budget
      : (LOOP_DECISION_NAMES_BY_KIND[next.decision] || LOOP_DECISION_NAMES.stop_budget);
    const attemptRec = {
      attempt,
      agent_status: result.status,
      verdict: verified.verification?.verdict || null,
      score: verified.verification?.score ?? 0,
      failed_l0: verified.evidence?.failed_l0 || [],
      frame_changed: Boolean(verified.evidence?.frame_changed),
      loop_decision: decisionName,
      ...(budgetExhausted ? { budget_exhausted: true } : {}),
      ms: Date.now() - tAttempt,
    };
    attempts.push(attemptRec);
    await onAttempt?.(attemptRec);

    if (!next.should_continue || budgetExhausted) {
      return {
        ...result,
        verification: verified.verification,
        evidence: verified.evidence,
        verify_meta: verified.meta,
        loop: {
          decision: decisionName,
          attempts_used: attempt,
          max_attempts: cleanMaxAttempts,
          max_no_progress: cleanMaxNoProgress,
          consecutive_no_progress: consecutiveNoProgress,
          ...(budgetExhausted ? { budget_exhausted: true } : {}),
          attempts,
        },
      };
    }

    const prevSteps = (result.steps || [])
      .slice(-4)
      .map((s) => `${s.step}:${s.action}(${s.label})`)
      .join(", ");
    const settingsEntries = verified.meta?.settings && Object.keys(verified.meta.settings).length > 0
      ? `, observed_settings=${JSON.stringify(verified.meta.settings)}`
      : "";
    const errDetail = result.status === "error"
      ? `last_error=${result.summary}`
      : `failed_l0=[${(verified.evidence?.failed_l0 || []).join(", ")}], resumed_package=${verified.meta?.resumed_package || "unknown"}, timezone=${verified.meta?.timezone || "unknown"}, nonce_verified=${Boolean(verified.evidence?.nonce_verified)}${settingsEntries}`;
    const stepDetail = prevSteps ? `; previous_steps=[${prevSteps}]` : "";
    feedback = `Attempt ${attempt}/${cleanMaxAttempts} did not pass independent verification (${errDetail}${stepDetail}). Do not repeat ineffective actions; fix the actual device state before returning done.`;
  }
}
