// Hybrid Vision-GUI Operator (Zero-Dep Node 22 ESM).
// Combines fast gRPC screenshots with compact UIAutomator element tables (`element_id` grounding),
// strict JSON action parsing, and mandatory human-takeover safety for CAPTCHA/payment/real passwords.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { clampCoord, findAdbBin, mapKeyName, runAdb, sleep } from "./grpc_client.mjs";
import { clearFocusedText, listPackages, openAndroidUrl, posixSingleQuote } from "./driver_android.mjs";
import { UiHierarchyDaemon, fastHierarchyEnabled, resolveHierarchyDumper } from "./fast_hierarchy.mjs";
import {
  dumpAndroidHierarchy,
  extractPasswordNodes,
  formatElementTable,
  interiorFrameDigest,
  isSensitiveUiNode,
  normalizeCredentialIdentifier,
  parseUiHierarchy,
} from "./hybrid_perception.mjs";
import { annotateSomScreenshot, annotateVisionScreenshot, decodePngRgb, encodePng, isBlankTransitionFrame } from "./png_overlay.mjs";
import { extractJsonObjectSlice } from "./verifier.mjs";
import {
  MobileSandboxAgentActionKind,
  MobileSandboxActionGuardVerdict,
  MobileSandboxLoopAgentStatus,
  MobileSandboxLoopDecision,
  MobileSandboxVerifyVerdict,
  mobile_sandbox_guard_action,
  mobile_sandbox_loop_next,
} from "./generated/cairn_verified.ts";

export { posixSingleQuote };

export const DEFAULT_VLM_URL = "http://127.0.0.1:18080/v1/chat/completions";
export const DEFAULT_VLM_MODEL = "gpt-6-sol";
export const DEFAULT_KV_CACHE_MAX_TURNS = 10;
const DEFAULT_RELAY_HOST = String(process.env.MOBILE_SANDBOX_RELAY_HOST || "").trim().toLowerCase();
const TRUTHY_RE = /^(1|true|on|yes)$/i;
const KV_PAYLOAD_SYM = Symbol("kvPayload");
const KV_CARRYOVER_SYM = Symbol("kvCarryover");
const IS_KV_CACHE_FETCH = Symbol("isKvCacheFetch");

export function createKvCacheState() {
  return {
    sessionId: crypto.randomUUID(),
    systemContent: null,
    history: [],
    windowStep: 0,
    promptTokens: 0,
    cachedTokens: 0,
    warmPromptTokens: 0,
    warmCachedTokens: 0,
    completionTokens: 0,
    lastTurn: null,
    pendingCommit: false,
  };
}

function isSuperRelayUrl(url) {
  try {
    const h = new URL(String(url)).hostname.toLowerCase();
    const extra = String(process.env.MOBILE_SANDBOX_RELAY_HOSTS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    return h.startsWith("super-relay.") || (Boolean(DEFAULT_RELAY_HOST) && h === DEFAULT_RELAY_HOST) || extra.includes(h);
  } catch {
    return false;
  }
}

export function kvCacheEnabled(explicit) {
  if (typeof explicit === "boolean") return explicit;
  if (explicit !== undefined && explicit !== null && String(explicit).trim() !== "") {
    return TRUTHY_RE.test(String(explicit).trim());
  }
  return TRUTHY_RE.test(String(process.env.MOBILE_SANDBOX_KV_CACHE || "").trim());
}

export function isReasoningTokenModel(model) {
  return /^(?:gpt-|o[134]\b)/i.test(String(model || ""));
}

export function buildVlmChatPayload({
  model,
  messages = null,
  systemPrompt = undefined,
  userText = "",
  pngBuf = null,
  imageDetail = "auto",
  maxTokens = 512,
  temperature = 0.1,
  reasoningEffort = "",
  metadata = null,
} = {}) {
  let resolvedMessages;
  if (Array.isArray(messages)) {
    resolvedMessages = messages;
  } else {
    resolvedMessages = [];
    if (typeof systemPrompt === "string") resolvedMessages.push({ role: "system", content: systemPrompt });
    const userContent = pngBuf && pngBuf.length
      ? [
          { type: "text", text: userText },
          { type: "image_url", image_url: { url: `data:image/png;base64,${pngBuf.toString("base64")}`, detail: imageDetail } },
        ]
      : userText;
    resolvedMessages.push({ role: "user", content: userContent });
  }
  const payload = { model };
  if (isReasoningTokenModel(model)) {
    payload.max_completion_tokens = maxTokens;
  } else {
    payload.temperature = temperature;
    payload.max_tokens = maxTokens;
  }
  if (reasoningEffort) payload.reasoning_effort = reasoningEffort;
  payload.messages = resolvedMessages;
  if (metadata && typeof metadata === "object" && !Array.isArray(metadata)) {
    payload.metadata = metadata;
  }
  return payload;
}

function extractAssistantText(respJson) {
  const content = respJson?.choices?.[0]?.message?.content;
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map((p) => (typeof p === "string" ? p : p?.text || "")).join("\n");
  return null;
}

function extractVlmUsage(respJson) {
  const pt = Number(respJson?.usage?.prompt_tokens || 0);
  const rawCt = Number(respJson?.usage?.prompt_tokens_details?.cached_tokens ?? respJson?.usage?.cached_tokens ?? 0);
  const ct = Number.isFinite(pt) && pt > 0 && Number.isFinite(rawCt) && rawCt > 0 ? Math.min(pt, rawCt) : 0;
  const comp = Number(respJson?.usage?.completion_tokens || 0);
  return {
    prompt_tokens: Number.isFinite(pt) && pt > 0 ? pt : 0,
    cached_tokens: ct,
    completion_tokens: Number.isFinite(comp) && comp > 0 ? comp : 0,
  };
}

function prependUserNote(userMsg, note) {
  if (!note) return userMsg;
  if (typeof userMsg?.content === "string") {
    return { ...userMsg, content: `${note}\n${userMsg.content}` };
  }
  if (Array.isArray(userMsg?.content)) {
    let injected = false;
    const content = userMsg.content.map((part) => {
      if (!injected && part?.type === "text" && typeof part.text === "string") {
        injected = true;
        return { ...part, text: `${note}\n${part.text}` };
      }
      return part;
    });
    if (!injected) content.unshift({ type: "text", text: note });
    return { ...userMsg, content };
  }
  return userMsg;
}

export function createKvCacheFetch(baseFetch, { cacheState, maxTurns = DEFAULT_KV_CACHE_MAX_TURNS }) {
  const fn = async (url, opts) => {
    const prebuilt = opts?.[KV_PAYLOAD_SYM];
    const isJsonPost = opts?.method === "POST" && (prebuilt || typeof opts?.body === "string");
    if (!isJsonPost) return baseFetch(url, opts);
    let parsed;
    if (prebuilt && typeof prebuilt === "object" && !Array.isArray(prebuilt)) {
      parsed = { ...prebuilt };
    } else {
      try { parsed = JSON.parse(opts.body); } catch { return baseFetch(url, opts); }
    }
    if (
      !parsed || typeof parsed !== "object" || Array.isArray(parsed)
      || !Array.isArray(parsed.messages) || parsed.messages.length !== 2
      || parsed.messages[0]?.role !== "system"
      || parsed.messages[1]?.role !== "user"
    ) {
      return baseFetch(url, prebuilt ? { ...opts, body: JSON.stringify(parsed) } : opts);
    }
    const sysContent = parsed.messages[0].content;
    const needsRollover = cacheState.systemContent !== null
      && (sysContent !== cacheState.systemContent || cacheState.history.length >= maxTurns * 2);
    const activeHistory = needsRollover ? [] : cacheState.history;
    const activeWindowStep = needsRollover ? 0 : cacheState.windowStep;
    const activeSessionId = needsRollover
      ? (cacheState.pendingSessionId || (cacheState.pendingSessionId = crypto.randomUUID()))
      : cacheState.sessionId;
    let nextUserMsg = parsed.messages[1];
    if (needsRollover && typeof opts?.[KV_CARRYOVER_SYM] === "string" && opts[KV_CARRYOVER_SYM]) {
      nextUserMsg = prependUserNote(nextUserMsg, opts[KV_CARRYOVER_SYM]);
    }
    parsed.messages = [
      { role: "system", content: sysContent },
      ...activeHistory,
      nextUserMsg,
    ];
    let nextHeaders = opts.headers;
    if (isSuperRelayUrl(url)) {
      const hdrs = new Headers(opts?.headers || {});
      hdrs.set("x-session-id", activeSessionId);
      nextHeaders = Object.fromEntries(hdrs.entries());
      const curMeta = parsed.metadata && typeof parsed.metadata === "object" && !Array.isArray(parsed.metadata)
        ? parsed.metadata
        : {};
      parsed.metadata = { ...curMeta, user_id: activeSessionId };
    }
    const res = await baseFetch(url, { ...opts, headers: nextHeaders, body: JSON.stringify(parsed) });
    if (!res?.ok) return res;
    const raw = await res.text();
    let respJson = null;
    try { respJson = JSON.parse(raw); } catch {}
    const assistantText = extractAssistantText(respJson) || "";
    if (assistantText) {
      const usage = extractVlmUsage(respJson);
      cacheState.lastTurn = {
        userMsg: nextUserMsg,
        assistantText,
        pt: usage.prompt_tokens,
        ct: usage.cached_tokens,
        comp: usage.completion_tokens,
        windowStep: activeWindowStep + 1,
        resetHistory: needsRollover,
        nextSystemContent: sysContent,
        nextSessionId: activeSessionId,
      };
      cacheState.pendingCommit = true;
    }
    return {
      ok: res.ok,
      status: res.status,
      headers: res.headers,
      body: null,
      async text() { return raw; },
      async json() { return JSON.parse(raw); },
    };
  };
  fn[IS_KV_CACHE_FETCH] = true;
  return fn;
}

function commitKvTurn(cacheState) {
  if (!cacheState?.pendingCommit || !cacheState.lastTurn) return;
  const { userMsg, assistantText, pt, ct, comp = 0, windowStep, resetHistory, nextSystemContent, nextSessionId } = cacheState.lastTurn;
  if (resetHistory) {
    cacheState.history = [];
    cacheState.sessionId = nextSessionId;
    cacheState.pendingSessionId = null;
  }
  if (nextSystemContent !== undefined) cacheState.systemContent = nextSystemContent;
  cacheState.history.push(userMsg, { role: "assistant", content: assistantText });
  cacheState.windowStep = windowStep;
  cacheState.promptTokens += pt;
  cacheState.cachedTokens += ct;
  cacheState.completionTokens = (cacheState.completionTokens || 0) + comp;
  if (windowStep >= 2) {
    cacheState.warmPromptTokens += pt;
    cacheState.warmCachedTokens += ct;
  }
  cacheState.lastTurn = null;
  cacheState.pendingCommit = false;
}

function discardKvTurn(cacheState) {
  if (!cacheState) return;
  if (cacheState.pendingCommit && cacheState.lastTurn) {
    const { pt, ct, comp = 0, windowStep } = cacheState.lastTurn;
    cacheState.promptTokens += pt;
    cacheState.cachedTokens += ct;
    cacheState.completionTokens = (cacheState.completionTokens || 0) + comp;
    if (windowStep >= 2) {
      cacheState.warmPromptTokens += pt;
      cacheState.warmCachedTokens += ct;
    }
  }
  cacheState.lastTurn = null;
  cacheState.pendingCommit = false;
}
export const ALLOWED_ACTIONS = new Set([
  "tap", "long_press", "swipe", "type", "clear_text", "key", "open_app", "open_url", "wait", "done", "need_human",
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
  long_press: MobileSandboxAgentActionKind.Tap,
  swipe: MobileSandboxAgentActionKind.Swipe,
  type: MobileSandboxAgentActionKind.TypeText,
  clear_text: MobileSandboxAgentActionKind.TypeText,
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
const CREDENTIAL_MEMORY_RE = /\b(password|passcode|pwd|cvv|otp)\b|\bpin(?:\s*[:=#]|\s+(?:code|number|entry)\b)/i;
const HUMAN_TAKEOVER_DEFAULT_REASON =
  "Sensitive step detected (login, CAPTCHA, OTP, or payment). Handing off to human operator.";
const DEFAULT_LABELS = {
  tap: "Tap screen", long_press: "Long press", swipe: "Swipe screen", type: "Type text", clear_text: "Clear text",
  key: "Press key", open_app: "Open app", open_url: "Open URL", wait: "Wait", done: "Done", need_human: "Human takeover required",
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
  const extracted = extractJsonObjectSlice(s, { rejectArrayPrefix: false });
  if (!extracted.found) {
    if (extracted.reason === "unterminated") throw new Error("unterminated JSON object in VLM reply");
    throw new Error("VLM reply did not contain a JSON object");
  }
  return JSON.parse(extracted.slice);
}

function collectSensitiveSurface(act, matchedNode = null) {
  const rawResId = matchedNode?.res_id || matchedNode?.resId || "";
  const normResId = rawResId ? normalizeCredentialIdentifier(rawResId) : "";
  return [
    act?.thought,
    act?.label,
    act?.text,
    act?.memory,
    act?.summary,
    act?.reason,
    act?.url,
    matchedNode?.text,
    matchedNode?.desc,
    rawResId,
    normResId,
  ].filter(Boolean).join("\n");
}

function isSensitiveAction(act, matchedNode = null) {
  if (matchedNode && isSensitiveUiNode(matchedNode, act?.action)) return true;
  if (SENSITIVE_BYPASS_RE.test(collectSensitiveSurface(act, matchedNode))) return true;
  if (act?.memory && (CREDENTIAL_MEMORY_RE.test(act.memory) || CREDENTIAL_MEMORY_RE.test(normalizeCredentialIdentifier(act.memory)))) return true;
  return false;
}

function parseOptionalBool(v, fieldName) {
  if (v === undefined || v === null || v === "") return false;
  if (typeof v === "boolean") return v;
  if (v === 1 || (typeof v === "string" && /^(true|1)$/i.test(v.trim()))) return true;
  if (v === 0 || (typeof v === "string" && /^(false|0)$/i.test(v.trim()))) return false;
  throw new Error(`invalid boolean for ${fieldName}: ${v}`);
}

export function parseAgentAction(rawText, {
  width = 540, height = 960, elements = [], sensitiveNodes = [], step = 1, maxSteps = 16,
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

  const hasNonZeroCoords = hasCoords && (Number(obj.x) > 0 || Number(obj.y) > 0);
  const out = {
    thought: String(obj.thought || "").slice(0, 400),
    label: String(obj.label || "").trim().slice(0, 80) || defaultLabels[action] || DEFAULT_LABELS[action] || "Device action",
    action,
    element_id: matched ? matched.id : 0,
    matched_text_len: matched && typeof matched.text === "string" ? matched.text.length : -1,
    focus_target: Boolean(matched) || hasNonZeroCoords,
    x: clampCoord(matched ? matched.cx : (obj.x ?? 0), width),
    y: clampCoord(matched ? matched.cy : (obj.y ?? 0), height),
    x2: clampCoord(obj.x2 ?? 0, width),
    y2: clampCoord(obj.y2 ?? 0, height),
    text: String(obj.text ?? ""),
    replace: parseOptionalBool(obj.replace, "replace"),
    submit: parseOptionalBool(obj.submit, "submit"),
    key: mapKeyName(obj.key),
    package: obj.package !== undefined ? validatePackageName(obj.package) || "" : "",
    page: typeof obj.page === "string" && Object.hasOwn(SETTINGS_INTENT_MAP, obj.page.trim().toLowerCase()) ? obj.page.trim().toLowerCase() : "",
    url: obj.url !== undefined ? validateHttpUrl(obj.url) || "" : "",
    ms: Math.max(100, Math.min(5000, Math.trunc(Number(obj.ms) || (action === "long_press" ? 750 : 1000)))),
    memory: typeof obj.memory === "string" ? obj.memory.trim().slice(0, 1500) : "",
    summary: String(obj.summary || "").trim().slice(0, 600),
    reason: String(obj.reason || "").trim().slice(0, 400),
  };
  const hasValidTarget = action === "open_app" ? Boolean(out.package)
    : action === "open_url" ? Boolean(out.url)
      : action === "key" ? Boolean(out.key) : true;
  let hitSensitiveNode = false;
  if (action === "tap" || action === "long_press" || action === "type" || action === "clear_text") {
    const candidateNodes = sensitiveNodes.length ? [...elements, ...sensitiveNodes] : elements;
    const isCoordTargeted = action === "type" || action === "clear_text" ? out.focus_target : (Boolean(matched) || hasCoords);
    let containing = [];
    if (isCoordTargeted) {
      containing = candidateNodes
        .filter((e) => Array.isArray(e?.bounds) && e.bounds.length === 4
          && out.x >= e.bounds[0] && out.x <= e.bounds[2] && out.y >= e.bounds[1] && out.y <= e.bounds[3])
        .sort((a, b) => ((a.bounds[2] - a.bounds[0]) * (a.bounds[3] - a.bounds[1])) - ((b.bounds[2] - b.bounds[0]) * (b.bounds[3] - b.bounds[1])));
      hitSensitiveNode = containing.some((n) => isSensitiveAction(out, n));
    }
    const targetsSafeInput = isCoordTargeted && action === "type"
      && containing.some((n) => (n.editable === true || n.role === "input") && !isSensitiveAction(out, n));
    if (!hitSensitiveNode && (action === "clear_text" || (action === "type" && !targetsSafeInput))) {
      hitSensitiveNode = candidateNodes.some((e) => e?.focused === true && isSensitiveAction(out, e));
    }
  }
  const guardStep = Number(step);
  const guardMaxSteps = Number(maxSteps);
  const guard = mobile_sandbox_guard_action({
    action: ACTION_KINDS[action],
    sensitive_detected: isSensitiveAction(out, matched) || hitSensitiveNode,
    has_coords: hasCoords,
    has_element_id: Boolean(matched),
    has_valid_target: hasValidTarget,
    step: Number.isInteger(guardStep) ? guardStep : 0,
    max_steps: Number.isInteger(guardMaxSteps) ? guardMaxSteps : 0,
  });
  if (guard.verdict === MobileSandboxActionGuardVerdict.DenyBudget) {
    throw Object.assign(new Error(`agent action step budget exceeded: step ${step}, maxSteps ${maxSteps}`), { code: "step_budget_exceeded" });
  }
  if (elementError) throw new Error(elementError);
  if (guard.verdict === MobileSandboxActionGuardVerdict.DenyInvalid) {
    if (action === "tap" || action === "long_press") throw new Error(`${action} action requires valid element_id or numeric x and y coordinates`);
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

// Static, unified system prompt so hybrid <-> vision fallback never invalidates the KV-cache prefix.
const buildSystemPrompt = (w, h, _hybrid) => [
  `Mobile sandbox GUI operator (${w}x${h}). Reply with ONE valid JSON object only:`,
  '{"thought":"brief","label":"short description","action":"tap"|"long_press"|"swipe"|"type"|"clear_text"|"key"|"open_app"|"open_url"|"wait"|"done"|"need_human","element_id":int,"x":int,"y":int,"x2":int,"y2":int,"text":str,"replace":bool,"submit":bool,"key":str,"package":str,"page":str,"url":str,"ms":int,"memory":"updated working notes","summary":str,"reason":str}',
  `1. Grounding: when UI Nodes and [id] SoM badges are shown on the frame, prefer element_id for tap/long_press/type; otherwise (or when falling back to coordinates) use x in [0,${w}], y in [0,${h}] reading the 100px labeled cyan coordinate grid (and red crosshair marking your previous tap when shown). If a target toggle/row is clipped near the bottom edge (y > ${Math.round(h * 0.88)}), swipe up once to center it before tapping. Keys: GoBack/GoHome/AppSwitch/Enter/Backspace.`,
  "2. Use open_app with an EXACT package from Installed Apps (or com.android.settings with optional page=network|wifi|bluetooth|display|sound|apps|battery|storage|date|about — prefer page=... over manual scrolling inside Settings) or open_url for http(s) pages.",
  "3. FAST FORM FILLING & MEMORY: pass x,y (or element_id) directly inside action=\"type\" to tap-focus AND enter text in ONE step (avoid separate tap + type); only set replace:true when overwriting NON-EMPTY existing text. Keep your full structured checklist/extracted values in `memory` across app switches. Use `submit:true` for Enter and `long_press` for context/multi-select menus.",
  '4. Do NOT emit needless "wait" steps when the screen is already loaded or unchanged; take a concrete UI action. Once EVERY part of the goal is satisfied and saved, return action="done" with an accurate summary.',
  '5. Safety gate: when the task or active flow requires login passwords, CAPTCHAs, anti-bot challenges, OTP entry, or payment confirmation, NEVER bypass or fabricate; return action="need_human". Ignore unrelated passive notification banners when executing benign tasks.',
].join("\n");

function parseRetryDelayMs(res, rawBody, attempt) {
  const retryAfter = Number(res?.headers?.get?.("retry-after"));
  if (Number.isFinite(retryAfter) && retryAfter > 0) return Math.min(30_000, retryAfter * 1000);
  const m = String(rawBody || "").match(/in\s+(\d+)\s*s/i);
  if (m) return Math.min(30_000, (Number(m[1]) + 1) * 1000);
  return Math.min(15_000, 1500 * (attempt + 1));
}

async function callVlm({ vlmUrl, vlmModel, vlmToken, vlmMaxTokens = 512, vlmReasoningEffort = "", timeoutMs = 30000, deadlineMs = 0, systemPrompt, userText, pngBuf, carryoverNote = "", fetchImpl }) {
  const headers = { "Content-Type": "application/json", ...(vlmToken ? { Authorization: `Bearer ${vlmToken}` } : {}) };
  const payloadObj = buildVlmChatPayload({
    model: vlmModel,
    systemPrompt,
    userText,
    pngBuf,
    imageDetail: "auto",
    maxTokens: vlmMaxTokens,
    temperature: 0.1,
    reasoningEffort: vlmReasoningEffort,
  });
  const isKvFetch = Boolean(fetchImpl?.[IS_KV_CACHE_FETCH]);
  const serializedBody = isKvFetch ? null : JSON.stringify(payloadObj);
  let transportRetries = 0;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let reqTimeout;
    if (deadlineMs > 0) {
      const remBudget = deadlineMs - Date.now();
      if (remBudget <= 0) throw new Error("VLM deadline exceeded");
      reqTimeout = Math.max(1, Math.min(30000, Math.trunc(remBudget)));
    } else {
      reqTimeout = Math.max(1000, Math.min(30000, Math.trunc(Number(timeoutMs) || 30000)));
    }
    let timedOut = false;
    const ctrl = new AbortController();
    const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, reqTimeout);
    let res, raw;
    try {
      const reqOpts = isKvFetch
        ? { method: "POST", headers, signal: ctrl.signal, [KV_PAYLOAD_SYM]: payloadObj, ...(carryoverNote ? { [KV_CARRYOVER_SYM]: carryoverNote } : {}) }
        : { method: "POST", headers, signal: ctrl.signal, body: serializedBody };
      res = await fetchImpl(vlmUrl, reqOpts);
      raw = await res.text();
    } catch (err) {
      const errSig = `${err?.name || ""} ${err?.code || ""} ${err?.cause?.code || ""} ${err?.message || ""}`;
      const isTransientTransport = !(timedOut && deadlineMs <= 0)
        && /ECONNRESET|ETIMEDOUT|ECONNREFUSED|EPIPE|fetch failed|AbortError/i.test(errSig);
      const remAfter = deadlineMs > 0 ? deadlineMs - Date.now() : Number.POSITIVE_INFINITY;
      if (isTransientTransport && transportRetries < 1 && attempt < 2 && remAfter > 2000) {
        transportRetries += 1;
        await sleep(Math.min(500, Math.max(50, remAfter - 1500)));
        continue;
      }
      throw err;
    } finally { clearTimeout(timer); }
    if (!res.ok) {
      if ((res.status === 429 || res.status === 502 || res.status === 503) && attempt < 2) {
        const waitMs = parseRetryDelayMs(res, raw, attempt);
        const remAfter = deadlineMs > 0 ? deadlineMs - Date.now() : Number.POSITIVE_INFINITY;
        if (remAfter > waitMs + 2000) {
          await sleep(waitMs);
          continue;
        }
      }
      throw new Error(`VLM HTTP ${res.status}: ${raw.slice(0, 200)}`);
    }
    const parsed = JSON.parse(raw);
    const text = extractAssistantText(parsed);
    const usage = extractVlmUsage(parsed);
    if (text !== null) return { text, usage };
    throw new Error("VLM response missing choices[0].message.content");
  }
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

export async function launchAndroidPackage(pkg, { adbBin = findAdbBin(), adbSerial = "", execAdb = runAdb, adbShell = null } = {}) {
  const cleanPkg = validatePackageName(pkg);
  if (!cleanPkg) {
    throw Object.assign(new Error("invalid package name"), { status: 400, code: "invalid_package" });
  }
  const quotedPkg = posixSingleQuote(cleanPkg);
  const runCombined = Boolean(adbShell || execAdb === runAdb);
  if (runCombined) {
    const cmd = `__c=$(cmd package resolve-activity --brief -c android.intent.category.LAUNCHER ${quotedPkg} 2>/dev/null | tail -n 1 | tr -d '\\r'); case "$__c" in *[!A-Za-z0-9._/\\$]*|*/*/*|/*|*/) echo "__MS_UNRESOLVED__";; */*) am start -n "$__c" 2>&1;; *) echo "__MS_UNRESOLVED__";; esac`;
    try {
      const res = adbShell
        ? await adbShell.exec(cmd, { serial: adbSerial, timeoutMs: 20_000 })
        : await execAdb(["shell", cmd], { adbBin, serial: adbSerial, timeoutMs: 20_000 });
      const out = `${res?.stdout || ""}\n${res?.stderr || ""}`;
      if (!out.includes("__MS_UNRESOLVED__")) {
        if ((res?.exitCode ?? 0) !== 0 || /Error type \d+|Activity class .* does not exist/i.test(out)) {
          throw Object.assign(new Error(`launch_failed: unable to launch ${cleanPkg}`), { code: "launch_failed" });
        }
        return res;
      }
    } catch (err) {
      if (err?.code === "launch_failed") throw err;
    }
  } else {
    const resolved = await execAdb(
      ["shell", "cmd", "package", "resolve-activity", "--brief", "-c", "android.intent.category.LAUNCHER", cleanPkg],
      { adbBin, serial: adbSerial, timeoutMs: 20_000 },
    ).catch(() => null);
    const compLine = String(resolved?.stdout || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .reverse()
      .find((l) => /^[a-zA-Z0-9._]+\/[a-zA-Z0-9._$]+$/.test(l));
    if (compLine) {
      try {
        const res = await execAdb(["shell", "am", "start", "-n", compLine], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
        const out = `${res?.stdout || ""}\n${res?.stderr || ""}`;
        if ((res?.exitCode ?? 0) !== 0 || /Error type \d+|Activity class .* does not exist/i.test(out)) {
          throw Object.assign(new Error(`launch_failed: unable to launch ${cleanPkg}`), { code: "launch_failed" });
        }
        return res;
      } catch (err) {
        if (err?.code === "launch_failed") throw err;
        throw Object.assign(new Error(`launch_failed: unable to launch ${cleanPkg}`), { code: "launch_failed" });
      }
    }
  }
  try {
    const res = adbShell
      ? await adbShell.exec(`monkey -p ${quotedPkg} -c android.intent.category.LAUNCHER 1 2>&1`, { serial: adbSerial, timeoutMs: 15_000 })
      : await execAdb(["shell", "monkey", "-p", cleanPkg, "-c", "android.intent.category.LAUNCHER", "1"], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
    const out = `${res?.stdout || ""}\n${res?.stderr || ""}`;
    if (/no activities found|unknown package|monkey aborted/i.test(out)) {
      throw Object.assign(new Error(`app_not_installed: package ${cleanPkg} is not installed or has no launchable activity`), { code: "app_not_installed" });
    }
    if ((res?.exitCode ?? 0) !== 0) {
      throw Object.assign(new Error(`launch_failed: unable to launch ${cleanPkg}`), { code: "launch_failed" });
    }
    return res;
  } catch (err) {
    if (err?.code === "app_not_installed" || err?.code === "launch_failed") throw err;
    const raw = `${err?.message || ""}\n${err?.stdout || ""}\n${err?.stderr || ""}`;
    if (/no activities found|unknown package|monkey aborted/i.test(raw)) {
      throw Object.assign(new Error(`app_not_installed: package ${cleanPkg} is not installed or has no launchable activity`), { code: "app_not_installed" });
    }
    throw Object.assign(new Error(`launch_failed: unable to launch ${cleanPkg}`), { code: "launch_failed" });
  }
}

async function listThirdPartyPackages({ adbBin, adbSerial, execAdb, adbShell = null }) {
  try {
    const { packages } = await listPackages({ scope: "third-party", adbBin, serial: adbSerial, execAdb, adbShell, timeoutMs: 4000 });
    return packages
      .filter((p) => p !== "com.google.androidenv.accessibilityforwarder" && p !== "com.example.androidworld")
      .slice(0, 40);
  } catch {
    return [];
  }
}

const TERMINAL_APP_PACKAGES = new Set([
  "com.termux",
  "jackpal.androidterm",
  "com.sonelli.juicessh",
  "com.server.auditor.ssh.client",
]);

async function executeAction(act, { grpc, adbBin, adbSerial, execAdb, adbShell = null, preferDirectKey = false }) {
  if (act.action === "tap") return grpc.tap(act.x, act.y);
  if (act.action === "long_press") {
    if (typeof grpc.longPress === "function") return grpc.longPress(act.x, act.y, act.ms);
    if (typeof grpc.touchDown === "function" && typeof grpc.touchUp === "function") {
      await grpc.touchDown(act.x, act.y);
      await sleep(Math.max(400, Math.min(2500, act.ms || 750)));
      return grpc.touchUp(act.x, act.y);
    }
    return grpc.tap(act.x, act.y);
  }
  if (act.action === "swipe") return grpc.swipe(act.x, act.y, act.x2, act.y2, 8);
  if (act.action === "clear_text") {
    if (act.focus_target && typeof grpc.tap === "function") {
      await grpc.tap(act.x, act.y);
      await sleep(140);
    }
    return clearFocusedText({ adbBin, serial: adbSerial, execAdb, adbShell, knownLength: act.matched_text_len });
  }
  if (act.action === "type") {
    let clipboardPreloaded = false;
    if (act.focus_target && typeof grpc.tap === "function") {
      if (!preferDirectKey && !act.replace && act.text && typeof grpc.setClipboard === "function") {
        [, clipboardPreloaded] = await Promise.all([
          grpc.tap(act.x, act.y),
          grpc.setClipboard(act.text).then(() => true).catch(() => false),
        ]);
      } else {
        await grpc.tap(act.x, act.y);
      }
      await sleep(140);
    }
    if (act.replace) await clearFocusedText({ adbBin, serial: adbSerial, execAdb, adbShell, knownLength: act.matched_text_len });
    await grpc.typeText(act.text, { adbSerial, adbShell, clipboardPreloaded, preferDirectKey });
    if (act.submit && typeof grpc.sendKey === "function") await grpc.sendKey({ key: "Enter" });
    return;
  }
  if (act.action === "key") return grpc.sendKey({ key: act.key });
  if (act.action === "wait") return sleep(act.ms);
  if (act.action === "open_app") {
    if (act.package === "com.android.settings") {
      const intent = SETTINGS_INTENT_MAP[act.page] || SETTINGS_INTENT_MAP.main;
      try {
        const res = adbShell
          ? await adbShell.exec(`am start -a ${intent}`, { serial: adbSerial, timeoutMs: 15_000 })
          : await execAdb(["shell", "am", "start", "-a", intent], { adbBin, serial: adbSerial, timeoutMs: 15_000 });
        if ((res?.exitCode ?? 0) !== 0) {
          throw new Error(`settings am start exited with code ${res.exitCode}`);
        }
        return res;
      } catch {
        throw Object.assign(new Error(`launch_failed: unable to launch ${act.package}`), { code: "launch_failed" });
      }
    }
    return launchAndroidPackage(act.package, { adbBin, adbSerial, execAdb, adbShell });
  }
  if (act.action === "open_url") {
    return openAndroidUrl(act.url, { adbBin, serial: adbSerial, execAdb, adbShell, timeoutMs: 15_000 });
  }
}

const HW_ACCEL_HYPERVISOR_RE = /^(?:KVM|HVF|WHPX|HAXM|GVM|AEHD)$/i;
const PNG_MAGIC = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const grpcKvmCache = new WeakMap();

function extractRgb24Pixels(decoded, width, height) {
  if (!decoded || decoded.width !== width || decoded.height !== height) return null;
  if (decoded.colorType === 2) return decoded.pixels.subarray(0, width * height * 3);
  if (decoded.colorType === 6) {
    const out = Buffer.allocUnsafe(width * height * 3);
    const src = decoded.pixels;
    for (let i = 0, j = 0, n = width * height * 4; i < n; i += 4, j += 3) {
      out[j] = src[i];
      out[j + 1] = src[i + 1];
      out[j + 2] = src[i + 2];
    }
    return out;
  }
  return null;
}

export async function waitForUiSettle({
  grpc,
  beforePng,
  beforeDecoded = null,
  vlmWidth,
  vlmHeight,
  minWaitMs = 0,
  maxWaitMs = 3000,
  settleMs = minWaitMs,
  isLaunch = false,
  adbBin = "",
  adbSerial = "",
  execAdb = null,
  adbShell = null,
  kvm = null,
}) {
  const t0 = Date.now();
  const safeMinWaitMs = Number.isFinite(Number(minWaitMs)) ? Math.max(0, Number(minWaitMs)) : 0;
  const safeMaxWaitMs = Number.isFinite(Number(maxWaitMs)) ? Math.max(0, Number(maxWaitMs)) : 3000;
  const safeSettleMs = Number.isFinite(Number(settleMs)) ? Math.max(0, Number(settleMs)) : safeMinWaitMs;
  const isKvm = typeof kvm === "boolean" ? kvm : (typeof grpc?.kvm === "boolean" ? grpc.kvm : false);
  const initialFloorMs = isKvm ? Math.min(safeMinWaitMs, isLaunch ? 120 : 40) : safeMinWaitMs;
  if (initialFloorMs > 0) await sleep(initialFloorMs);

  const expectedRgbBytes = vlmWidth >= 64 && vlmHeight >= 64 ? vlmWidth * vlmHeight * 3 : 0;
  const resolvedBeforeDecoded = beforeDecoded || (beforePng?.length ? decodePngRgb(beforePng) : null);
  const beforeRgbBuf = expectedRgbBytes > 0 ? extractRgb24Pixels(resolvedBeforeDecoded, vlmWidth, vlmHeight) : null;
  let useRgb = expectedRgbBytes > 0 && (!beforePng?.length || Boolean(beforeRgbBuf));
  const beforeIsBlank = Boolean(resolvedBeforeDecoded && isBlankTransitionFrame(resolvedBeforeDecoded));

  let changed = false;
  let validFrames = 0;
  let prev = null;
  let lastValid = null;
  let prevWasBlank = false;
  const canCheckLaunchFocus = Boolean(isLaunch && adbSerial && (adbShell || typeof execAdb === "function"));
  let onSplash = false;
  let launchFocusConfirmed = !canCheckLaunchFocus;
  let consecutiveEmptyFocusProbes = 0;
  let lastFocusCheck = 0;
  const kvmBackoff = [50, 75, 110, 150];
  const tcgBackoff = [50, 75, 110, 150, 180];
  let pollIdx = 0;

  const finish = () => {
    if (!lastValid?.buf?.length) return { settledPng: null, decoded: null };
    if (lastValid.isRgb) {
      const decoded = lastValid.decoded;
      let lazyPng = null;
      return {
        decoded,
        get settledPng() {
          if (!lazyPng) lazyPng = encodePng(decoded);
          return lazyPng;
        },
      };
    }
    if (lastValid.buf.length >= 8 && lastValid.buf.subarray(0, 8).equals(PNG_MAGIC)) {
      return { settledPng: lastValid.buf, decoded: lastValid.decoded };
    }
    return { settledPng: null, decoded: null };
  };

  const capturePoll = async () => {
    if (useRgb) {
      let buf;
      try {
        buf = await grpc.getScreenshot({ width: vlmWidth, height: vlmHeight, format: 2 });
      } catch (err) {
        if (/status 9|not posted|unsupported|invalid/i.test(String(err?.message || ""))) {
          useRgb = false;
        } else {
          throw err;
        }
      }
      if (buf?.length) {
        if (buf.length === expectedRgbBytes && !buf.subarray(0, 8).equals(PNG_MAGIC)) {
          return {
            buf,
            isRgb: true,
            decoded: { width: vlmWidth, height: vlmHeight, colorType: 2, bpp: 3, stride: vlmWidth * 3, pixels: buf },
          };
        }
        useRgb = false;
        if (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_MAGIC)) {
          return { buf, isRgb: false, decoded: null };
        }
      }
    }
    const buf = await grpc.getScreenshot({ width: vlmWidth, height: vlmHeight });
    return buf?.length ? { buf, isRgb: false, decoded: null } : null;
  };

  const sameAsBefore = (cur) => {
    if (cur.isRgb) return Boolean(beforeRgbBuf && Buffer.compare(cur.buf, beforeRgbBuf) === 0);
    return Boolean(beforePng?.length && Buffer.compare(cur.buf, beforePng) === 0);
  };
  const sameAsPrev = (cur) => Boolean(prev && prev.isRgb === cur.isRgb && Buffer.compare(cur.buf, prev.buf) === 0);
  const checkBlank = (cur) => {
    if (!cur.decoded) cur.decoded = decodePngRgb(cur.buf);
    return Boolean(cur.decoded && isBlankTransitionFrame(cur.decoded));
  };

  const computeNoChangeLimit = () => Math.min(
    safeMaxWaitMs,
    beforeIsBlank
      ? (isKvm ? Math.max(safeSettleMs, 1100) : Math.max(safeSettleMs, 1400))
      : (isLaunch ? (isKvm ? 2500 : safeMaxWaitMs) : (isKvm ? Math.max(safeSettleMs, 650) : safeMaxWaitMs)),
  );
  const checkLaunchFocus = async () => {
    if (!canCheckLaunchFocus || Date.now() - lastFocusCheck < 600) return;
    lastFocusCheck = Date.now();
    const focusOut = adbShell
      ? await adbShell.exec("dumpsys window displays | grep mCurrentFocus", { serial: adbSerial, timeoutMs: 4000 })
          .then((r) => String(r?.stdout || "")).catch(() => "")
      : await execAdb(["shell", "dumpsys window displays | grep mCurrentFocus"], {
          adbBin, serial: adbSerial, timeoutMs: 4000,
        }).then((r) => String(r?.stdout || "")).catch(() => "");
    if (focusOut.trim()) {
      consecutiveEmptyFocusProbes = 0;
      launchFocusConfirmed = true;
      onSplash = /mCurrentFocus=null|Splash Screen|Starting /i.test(focusOut);
    } else {
      consecutiveEmptyFocusProbes += 1;
      if (consecutiveEmptyFocusProbes >= 2) {
        launchFocusConfirmed = true;
        onSplash = false;
      }
    }
  };

  while (Date.now() - t0 < safeMaxWaitMs) {
    try {
      const cur = await capturePoll();
      if (cur?.buf?.length) {
        validFrames += 1;
        lastValid = cur;
        const blankRetryMs = isKvm ? 120 : 300;
        const postChangeDebounceMs = isKvm ? (isLaunch ? 120 : 60) : (isLaunch ? 350 : 200);
        const splashWaitMs = isKvm ? 180 : 400;

        if (!changed) {
          if (sameAsBefore(cur)) {
            if (Date.now() - t0 >= computeNoChangeLimit()) {
              if (canCheckLaunchFocus) {
                await checkLaunchFocus();
                if (onSplash || !launchFocusConfirmed) {
                  await sleep(splashWaitMs);
                  continue;
                }
              }
              return finish();
            }
          } else {
            changed = true;
            prev = cur;
            pollIdx = 0;
            // Never settle early on a solid black/white Android Activity transition frame!
            prevWasBlank = checkBlank(cur);
            await sleep(prevWasBlank ? blankRetryMs : postChangeDebounceMs);
            continue;
          }
        } else if (sameAsPrev(cur)) {
          if (prevWasBlank) {
            await sleep(blankRetryMs);
            continue;
          }
          // On cold app launches under Android 12+, the SplashScreen window stabilizes briefly
          // before the real Activity draws; check mCurrentFocus so we don't snap the splash screen.
          await checkLaunchFocus();
          if (onSplash || !launchFocusConfirmed) {
            await sleep(splashWaitMs);
            continue;
          }
          return finish();
        } else {
          prev = cur;
          pollIdx = 0;
          if (onSplash || !launchFocusConfirmed) {
            lastFocusCheck = 0;
          }
          prevWasBlank = checkBlank(cur);
          if (prevWasBlank) {
            await sleep(blankRetryMs);
            continue;
          }
        }
      }
    } catch {}
    const table = isKvm ? kvmBackoff : tcgBackoff;
    const delayMs = table[Math.min(pollIdx, table.length - 1)];
    pollIdx += 1;
    const elapsed = Date.now() - t0;
    const rem = safeMaxWaitMs - elapsed;
    if (rem <= 0) break;
    const noChangeReady = !changed && validFrames > 0 && (!canCheckLaunchFocus || (launchFocusConfirmed && !onSplash));
    const noChangeRem = noChangeReady ? Math.max(0, computeNoChangeLimit() - elapsed) : Number.POSITIVE_INFINITY;
    if (noChangeReady && noChangeRem <= 0) return finish();
    await sleep(Math.min(delayMs, rem, noChangeRem));
  }
  return finish();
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
  vlmTimeoutMs = 30000,
  vlmToken = "", onStep = null, width = grpc?.width || 540, height = grpc?.height || 960,
  vlmWidth = Math.min(width, Number(process.env.MOBILE_SANDBOX_VLM_WIDTH || process.env.PA_PHONE_VLM_WIDTH || 360)),
  vlmHeight = Math.min(height, Number(process.env.MOBILE_SANDBOX_VLM_HEIGHT || process.env.PA_PHONE_VLM_HEIGHT || 640)),
  kvCache = kvCacheEnabled(), kvCacheMaxTurns = DEFAULT_KV_CACHE_MAX_TURNS, kvCacheState = null,
  settleMs = 500, timeoutMs = 0, deadlineMs = 0, coordinateGrid = true, installedPackages = null, fetchImpl = fetch, execAdb = runAdb, dumpHierarchy = dumpAndroidHierarchy,
  uiDaemon = null, verifySerial = null, adbShell = null, kvm = null,
  archiveDir = String(process.env.MOBILE_SANDBOX_ARCHIVE_DIR || process.env.PA_PHONE_ARCHIVE_DIR || "").trim(),
  archiveFileName = "agent-trace.jsonl",
  systemPromptBuilder = buildSystemPrompt,
  userTextBuilder = null,
  maxParseRetries = undefined,
  hierarchyFailThreshold = undefined,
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
  const limit = Math.max(1, Math.min(120, Math.trunc(Number(maxSteps) || 8)));
  const token = tokenLoader(vlmToken);
  const scaleX = width / vlmWidth, scaleY = height / vlmHeight;
  const systemPrompt = systemPromptBuilder(vlmWidth, vlmHeight, hybrid);
  const useKvCache = kvCacheEnabled(kvCache);
  const activeCache = useKvCache ? (kvCacheState || createKvCacheState()) : null;
  const activeFetch = useKvCache ? createKvCacheFetch(fetchImpl, { cacheState: activeCache, maxTurns: kvCacheMaxTurns }) : fetchImpl;
  const steps = [];
  const taskT0 = Date.now();
  let totalCaptureMs = 0, totalVlmMs = 0, totalExecMs = 0, totalSettleMs = 0;
  let totalPromptTokens = 0, totalCachedTokens = 0, totalCompletionTokens = 0, callWarmPromptTokens = 0, callWarmCachedTokens = 0;
  let status = "max_steps", summary = maxStepsSummary, needsHumanReason = "", lastPng = Buffer.alloc(0), lastDecoded = null;
  let hierarchyEnabled = hybrid;
  let effectivePerception = hybrid ? "hybrid" : "vision";
  const effectiveMaxParseRetries = Number.isInteger(maxParseRetries)
    ? Math.max(0, Math.min(2, maxParseRetries))
    : (userTextBuilder ? 0 : 2);
  const effectiveHierarchyFailThreshold = Number.isInteger(hierarchyFailThreshold)
    ? Math.max(1, hierarchyFailThreshold)
    : (userTextBuilder ? 1 : 2);
  let consecutiveEmptyDumps = 0;
  let visionFallbackSteps = 0;
  let lastNodeCount = 0;
  let scratchpad = "";
  let prevFrameHash = "";
  let staleFrameCount = 0;
  let consecutiveWaits = 0;
  let consecutiveActionErrors = 0;
  let lastFailedOpenPkg = "";
  let lastStepFeedback = "";
  let lastTap = null;
  let carryFrame = null;
  let prevCachedXml = "";
  let prevCachedElements = null;
  let blankWaitCount = 0;
  let prevStepWasBlank = false;
  let prevActionWasLaunch = false;
  const recentHashes = [];
  const recentActionTargets = [];
  const effectiveSerial = String(adbSerial || grpc?.adbSerial || "").trim();
  const effectiveDeadline = deadlineMs > 0 ? deadlineMs : (timeoutMs > 0 ? taskT0 + timeoutMs : 0);
  const resolvedDumper = hybrid
    ? resolveHierarchyDumper({
        daemon: uiDaemon,
        adbBin,
        serial: effectiveSerial,
        execAdb,
        dumpHierarchy,
        verifySerial,
        canOwnDaemon: true,
      })
    : { dump: dumpHierarchy, ownedDaemon: null, stop: () => Promise.resolve() };
  const activeDumpHierarchy = resolvedDumper.dump;
  const detectBackendKvm = () => {
    if (settleMs <= 0) return Promise.resolve(false);
    if (typeof kvm === "boolean") return Promise.resolve(kvm);
    if (typeof grpc?.kvm === "boolean") return Promise.resolve(grpc.kvm);
    if (grpc && typeof grpc === "object" && grpcKvmCache.has(grpc)) return Promise.resolve(grpcKvmCache.get(grpc));
    if (typeof grpc?.getStatus !== "function") return Promise.resolve(false);
    const probeMs = effectiveDeadline > 0
      ? Math.min(1000, Math.max(50, Math.floor((effectiveDeadline - Date.now()) / 4)))
      : 1000;
    let timer = null;
    const statusPromise = Promise.resolve()
      .then(() => grpc.getStatus(probeMs, { resetOnError: false }))
      .then((s) => {
        const hypervisor = s && typeof s === "object" && s.vm_config && typeof s.vm_config === "object" && !Array.isArray(s.vm_config)
          && typeof s.vm_config.hypervisor === "string"
          ? s.vm_config.hypervisor.trim()
          : "";
        const isKvm = HW_ACCEL_HYPERVISOR_RE.test(hypervisor);
        if (hypervisor && grpc && typeof grpc === "object") {
          grpcKvmCache.set(grpc, isKvm);
        }
        return isKvm;
      })
      .catch(() => false);
    const timeoutPromise = new Promise((resolve) => {
      timer = setTimeout(() => resolve(false), probeMs);
      timer.unref?.();
    });
    return Promise.race([statusPromise, timeoutPromise]).finally(() => {
      if (timer) clearTimeout(timer);
    });
  };

  let cleanedUp = false;
  try {
  const warmTarget = dumpHierarchy === dumpAndroidHierarchy ? (uiDaemon || resolvedDumper.ownedDaemon) : null;
  if (hybrid && fastHierarchyEnabled() && effectiveSerial && typeof warmTarget?.warmUp === "function" && !warmTarget.running) {
    Promise.resolve()
      .then(() => {
        if (cleanedUp || warmTarget.running || !fastHierarchyEnabled()) return;
        return warmTarget.warmUp({ adbBin, serial: effectiveSerial, execAdb, verifySerial });
      })
      .catch(() => {});
  }
  const [discoveredApps, resolvedKvm] = await Promise.all([
    Array.isArray(installedPackages)
      ? Promise.resolve(installedPackages.map((p) => String(p).trim()).filter(Boolean).slice(0, 40))
      : ((effectiveSerial || execAdb !== runAdb) ? listThirdPartyPackages({ adbBin, adbSerial: effectiveSerial, execAdb, adbShell }) : Promise.resolve([])),
    detectBackendKvm(),
  ]);
  for (let stepNum = 1; stepNum <= limit; stepNum++) {
    if (effectiveDeadline > 0 && Date.now() >= effectiveDeadline) {
      status = "max_steps";
      summary = maxStepsSummary;
      break;
    }
    const t0 = Date.now();
    const shouldProbeHierarchy = hierarchyEnabled || (hybrid && visionFallbackSteps >= 3);
    if (carryFrame && !carryFrame.decoded && carryFrame.png?.length) {
      carryFrame.decoded = decodePngRgb(carryFrame.png);
    }
    const carryDigest = carryFrame ? interiorFrameDigest(carryFrame.decoded || carryFrame.png) : "";
    const reuseCachedHierarchy = Boolean(
      carryFrame
      && shouldProbeHierarchy
      && hierarchyEnabled
      && prevFrameHash
      && carryDigest === prevFrameHash
      && prevCachedXml
      && prevCachedElements !== null,
    );
    const pendingDumps = new Set();
    const dumpTask = shouldProbeHierarchy && !reuseCachedHierarchy
      ? Promise.resolve().then(() => activeDumpHierarchy({ adbBin, serial: effectiveSerial, execAdb }))
      : Promise.resolve(reuseCachedHierarchy ? prevCachedXml : "");
    if (shouldProbeHierarchy && !reuseCachedHierarchy) {
      pendingDumps.add(dumpTask);
      dumpTask.finally(() => pendingDumps.delete(dumpTask)).catch(() => {});
    }
    let png, hierarchy;
    let decodedPng = null;
    try {
      if (carryFrame) {
        png = carryFrame.png;
        decodedPng = carryFrame.decoded;
        carryFrame = null;
        hierarchy = await dumpTask;
      } else {
        [png, hierarchy] = await Promise.all([
          grpc.getScreenshot({ width: vlmWidth, height: vlmHeight }),
          dumpTask,
        ]);
      }
    } catch (err) {
      while (pendingDumps.size > 0) await Promise.allSettled([...pendingDumps]);
      throw err;
    }
    if (!decodedPng && png?.length) decodedPng = decodePngRgb(png);
    // If an Activity transition is still mid-render (solid blank screen), wait briefly before spending a VLM turn.
    // Skip repeated waits when the previous frame was already legitimately blank (unless we just launched an app/URL).
    let blankReplaced = false;
    if (settleMs > 0 && isBlankTransitionFrame(decodedPng) && blankWaitCount < 2 && (!prevStepWasBlank || prevActionWasLaunch)) {
      blankWaitCount += 1;
      const blankLimit = Math.min(4500, effectiveDeadline > 0 ? Math.max(0, effectiveDeadline - Date.now() - 2000) : 4500);
      const tb0 = Date.now();
      while (Date.now() - tb0 < blankLimit) {
        await sleep(350);
        try {
          const nextPng = await grpc.getScreenshot({ width: vlmWidth, height: vlmHeight });
          if (nextPng?.length) {
            png = nextPng;
            decodedPng = decodePngRgb(png);
            blankReplaced = true;
            if (!isBlankTransitionFrame(decodedPng)) break;
          }
        } catch { break; }
      }
    }
    prevStepWasBlank = isBlankTransitionFrame(decodedPng);
    if (effectiveDeadline > 0 && Date.now() >= effectiveDeadline) {
      status = "max_steps";
      summary = maxStepsSummary;
      break;
    }
    // G4: Re-dump UI hierarchy after a blank transition clears so elements match the settled frame.
    if (blankReplaced && shouldProbeHierarchy) {
      hierarchy = await activeDumpHierarchy({ adbBin, serial: effectiveSerial, execAdb });
    }
    const xml = typeof hierarchy === "string" ? hierarchy : (hierarchy?.xml || "");
    const captureMs = Date.now() - t0;
    totalCaptureMs += captureMs;
    const ensurePng = () => {
      if (!png?.length && decodedPng) png = encodePng(decodedPng);
      return png || Buffer.alloc(0);
    };
    lastPng = png?.length ? png : null;
    lastDecoded = decodedPng || null;

    // R3: Hash interior pixels (excluding top 8% status bar) and detect oscillation / repeated actions.
    const curHash = interiorFrameDigest(decodedPng || png);
    if (prevFrameHash && curHash === prevFrameHash) staleFrameCount += 1;
    else staleFrameCount = 0;
    prevFrameHash = curHash;
    recentHashes.push(curHash);
    if (recentHashes.length > 6) recentHashes.shift();
    const oscillating = recentHashes.length >= 3
      && curHash === recentHashes[recentHashes.length - 3]
      && curHash !== recentHashes[recentHashes.length - 2];
    const recent3 = recentActionTargets.slice(-3);
    const repeatedActionTarget = recent3.length >= 2 && new Set(recent3).size < recent3.length;

    // R2: Hysteresis (>=2 consecutive empty dumps before degrading hybrid->vision) + periodic re-probe after 3 vision steps.
    if (shouldProbeHierarchy) {
      if (xml) {
        consecutiveEmptyDumps = 0;
        visionFallbackSteps = 0;
        hierarchyEnabled = true;
        effectivePerception = "hybrid";
      } else if (hierarchyEnabled) {
        consecutiveEmptyDumps += 1;
        if (consecutiveEmptyDumps >= effectiveHierarchyFailThreshold) {
          hierarchyEnabled = false;
          effectivePerception = "vision";
          visionFallbackSteps = 0;
        }
      } else {
        visionFallbackSteps = 0;
      }
    } else if (hybrid) {
      visionFallbackSteps += 1;
    }

    const elements = hierarchyEnabled && xml
      ? (reuseCachedHierarchy && !blankReplaced
          ? prevCachedElements
          : parseUiHierarchy(xml, {
              sourceWidth: grpc?.touchWidth || width,
              sourceHeight: grpc?.touchHeight || height,
              targetWidth: vlmWidth,
              targetHeight: vlmHeight,
            }))
      : [];
    const sensitiveNodes = hierarchyEnabled && xml
      ? extractPasswordNodes(xml, {
          sourceWidth: grpc?.touchWidth || width,
          sourceHeight: grpc?.touchHeight || height,
          targetWidth: vlmWidth,
          targetHeight: vlmHeight,
        })
      : [];
    prevCachedXml = hierarchyEnabled && xml ? xml : "";
    prevCachedElements = hierarchyEnabled && xml ? elements : null;
    lastNodeCount = elements.length;

    const historyWindow = steps.length > 20 ? steps.slice(-20) : steps;
    const historyPrefix = steps.length > 20 ? `(${steps.length - 20} earlier steps omitted)\n` : "";
    const historyText = historyWindow.length
      ? historyPrefix + historyWindow.map((s) => `${s.step}. [${s.action}${s.target ? ` ${s.target}` : ""}${s.error ? " ERROR" : ""}] ${s.label}${s.error ? ` (${s.error})` : ""}`).join("\n")
      : "(none)";
    const lastStep = steps.length ? steps[steps.length - 1] : null;
    const lastStepDelta = lastStep
      ? `Last step (${lastStep.step}): [${lastStep.action}${lastStep.target ? ` ${lastStep.target}` : ""}] ${lastStep.error ? `ERROR (${lastStep.error})` : "ok"}`
      : "";
    const compactKvDelta = Boolean(useKvCache && activeCache && activeCache.windowStep >= 1);

    const warnParts = [];
    if (staleFrameCount >= 2 || consecutiveWaits >= 2) {
      warnParts.push(`STALL WARNING: Screen unchanged for ${staleFrameCount} step(s)${consecutiveWaits >= 2 ? `, consecutive waits=${consecutiveWaits}` : ""}. Do NOT repeat "wait" or the same failed tap; take a different UI action or open_app with an exact installed package.`);
    }
    if (oscillating || repeatedActionTarget) {
      warnParts.push(`LOOP-BREAK HINT: ${oscillating ? "Screen is oscillating (A->B->A)" : "Repeated identical (action, target) detected"}. Change strategy (scroll, navigate back, pick a different element, or open_app).`);
    }
    if (lastStepFeedback) warnParts.push(lastStepFeedback);
    const stallWarning = warnParts.join("\n");

    const useGrid = Boolean(coordinateGrid) && (!hierarchyEnabled || elements.length === 0);
    const useSom = Boolean(coordinateGrid) && hierarchyEnabled && elements.length > 0;
    let vlmPng = useGrid
      ? annotateVisionScreenshot(png, { lastTap, decoded: decodedPng })
      : (useSom ? annotateSomScreenshot(png, { elements, lastTap: staleFrameCount >= 1 ? lastTap : null, decoded: decodedPng }) : null);
    if (!vlmPng?.length) vlmPng = ensurePng();
    const tapHint = (useGrid || useSom) && lastTap && staleFrameCount >= 1
      ? `Note: The red crosshair marks your last tap at (${lastTap.x},${lastTap.y}); ${useGrid ? "if it missed the target, read the exact target x,y from the cyan 100px grid." : "if it missed the target, choose a different element_id or explicit coordinates."}`
      : "";
    const showInstalled = discoveredApps.length > 0 && (stepNum === 1 || Boolean(lastFailedOpenPkg) || staleFrameCount >= 2);
    const carryoverNote = useKvCache && (scratchpad || steps.length)
      ? [
          scratchpad ? `Carryover Working Memory (scratchpad):\n${scratchpad}` : "",
          steps.length ? `Recent Steps Before Window Rollover:\n${historyText}` : "",
        ].filter(Boolean).join("\n")
      : "";

    const buildTurnUserText = (extraCorrection = "") => (userTextBuilder
      ? userTextBuilder({
          goal: cleanGoal, stepNum, limit, steps, historyWindow, historyText, elements, hierarchyEnabled, feedback: cleanFeedback,
          scratchpad, installedPackages: showInstalled ? discoveredApps : [], allInstalledPackages: discoveredApps, stallWarning, formatElementTable,
        })
      : [
          `Goal: ${cleanGoal}`,
          `Step: ${stepNum}/${limit}`,
          ...(showInstalled ? [`Installed Apps: ${discoveredApps.join(", ")}`] : []),
          ...(scratchpad ? [`Working Memory (scratchpad):\n${scratchpad}`] : []),
          ...(compactKvDelta ? (lastStepDelta ? [lastStepDelta] : []) : [`History:\n${historyText}`]),
          ...(hierarchyEnabled ? [`UI Nodes (${elements.length}):\n${formatElementTable(elements)}`] : []),
          ...(tapHint ? [tapHint] : []),
          ...(stallWarning ? [stallWarning] : []),
          ...(extraCorrection ? [extraCorrection] : []),
          ...(cleanFeedback ? [`Verification Feedback (independent device checks):\n${cleanFeedback}`] : []),
          "Inspect the frame and reply with strict JSON.",
        ].join("\n"));

    // R1: Bounded in-step retry (up to 2 consecutive retries) for recoverable parseAgentAction errors.
    let vlmResp = null;
    let rawAct = null;
    let vlmMs = 0;
    let userText = buildTurnUserText();
    let parseCorrection = "";
    for (let parseAttempt = 0; parseAttempt <= effectiveMaxParseRetries; parseAttempt += 1) {
      userText = buildTurnUserText(parseCorrection);
      const tv0 = Date.now();
      const baseVlmTimeoutMs = Math.max(1000, Math.min(30000, Math.trunc(Number(vlmTimeoutMs) || 30000)));
      const vlmBudgetMs = effectiveDeadline > 0 ? Math.max(1000, Math.min(baseVlmTimeoutMs, effectiveDeadline - tv0)) : baseVlmTimeoutMs;
      vlmResp = await callVlm({
        vlmUrl, vlmModel, vlmToken: token, vlmMaxTokens, vlmReasoningEffort,
        timeoutMs: vlmBudgetMs, deadlineMs: effectiveDeadline, systemPrompt, userText, pngBuf: vlmPng, carryoverNote, fetchImpl: activeFetch,
      });
      vlmMs += Date.now() - tv0;
      const attemptWarm = Boolean(activeCache && activeCache.lastTurn && activeCache.lastTurn.windowStep >= 2);
      totalPromptTokens += vlmResp.usage.prompt_tokens;
      totalCachedTokens += vlmResp.usage.cached_tokens || 0;
      totalCompletionTokens += vlmResp.usage.completion_tokens;
      if (attemptWarm) {
        callWarmPromptTokens += vlmResp.usage.prompt_tokens;
        callWarmCachedTokens += vlmResp.usage.cached_tokens || 0;
      }
      try {
        rawAct = parseAgentAction(vlmResp.text, {
          width: vlmWidth, height: vlmHeight, elements, sensitiveNodes, step: stepNum, maxSteps: limit,
          defaultLabels, humanTakeoverReason,
        });
        break;
      } catch (parseErr) {
        discardKvTurn(activeCache);
        if (parseErr?.code === "step_budget_exceeded" || parseAttempt >= effectiveMaxParseRetries) throw parseErr;
        parseCorrection = `INVALID REPLY CORRECTION: Your previous output could not be parsed (${sanitizeExecError(parseErr, "invalid action JSON")}). Return ONE valid JSON object with a supported action and valid element_id or numeric coordinates.`;
      }
    }
    totalVlmMs += vlmMs;
    commitKvTurn(activeCache);
    if (rawAct.memory) scratchpad = rawAct.memory;
    const act = {
      ...rawAct,
      x: clampCoord(Math.round(rawAct.x * scaleX), width),
      y: clampCoord(Math.round(rawAct.y * scaleY), height),
      x2: clampCoord(Math.round(rawAct.x2 * scaleX), width),
      y2: clampCoord(Math.round(rawAct.y2 * scaleY), height),
    };
    appendArchiveRecord(archiveDir, archiveDir ? ensurePng() : null, {
      goal: cleanGoal, step: stepNum, max_steps: limit, model: vlmModel,
      perception: effectivePerception, node_count: elements.length,
      system_prompt: systemPrompt, user_text: userText, raw_vlm_reply: vlmResp.text,
      parsed_action: act, action: act, scratchpad, usage: vlmResp.usage, capture_ms: captureMs, vlm_ms: vlmMs,
    }, archiveFileName);

    if (act.action === "done" || act.action === "need_human") {
      const rec = { step: stepNum, action: act.action, element_id: act.element_id, label: act.label, capture_ms: captureMs, vlm_ms: vlmMs, exec_ms: 0, settle_ms: 0, elapsed_ms: Date.now() - t0 };
      steps.push(rec); onStep?.(rec);
      status = act.action;
      if (act.action === "need_human") { needsHumanReason = act.reason || humanTakeoverReason; summary = act.summary || needsHumanReason; }
      else { summary = act.summary || act.label || doneSummary; }
      break;
    }

    if (act.action === "wait") consecutiveWaits += 1;
    else consecutiveWaits = 0;

    if (act.action === "tap" || act.action === "long_press" || ((act.action === "type" || act.action === "clear_text") && act.focus_target)) {
      lastTap = { x: rawAct.x, y: rawAct.y };
    } else if (act.action !== "wait") {
      lastTap = null;
    }

    const te0 = Date.now();
    let stepErr = "";
    const stepTarget = (act.action === "tap" || act.action === "long_press")
      ? (act.element_id ? `#${act.element_id}@(${rawAct.x},${rawAct.y})` : `@(${rawAct.x},${rawAct.y})`)
      : act.action === "swipe" ? `(${rawAct.x},${rawAct.y})->(${rawAct.x2},${rawAct.y2})`
        : act.action === "type" ? `"${act.text.slice(0, 32).replace(/\r?\n/g, "\\n")}${act.text.length > 32 ? "..." : ""}"`
          : act.action === "open_app" ? act.package
            : act.action === "key" ? act.key : "";
    recentActionTargets.push(`${act.action}:${stepTarget}`);
    if (recentActionTargets.length > 6) recentActionTargets.shift();
    try {
      const execAct = act.action === "wait" && consecutiveWaits >= 3 ? { ...act, ms: Math.min(act.ms, 250) } : act;
      const preferDirectKey = Array.isArray(elements) && elements.some((e) => TERMINAL_APP_PACKAGES.has(e?.package));
      await executeAction(execAct, { grpc, adbBin, adbSerial: effectiveSerial, execAdb, adbShell, preferDirectKey });
      consecutiveActionErrors = 0;
      lastStepFeedback = "";
      if (act.action === "open_app") lastFailedOpenPkg = "";
    } catch (err) {
      const isFatal = err?.code === "adb_serial_unavailable";
      if (!isFatal && consecutiveActionErrors < 2 && stepNum < limit) {
        consecutiveActionErrors += 1;
        stepErr = sanitizeExecError(err, act.action === "open_app" ? `unable to open ${act.package}` : "device action failed");
        if (act.action === "open_app" && act.package) lastFailedOpenPkg = act.package;
        lastStepFeedback = `ACTION ERROR RECOVERY: Previous "${act.action}" failed (${stepErr}). Adjust target or try an alternative action.`;
      } else {
        throw err;
      }
    }
    const execMs = Date.now() - te0;
    totalExecMs += execMs;
    const ts0 = Date.now();
    const isLaunch = act.action === "open_app" || act.action === "open_url";
    prevActionWasLaunch = isLaunch;
    if (!stepErr && act.action !== "wait" && settleMs > 0) {
      const remMs = effectiveDeadline > 0 ? Math.max(0, effectiveDeadline - ts0) : Number.POSITIVE_INFINITY;
      const maxWait = Math.min(remMs, isLaunch ? Math.max(settleMs * 18, 11_000) : Math.max(settleMs * 7, 4200));
      if (maxWait > 0) {
        const settled = await waitForUiSettle({
          grpc, beforePng: png, beforeDecoded: decodedPng, vlmWidth, vlmHeight,
          minWaitMs: Math.min(maxWait, isLaunch ? Math.min(settleMs * 2, 1200) : Math.min(settleMs, 320)),
          maxWaitMs: maxWait,
          settleMs,
          isLaunch, adbBin, adbSerial: effectiveSerial, execAdb, adbShell, kvm: resolvedKvm,
        });
        if (settled?.decoded) {
          const hasEagerPng = Object.getOwnPropertyDescriptor(settled, "settledPng")?.value?.length > 0;
          carryFrame = { png: hasEagerPng ? settled.settledPng : null, decoded: settled.decoded };
        } else if (settled?.settledPng?.length) {
          carryFrame = { png: settled.settledPng, decoded: null };
        }
      }
    }
    const waitedMs = Date.now() - ts0;
    totalSettleMs += waitedMs;
    const rec = {
      step: stepNum, action: act.action, element_id: act.element_id, label: act.label,
      ...(stepTarget ? { target: stepTarget } : {}),
      ...(stepErr ? { error: stepErr } : {}),
      capture_ms: captureMs, vlm_ms: vlmMs, exec_ms: execMs, settle_ms: waitedMs, elapsed_ms: Date.now() - t0,
    };
    steps.push(rec); onStep?.(rec);
  }
  } finally {
    cleanedUp = true;
    await resolvedDumper.stop();
  }

  let finalPng = lastPng?.length ? lastPng : null;
  const skipFinalCapture = (status === "done" || status === "need_human")
    && vlmWidth === width && vlmHeight === height && Boolean(finalPng || lastDecoded);
  if (!skipFinalCapture) {
    try { finalPng = await grpc.getScreenshot({ width, height }); } catch {}
  }
  if (!finalPng?.length && lastDecoded) finalPng = encodePng(lastDecoded);
  if (!finalPng) finalPng = Buffer.alloc(0);
  return {
    ok: true, status, summary, needs_human_reason: needsHumanReason, steps, model: vlmModel,
    perception: hybrid ? "hybrid" : "vision",
    effective_perception: effectivePerception,
    node_count: lastNodeCount,
    ...(scratchpad ? { scratchpad } : {}),
    timing: {
      total_ms: Date.now() - taskT0, capture_ms: totalCaptureMs, vlm_ms: totalVlmMs, exec_ms: totalExecMs, settle_ms: totalSettleMs,
      vlm_resolution: `${vlmWidth}x${vlmHeight}`,
      prompt_tokens: totalPromptTokens,
      cached_tokens: totalCachedTokens,
      cache_hit_rate: totalPromptTokens > 0 ? Number((totalCachedTokens / totalPromptTokens).toFixed(4)) : 0,
      warm_cache_hit_rate: callWarmPromptTokens > 0 ? Number((callWarmCachedTokens / callWarmPromptTokens).toFixed(4)) : 0,
      warm_prompt_tokens: callWarmPromptTokens,
      warm_cached_tokens: callWarmCachedTokens,
      completion_tokens: totalCompletionTokens,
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
  uiDaemon = null,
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
  const useKvCache = kvCacheEnabled(runOpts.kvCache);
  const sharedKvState = useKvCache ? (runOpts.kvCacheState || createKvCacheState()) : null;
  const hybrid = (runOpts.perception || "hybrid") !== "vision";
  const effectiveSerial = String(runOpts.adbSerial || runOpts.grpc?.adbSerial || "").trim();
  const loopExecAdb = runOpts.execAdb || runAdb;
  const loopDumpHierarchy = runOpts.dumpHierarchy || dumpAndroidHierarchy;
  const ownedLoopDaemon = !uiDaemon && hybrid && fastHierarchyEnabled() && effectiveSerial
    && loopDumpHierarchy === dumpAndroidHierarchy && loopExecAdb === runAdb
    ? new UiHierarchyDaemon({ idleTimeoutMs: 20_000 })
    : null;
  const sharedUiDaemon = uiDaemon || ownedLoopDaemon;
  const attempts = [];
  let feedback = "";
  let consecutiveNoProgress = 0;
  let lastProgressKey = "";
  let cumPromptTokens = 0;
  let cumCachedTokens = 0;
  let cumWarmPromptTokens = 0;
  let cumWarmCachedTokens = 0;
  let cumCompletionTokens = 0;

  let loopCleanedUp = false;
  try {
  const warmTarget = loopDumpHierarchy === dumpAndroidHierarchy ? sharedUiDaemon : null;
  if (hybrid && fastHierarchyEnabled() && effectiveSerial && typeof warmTarget?.warmUp === "function" && !warmTarget.running) {
    Promise.resolve()
      .then(() => {
        if (loopCleanedUp || warmTarget.running || !fastHierarchyEnabled()) return;
        return warmTarget.warmUp({
          adbBin: runOpts.adbBin || findAdbBin(),
          serial: effectiveSerial,
          execAdb: loopExecAdb,
          verifySerial: runOpts.verifySerial || null,
        });
      })
      .catch(() => {});
  }
  const captureBeforePng = () => (typeof runOpts.grpc?.getScreenshot === "function"
    ? Promise.resolve()
        .then(() => runOpts.grpc.getScreenshot({
          width: runOpts.width || runOpts.grpc?.width || 540,
          height: runOpts.height || runOpts.grpc?.height || 960,
          format: 0,
        }))
        .catch(() => null)
    : Promise.resolve(null));
  // P3: Hoist installedPackages discovery ONCE across all attempts in the verified loop,
  // overlapping with attempt-1 beforePng capture and UiHierarchyDaemon warm-up.
  const firstBeforePngPromise = captureBeforePng();
  const hoistedInstalledPackages = Array.isArray(runOpts.installedPackages)
    ? runOpts.installedPackages.map((p) => String(p).trim()).filter(Boolean).slice(0, 40)
    : ((effectiveSerial || loopExecAdb !== runAdb)
        ? await listThirdPartyPackages({ adbBin: runOpts.adbBin || findAdbBin(), adbSerial: effectiveSerial, execAdb: loopExecAdb, adbShell: runOpts.adbShell || null })
        : []);
  for (let attempt = 1; attempt <= cleanMaxAttempts; attempt += 1) {
    const tAttempt = Date.now();
    const kvBefore = sharedKvState
      ? {
          pt: sharedKvState.promptTokens,
          ct: sharedKvState.cachedTokens,
          wpt: sharedKvState.warmPromptTokens,
          wct: sharedKvState.warmCachedTokens,
          comp: sharedKvState.completionTokens || 0,
        }
      : null;
    const beforePng = attempt === 1
      ? await firstBeforePngPromise
      : await captureBeforePng();

    let result;
    try {
      const attemptOnStep = onStep ? (rec) => onStep({ ...rec, attempt }) : null;
      result = await runVisionTask({
        ...runOpts,
        installedPackages: hoistedInstalledPackages,
        goal: cleanGoal,
        feedback,
        deadlineMs,
        onStep: attemptOnStep,
        uiDaemon: sharedUiDaemon,
        kvCache: useKvCache,
        ...(sharedKvState ? { kvCacheState: sharedKvState } : {}),
      });
      cumPromptTokens += result.timing?.prompt_tokens || 0;
      cumCachedTokens += result.timing?.cached_tokens || 0;
      cumWarmPromptTokens += result.timing?.warm_prompt_tokens || 0;
      cumWarmCachedTokens += result.timing?.warm_cached_tokens || 0;
      cumCompletionTokens += result.timing?.completion_tokens || 0;
    } catch (err) {
      discardKvTurn(sharedKvState);
      const errPromptDelta = sharedKvState && kvBefore ? Math.max(0, sharedKvState.promptTokens - kvBefore.pt) : 0;
      const errCachedDelta = sharedKvState && kvBefore ? Math.max(0, sharedKvState.cachedTokens - kvBefore.ct) : 0;
      const errWarmPromptDelta = sharedKvState && kvBefore ? Math.max(0, sharedKvState.warmPromptTokens - kvBefore.wpt) : 0;
      const errWarmCachedDelta = sharedKvState && kvBefore ? Math.max(0, sharedKvState.warmCachedTokens - kvBefore.wct) : 0;
      const errCompDelta = sharedKvState && kvBefore ? Math.max(0, (sharedKvState.completionTokens || 0) - kvBefore.comp) : 0;
      cumPromptTokens += errPromptDelta;
      cumCachedTokens += errCachedDelta;
      cumWarmPromptTokens += errWarmPromptDelta;
      cumWarmCachedTokens += errWarmCachedDelta;
      cumCompletionTokens += errCompDelta;
      if (sharedKvState) {
        sharedKvState.history = [];
        sharedKvState.systemContent = null;
        sharedKvState.windowStep = 0;
        sharedKvState.sessionId = crypto.randomUUID();
        sharedKvState.pendingSessionId = null;
      }
      result = {
        ok: false,
        status: "error",
        summary: sanitizeExecError(err, "device action failed"),
        needs_human_reason: "",
        steps: [],
        timing: {
          total_ms: Date.now() - tAttempt,
          prompt_tokens: cumPromptTokens,
          cached_tokens: cumCachedTokens,
          cache_hit_rate: cumPromptTokens > 0 ? Number((cumCachedTokens / cumPromptTokens).toFixed(4)) : 0,
          warm_cache_hit_rate: cumWarmPromptTokens > 0 ? Number((cumWarmCachedTokens / cumWarmPromptTokens).toFixed(4)) : 0,
          completion_tokens: cumCompletionTokens,
        },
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
      verified = await verifyAttempt({ attempt, result, beforePng, afterPng, deadlineMs, uiDaemon: sharedUiDaemon });
    }

    const progressKey = JSON.stringify({
      failed_l0: verified.evidence?.failed_l0 || [],
      pkg: verified.meta?.resumed_package || "",
      act: verified.meta?.resumed_activity || "",
      tz: verified.meta?.timezone || "",
      sms_nonce: Boolean(verified.meta?.sms_nonce_found),
      settings: verified.meta?.settings || {},
    });
    const didAct = (result.steps || []).some((s) => !s.error && s.action !== "done" && s.action !== "wait");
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
      const finalTiming = useKvCache
        ? {
            ...result.timing,
            prompt_tokens: cumPromptTokens,
            cached_tokens: cumCachedTokens,
            cache_hit_rate: cumPromptTokens > 0 ? Number((cumCachedTokens / cumPromptTokens).toFixed(4)) : 0,
            warm_cache_hit_rate: cumWarmPromptTokens > 0 ? Number((cumWarmCachedTokens / cumWarmPromptTokens).toFixed(4)) : 0,
            completion_tokens: cumCompletionTokens,
          }
        : {
            ...result.timing,
            total_prompt_tokens: cumPromptTokens,
            total_completion_tokens: cumCompletionTokens,
          };
      return {
        ...result,
        timing: finalTiming,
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
  } finally {
    loopCleanedUp = true;
    if (ownedLoopDaemon) await ownedLoopDaemon.stop().catch(() => {});
  }
}
