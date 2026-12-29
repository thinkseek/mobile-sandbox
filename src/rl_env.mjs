// First-class Gymnasium-style RL Environment & Vectorized VecEnv Manager (Zero-Dep Node 22 ESM).
// Provides deterministic reset/step/observe/batch APIs, fast obs modes (hybrid | vision | rgb888 | tree),
// Cairn Z3-verified action safety & termination, one-shot subgoal shaping, crash/ANR scanning,
// lossless JSONL trajectory export, and rolling throughput stats.

import crypto from "node:crypto";
import { clampCoord, findAdbBin, mapKeyName, runAdb, sleep } from "./grpc_client.mjs";
import {
  applyPersona,
  clearFocusedText,
  clearLogcat,
  getForegroundActivity,
  openAndroidUrl,
  scanCrashAndAnr,
  setAnimationScales,
  waitForAdbReady,
} from "./driver_android.mjs";
import { UiHierarchyDaemon, fastHierarchyEnabled, resolveHierarchyDumper } from "./fast_hierarchy.mjs";
import { extractAllUiText, frameDigest, parseUiHierarchy } from "./hybrid_perception.mjs";
import { launchAndroidPackage, validateHttpUrl, validatePackageName } from "./vision_agent.mjs";
import { captureAndroidEvidence, evaluateSubgoals } from "./evidence_collector.mjs";
import { normalizeVerifyConfig, verifyTask } from "./verifier.mjs";
import {
  MobileSandboxActionGuardVerdict,
  MobileSandboxAgentActionKind,
  MobileSandboxRlStepOutcome,
  MobileSandboxVmEvent,
  MobileSandboxVmState,
  mobile_sandbox_guard_action,
  mobile_sandbox_rl_episode_step,
} from "./generated/cairn_verified.ts";

export const RL_OUTCOME_NAMES = Object.freeze({
  [MobileSandboxRlStepOutcome.Continue]: "continue",
  [MobileSandboxRlStepOutcome.TerminatedSuccess]: "terminated_success",
  [MobileSandboxRlStepOutcome.TerminatedCrash]: "terminated_crash",
  [MobileSandboxRlStepOutcome.TerminatedNeedHuman]: "terminated_need_human",
  [MobileSandboxRlStepOutcome.TruncatedBudget]: "truncated_budget",
  [MobileSandboxRlStepOutcome.TruncatedStale]: "truncated_stale",
  [MobileSandboxRlStepOutcome.TerminatedFail]: "terminated_fail",
});

const ACTION_KIND_MAP = Object.freeze({
  tap: MobileSandboxAgentActionKind.Tap,
  double_tap: MobileSandboxAgentActionKind.Tap,
  long_press: MobileSandboxAgentActionKind.Tap,
  swipe: MobileSandboxAgentActionKind.Swipe,
  drag: MobileSandboxAgentActionKind.Swipe,
  pinch: MobileSandboxAgentActionKind.Swipe,
  type: MobileSandboxAgentActionKind.TypeText,
  clear_text: MobileSandboxAgentActionKind.TypeText,
  clipboard_set: MobileSandboxAgentActionKind.TypeText,
  key: MobileSandboxAgentActionKind.Key,
  back: MobileSandboxAgentActionKind.Key,
  home: MobileSandboxAgentActionKind.Key,
  recents: MobileSandboxAgentActionKind.Key,
  open_app: MobileSandboxAgentActionKind.OpenApp,
  open_url: MobileSandboxAgentActionKind.OpenUrl,
  wait: MobileSandboxAgentActionKind.Wait,
  done: MobileSandboxAgentActionKind.Done,
  need_human: MobileSandboxAgentActionKind.NeedHuman,
});

const SNAPSHOT_NAME_RE = /^[a-zA-Z0-9_-]{1,40}$/;
const OBS_MODES = new Set(["hybrid", "vision", "rgb888", "tree"]);
const MAX_TRAJECTORY_STEPS = 500;
const IN_MEMORY_SUBGOAL_KINDS = new Set(["package", "activity", "ui_text"]);

function parseStrictBool(v, fieldName) {
  if (v === undefined || v === null || v === "") return false;
  if (typeof v === "boolean") return v;
  if (v === 1 || (typeof v === "string" && /^(true|1|yes|on)$/i.test(v.trim()))) return true;
  if (v === 0 || (typeof v === "string" && /^(false|0|no|off)$/i.test(v.trim()))) return false;
  throw Object.assign(new Error(`invalid boolean for ${fieldName}: ${v}`), { status: 400, code: "invalid_action" });
}

export function normalizeRlAction(raw = {}, { width = 540, height = 960, elements = [] } = {}) {
  const act = raw && typeof raw === "object" ? raw : {};
  const action = String(act.action || act.type || "").trim().toLowerCase();
  if (!Object.hasOwn(ACTION_KIND_MAP, action)) {
    throw Object.assign(new Error(`unsupported RL action: ${action || "(empty)"}`), { status: 400, code: "invalid_action" });
  }
  const elemId = Number.isInteger(Number(act.element_id)) && Number(act.element_id) > 0 ? Number(act.element_id) : 0;
  const matched = elemId ? elements.find((e) => e.id === elemId) : null;
  if (elemId && !matched) {
    throw Object.assign(new Error(`unknown element_id: ${elemId}`), { status: 400, code: "unknown_element_id" });
  }
  const hasCoords = act.x !== undefined && act.y !== undefined && Number.isFinite(Number(act.x)) && Number.isFinite(Number(act.y));
  const x = clampCoord(matched ? matched.cx : (act.x ?? 0), width);
  const y = clampCoord(matched ? matched.cy : (act.y ?? 0), height);
  const x2 = clampCoord(act.x2 ?? x, width);
  const y2 = clampCoord(act.y2 ?? y, height);
  let key = mapKeyName(act.key);
  if (action === "back") key = "GoBack";
  else if (action === "home") key = "GoHome";
  else if (action === "recents") key = "AppSwitch";
  const pkg = act.package !== undefined ? validatePackageName(act.package) || "" : "";
  const url = act.url !== undefined ? validateHttpUrl(act.url) || "" : "";
  return {
    action,
    element_id: matched ? matched.id : 0,
    x, y, x2, y2,
    cx: clampCoord(act.cx ?? x, width),
    cy: clampCoord(act.cy ?? y, height),
    start_dist: Math.max(10, Number(act.start_dist) || 120),
    end_dist: Math.max(10, Number(act.end_dist) || 260),
    steps: Math.max(2, Math.min(24, Math.trunc(Number(act.steps) || 8))),
    ms: Math.max(20, Math.min(5000, Math.trunc(Number(act.ms) || (action === "long_press" ? 750 : 250)))),
    tap_hold_ms: act.tap_hold_ms !== undefined && Number.isFinite(Number(act.tap_hold_ms))
      ? Math.max(0, Math.min(500, Math.trunc(Number(act.tap_hold_ms))))
      : 18,
    text: String(act.text ?? ""),
    replace: parseStrictBool(act.replace, "replace"),
    submit: parseStrictBool(act.submit, "submit"),
    key,
    package: pkg,
    url,
    focus_target: Boolean(matched) || (hasCoords && (Number(act.x) > 0 || Number(act.y) > 0)),
    has_coords: hasCoords,
    has_element_id: Boolean(matched),
  };
}

function wantsBinaryFrame(opts = {}) {
  return opts?.binaryFrame === true
    || opts?.binary_frame === true
    || opts?.binary === true
    || String(opts?.obsEncoding ?? opts?.obs_encoding ?? "").trim().toLowerCase() === "binary";
}

function createDefaultEpisodeFields(slot) {
  return {
    episodeId: "",
    step: 0,
    done: false,
    maxSteps: 50,
    maxStaleSteps: 0,
    staleSteps: 0,
    obsMode: "hybrid",
    width: slot.width,
    height: slot.height,
    task: "",
    verifyCfg: null,
    subgoals: [],
    completedSubgoals: new Set(),
    detectCrashes: false,
    lastFrameHash: "",
    lastElements: [],
    lastUiXml: "",
    lastUiXmlFromFallback: false,
    trajectory: [],
    rewardConfig: { stepPenalty: -0.01, stalePenalty: -0.05, crashPenalty: -1.0, terminalReward: 1.0, subgoalScale: 0.25 },
  };
}

/**
 * Encodes a single RL step/reset/observe response or batch response into zero-base64 binary framing:
 *   [4-byte uint32BE metaLen][UTF-8 JSON metadata with frameByteOffset & frameByteLength][raw Buffers]
 */
export function encodeBinaryRlPayload(payload) {
  const frameChunks = [];
  let offset = 0;

  const stripObsFrame = (obs) => {
    if (!obs || typeof obs !== "object") return obs;
    const rawBuf = Buffer.isBuffer(obs.frameBuffer) && obs.frameBuffer.length > 0
      ? obs.frameBuffer
      : (typeof obs.frame_b64 === "string" && obs.frame_b64.length > 0 ? Buffer.from(obs.frame_b64, "base64") : null);
    const { frameBuffer: _fb, frame_b64: _b64, frameBase64: _b64c, ...rest } = obs;
    if (rawBuf && rawBuf.length > 0) {
      const byteOffset = offset;
      const byteLength = rawBuf.length;
      frameChunks.push(rawBuf);
      offset += byteLength;
      return { ...rest, frameByteOffset: byteOffset, frameByteLength: byteLength };
    }
    return { ...rest, frameByteOffset: 0, frameByteLength: 0 };
  };

  let meta;
  if (payload && Array.isArray(payload.results)) {
    meta = {
      ...payload,
      results: payload.results.map((item) => (
        item && typeof item === "object" && item.obs
          ? { ...item, obs: stripObsFrame(item.obs) }
          : item
      )),
    };
  } else if (payload && typeof payload === "object" && payload.obs) {
    meta = { ...payload, obs: stripObsFrame(payload.obs) };
  } else {
    meta = payload ?? {};
  }

  const metaBuf = Buffer.from(JSON.stringify(meta), "utf8");
  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeUInt32BE(metaBuf.length, 0);
  return Buffer.concat([lenBuf, metaBuf, ...frameChunks]);
}

/**
 * Decodes a zero-base64 binary RL payload produced by `encodeBinaryRlPayload`.
 * Attaches zero-copy `Buffer.subarray` views on `obs.frameBuffer`.
 */
export function decodeBinaryRlPayload(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) {
    throw new Error("invalid binary RL payload: shorter than 4-byte header");
  }
  const metaLen = buf.readUInt32BE(0);
  const dataStart = 4 + metaLen;
  if (dataStart > buf.length) {
    throw new Error("invalid binary RL payload: truncated metadata header");
  }
  const meta = JSON.parse(buf.subarray(4, dataStart).toString("utf8"));
  const dataLen = buf.length - dataStart;

  const attachObsFrame = (obs) => {
    if (!obs || typeof obs !== "object") return obs;
    const off = Number(obs.frameByteOffset ?? 0);
    const len = Number(obs.frameByteLength ?? 0);
    if (!Number.isInteger(off) || !Number.isInteger(len) || off < 0 || len < 0 || off + len > dataLen) {
      throw new Error(`invalid binary RL frame slice: offset=${off} length=${len} available=${dataLen}`);
    }
    obs.frameBuffer = len > 0 ? buf.subarray(dataStart + off, dataStart + off + len) : Buffer.alloc(0);
    return obs;
  };

  if (meta && Array.isArray(meta.results)) {
    for (const item of meta.results) {
      if (item && typeof item === "object" && item.obs) attachObsFrame(item.obs);
    }
  } else if (meta && typeof meta === "object" && meta.obs) {
    attachObsFrame(meta.obs);
  }
  return meta;
}

function summarizeLatencies(samples = []) {
  if (!samples.length) return { count: 0, mean_ms: 0, p50_ms: 0, p95_ms: 0 };
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const p50 = sorted[Math.floor(sorted.length * 0.5)];
  const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  return {
    count: sorted.length,
    mean_ms: Number((sum / sorted.length).toFixed(1)),
    p50_ms: Number(p50.toFixed(1)),
    p95_ms: Number(p95.toFixed(1)),
  };
}

export class RlEnvironmentManager {
  constructor({
    adbBin = findAdbBin(),
    execAdb = runAdb,
    dumpHierarchyForSlot = null,
    verifyConfigValidator = normalizeVerifyConfig,
  } = {}) {
    this.adbBin = adbBin;
    this.execAdb = execAdb;
    this.dumpHierarchyForSlot = dumpHierarchyForSlot || ((slot, dOpts) => this._defaultDumpHierarchyForSlot(slot, dOpts));
    this.verifyConfigValidator = verifyConfigValidator;
    this.states = new Map();
  }

  async _defaultDumpHierarchyForSlot(slot, dOpts = {}) {
    const exec = slot.execAdb || this.execAdb;
    let daemon = slot.uiDaemon || null;
    if (!daemon && exec === runAdb && fastHierarchyEnabled() && slot.adbSerial) {
      const st = this._getState(slot);
      if (st.pendingDaemonStop) await st.pendingDaemonStop;
      if (!st.ownedUiDaemon) st.ownedUiDaemon = new UiHierarchyDaemon({ idleTimeoutMs: 20_000 });
      daemon = st.ownedUiDaemon;
    }
    return resolveHierarchyDumper({
      daemon,
      adbBin: this.adbBin,
      serial: slot.adbSerial,
      execAdb: exec,
    }).dump({ adbBin: this.adbBin, serial: slot.adbSerial, execAdb: exec, ...dOpts });
  }

  _getState(slot) {
    let st = this.states.get(slot.id);
    if (!st) {
      st = {
        ...createDefaultEpisodeFields(slot),
        opChain: Promise.resolve(),
        ownedUiDaemon: null,
        pendingDaemonStop: null,
        totalResets: 0,
        totalSteps: 0,
        totalCrashes: 0,
        resetMsSamples: [],
        stepMsSamples: [],
        obsMsSamples: [],
      };
      this.states.set(slot.id, st);
    }
    return st;
  }

  clearSlotState(slot, { resetStats = false } = {}) {
    const st = this.states.get(slot?.id);
    if (!st) return Promise.resolve();
    if (st.ownedUiDaemon) {
      const prev = st.ownedUiDaemon;
      st.ownedUiDaemon = null;
      const stopP = st.pendingDaemonStop
        ? st.pendingDaemonStop.then(() => prev.stop().catch(() => {}))
        : prev.stop().catch(() => {});
      st.pendingDaemonStop = stopP;
      stopP.finally(() => {
        if (st.pendingDaemonStop === stopP) st.pendingDaemonStop = null;
      });
    }
    Object.assign(st, createDefaultEpisodeFields(slot), resetStats ? {
      totalResets: 0,
      totalSteps: 0,
      totalCrashes: 0,
      resetMsSamples: [],
      stepMsSamples: [],
      obsMsSamples: [],
    } : {});
    return st.pendingDaemonStop || Promise.resolve();
  }

  _withSlotLock(slot, fn) {
    const st = this._getState(slot);
    const next = st.opChain.then(fn, fn);
    st.opChain = next.catch(() => {});
    return next;
  }

  async _captureObs(slot, st, { obsMode = st.obsMode, width = st.width, height = st.height, includeActivity = true, includeFrame = true, binaryFrame = false } = {}) {
    const mode = OBS_MODES.has(obsMode) ? obsMode : "hybrid";
    const t0 = Date.now();
    const wantFrame = includeFrame && mode !== "tree";
    const wantTree = mode === "hybrid" || mode === "tree";
    const wantRgb = mode === "rgb888";
    let frameBuf = Buffer.alloc(0);
    let actualFormat = wantRgb ? "rgb888" : "png";
    let elements = [];
    let xmlBytes = 0;
    let activityInfo = { package: "", activity: "" };

    const captureFrame = async () => {
      if (!wantFrame) return Buffer.alloc(0);
      if (wantRgb) {
        try {
          return await slot.grpcClient.getScreenshot({ width, height, format: 2 });
        } catch (err) {
          if (/status 9|not posted/i.test(String(err?.message || ""))) {
            actualFormat = "png";
            return await slot.grpcClient.getScreenshot({ width, height, format: 0 });
          }
          throw err;
        }
      }
      return await slot.grpcClient.getScreenshot({ width, height, format: 0 });
    };

    const captureTree = async () => {
      if (!wantTree) return { xml: "", fromFallback: false };
      const res = await this.dumpHierarchyForSlot(slot, { maxElements: 120 });
      if (typeof res === "string") return { xml: res, fromFallback: false };
      const fromFallback = Boolean(
        res?.usedFallback
        || (Array.isArray(res?.attempts) && res.attempts.some((a) => a?.method === "daemon" && !a?.ok)),
      );
      return { xml: res?.xml || "", fromFallback };
    };

    const captureAct = async () => {
      if (!includeActivity) return { package: "", activity: "" };
      return getForegroundActivity({
        adbBin: this.adbBin,
        serial: slot.adbSerial,
        execAdb: slot.execAdb || this.execAdb,
        adbShell: slot.adbShell || null,
      }).catch(() => ({ package: "", activity: "" }));
    };

    const [fRes, treeRes, actRes] = await Promise.all([captureFrame(), captureTree(), captureAct()]);
    const xml = treeRes.xml;
    frameBuf = fRes || Buffer.alloc(0);
    if (xml) {
      xmlBytes = Buffer.byteLength(xml, "utf8");
      elements = parseUiHierarchy(xml, {
        sourceWidth: slot.grpcClient?.touchWidth || width,
        sourceHeight: slot.grpcClient?.touchHeight || height,
        targetWidth: width,
        targetHeight: height,
        maxElements: 120,
      });
    }
    activityInfo = actRes;
    const obsMs = Date.now() - t0;
    const frameHash = frameBuf.length ? frameDigest(frameBuf) : (xml ? frameDigest(Buffer.from(xml)) : "");
    st.obsMsSamples.push(obsMs);
    if (st.obsMsSamples.length > 200) st.obsMsSamples.shift();
    if (wantTree && width === st.width && height === st.height) {
      st.lastElements = elements;
      st.lastUiXml = xml || "";
      st.lastUiXmlFromFallback = Boolean(treeRes.fromFallback);
    } else if (!wantTree) {
      st.lastUiXml = "";
      st.lastUiXmlFromFallback = false;
    }

    return {
      obs: {
        mode,
        width,
        height,
        format: wantFrame ? actualFormat : "none",
        ...(binaryFrame
          ? { frameBuffer: frameBuf.length ? frameBuf : Buffer.alloc(0) }
          : { frame_b64: frameBuf.length ? frameBuf.toString("base64") : "" }),
        frame_bytes: frameBuf.length,
        frame_hash: frameHash,
        elements,
        element_count: elements.length,
        xml_bytes: xmlBytes,
        foreground_package: activityInfo.package || "",
        resumed_activity: activityInfo.activity || "",
        obs_ms: obsMs,
      },
      frameHash,
      frameBuf,
      actualFormat,
      wantTree,
      xml,
    };
  }

  async _executeRlAction(slot, norm, st) {
    const g = slot.grpcClient;
    const exec = slot.execAdb || this.execAdb;
    const adbShell = slot.adbShell || null;
    const scaleX = st?.width > 0 ? slot.width / st.width : 1;
    const scaleY = st?.height > 0 ? slot.height / st.height : 1;
    const scaleDist = (scaleX + scaleY) / 2;
    const sx = (v) => clampCoord(Math.round(v * scaleX), slot.width);
    const sy = (v) => clampCoord(Math.round(v * scaleY), slot.height);
    const x = sx(norm.x), y = sy(norm.y), x2 = sx(norm.x2), y2 = sy(norm.y2), cx = sx(norm.cx), cy = sy(norm.cy);
    const focusAndClear = async (clear = true) => {
      if (norm.focus_target) { await g.tap(x, y, { tapHoldMs: norm.tap_hold_ms }); await sleep(80); }
      if (clear) await clearFocusedText({ adbBin: this.adbBin, serial: slot.adbSerial, execAdb: exec, adbShell, timeoutMs: 8000 });
    };
    switch (norm.action) {
      case "tap": return g.tap(x, y, { tapHoldMs: norm.tap_hold_ms });
      case "double_tap": return typeof g.doubleTap === "function" ? g.doubleTap(x, y) : g.tap(x, y, { tapHoldMs: norm.tap_hold_ms });
      case "long_press": return typeof g.longPress === "function" ? g.longPress(x, y, norm.ms) : g.tap(x, y, { tapHoldMs: norm.tap_hold_ms });
      case "swipe": return g.swipe(x, y, x2, y2, norm.steps);
      case "drag": return typeof g.drag === "function" ? g.drag(x, y, x2, y2, { holdMs: norm.ms, steps: norm.steps }) : g.swipe(x, y, x2, y2, norm.steps);
      case "pinch": return g.pinch(cx, cy, Math.max(10, Math.round(norm.start_dist * scaleDist)), Math.max(10, Math.round(norm.end_dist * scaleDist)), { steps: norm.steps });
      case "type":
        if (norm.focus_target && !norm.replace && norm.text && typeof g.setClipboard === "function") {
          const [, preloaded] = await Promise.all([
            g.tap(x, y, { tapHoldMs: norm.tap_hold_ms }),
            g.setClipboard(norm.text).then(() => true).catch(() => false),
          ]);
          await sleep(80);
          await g.typeText(norm.text, { adbSerial: slot.adbSerial, adbShell, clipboardPreloaded: preloaded });
        } else {
          await focusAndClear(norm.replace);
          await g.typeText(norm.text, { adbSerial: slot.adbSerial, adbShell });
        }
        if (norm.submit) await g.sendKey({ key: "Enter" });
        return;
      case "clear_text":
        return focusAndClear(true);
      case "clipboard_set": return g.setClipboard(norm.text);
      case "key":
      case "back":
      case "home":
      case "recents": return g.sendKey({ key: norm.key });
      case "open_app": return launchAndroidPackage(norm.package, { adbBin: this.adbBin, adbSerial: slot.adbSerial, execAdb: exec, adbShell });
      case "open_url": return openAndroidUrl(norm.url, { adbBin: this.adbBin, serial: slot.adbSerial, execAdb: exec, adbShell, timeoutMs: 12_000 });
      case "wait": return sleep(norm.ms);
      case "done":
      case "need_human": return;
      default: throw Object.assign(new Error(`unsupported action: ${norm.action}`), { status: 400, code: "invalid_action" });
    }
  }

  _appendTrajectory(st, entry) {
    st.trajectory.push(entry);
    if (st.trajectory.length > MAX_TRAJECTORY_STEPS) st.trajectory.shift();
  }

  reset(slot, opts = {}) {
    return this._withSlotLock(slot, () => this._resetLocked(slot, opts));
  }

  async _resetLocked(slot, opts = {}) {
    const t0 = Date.now();
    const st = this._getState(slot);
    // Validate all caller-supplied parameters BEFORE any device I/O or state mutation.
    const snapshot = String(opts.snapshot || "").trim();
    if (snapshot && !SNAPSHOT_NAME_RE.test(snapshot)) {
      throw Object.assign(new Error("invalid snapshot name"), { status: 400, code: "invalid_snapshot_name" });
    }
    const launchPkg = opts.launch_package ? validatePackageName(opts.launch_package) : "";
    if (opts.launch_package && !launchPkg) {
      throw Object.assign(new Error("invalid launch_package"), { status: 400, code: "invalid_package" });
    }
    const launchUrl = !opts.launch_package && opts.launch_url ? validateHttpUrl(opts.launch_url) : "";
    if (!opts.launch_package && opts.launch_url && !launchUrl) {
      throw Object.assign(new Error("invalid launch_url"), { status: 400, code: "invalid_url" });
    }
    const verifyCfg = opts.verify !== undefined && opts.verify !== null
      ? (this.verifyConfigValidator ? this.verifyConfigValidator(opts.verify) : opts.verify)
      : null;

    if (opts.auto_recover !== false && slot.vmState === MobileSandboxVmState.Faulted) {
      slot.transitionVm(MobileSandboxVmEvent.Recover);
      slot.autoPaused = true;
      slot.knownRunning = false;
    }
    let adbReady = null;
    let snapshotMs = 0;
    if (snapshot) {
      await Promise.all([
        slot.uiDaemon?.stop?.(),
        st.pendingDaemonStop || Promise.resolve(),
        st.ownedUiDaemon ? st.ownedUiDaemon.stop().catch(() => {}) : Promise.resolve(),
        slot.adbShell?.stop?.(),
      ]);
      slot.invalidateFrameCache?.();
      const ts = Date.now();
      const loadRes = await slot.grpcClient.loadSnapshot(snapshot);
      snapshotMs = Date.now() - ts;
      if (!loadRes?.success) {
        throw Object.assign(new Error(`snapshot load failed: ${loadRes?.err || snapshot}`), { status: 500, code: "snapshot_load_failed" });
      }
      await slot.ensureAwake();
      if (opts.wait_adb !== false) {
        adbReady = await waitForAdbReady({ adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb, timeoutMs: 15_000 });
      }
    } else {
      await slot.ensureAwake();
    }

    if (opts.disable_animations) {
      await setAnimationScales(0, { adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb }).catch(() => {});
    }
    if (opts.persona && typeof opts.persona === "object") {
      await applyPersona({ ...opts.persona, grpc: slot.grpcClient, adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb });
    }
    if (launchPkg) {
      await launchAndroidPackage(launchPkg, { adbBin: this.adbBin, adbSerial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb, adbShell: slot.adbShell || null });
    } else if (launchUrl) {
      await openAndroidUrl(launchUrl, { adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb, adbShell: slot.adbShell || null, timeoutMs: 12_000 });
    }

    const detectCrashes = opts.detect_crashes !== undefined ? Boolean(opts.detect_crashes) : false;
    if (opts.clear_logcat || detectCrashes) {
      await clearLogcat({ adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb, adbShell: slot.adbShell || null }).catch(() => {});
    }

    const obsMode = OBS_MODES.has(opts.obs_mode) ? opts.obs_mode : "hybrid";
    const width = Math.max(64, Math.min(2160, Math.trunc(Number(opts.width) || slot.width)));
    const height = Math.max(64, Math.min(2160, Math.trunc(Number(opts.height) || slot.height)));
    const rc = opts.reward_config && typeof opts.reward_config === "object" ? opts.reward_config : {};

    Object.assign(st, {
      episodeId: `ep_${crypto.randomBytes(6).toString("hex")}`,
      step: 0,
      done: false,
      maxSteps: Math.max(1, Math.min(500, Math.trunc(Number(opts.max_steps) || 50))),
      maxStaleSteps: Math.max(0, Math.min(100, Math.trunc(Number(opts.max_stale_steps) || 0))),
      staleSteps: 0,
      obsMode,
      width,
      height,
      task: String(opts.task || opts.goal || ""),
      verifyCfg,
      subgoals: Array.isArray(opts.subgoals) ? opts.subgoals : [],
      completedSubgoals: new Set(),
      detectCrashes,
      lastFrameHash: "",
      lastElements: [],
      lastUiXml: "",
      lastUiXmlFromFallback: false,
      trajectory: [],
      rewardConfig: {
        stepPenalty: Number.isFinite(Number(rc.step_penalty)) ? Number(rc.step_penalty) : -0.01,
        stalePenalty: Number.isFinite(Number(rc.stale_penalty)) ? Number(rc.stale_penalty) : -0.05,
        crashPenalty: Number.isFinite(Number(rc.crash_penalty)) ? Number(rc.crash_penalty) : -1.0,
        terminalReward: Number.isFinite(Number(rc.terminal_reward)) ? Number(rc.terminal_reward) : 1.0,
        subgoalScale: Number.isFinite(Number(rc.subgoal_scale)) ? Number(rc.subgoal_scale) : 0.25,
      },
    });
    slot.invalidateFrameCache?.();

    const { obs, frameHash } = await this._captureObs(slot, st, {
      obsMode, width, height, includeActivity: opts.include_activity !== false, includeFrame: opts.include_frame !== false,
      binaryFrame: wantsBinaryFrame(opts),
    });
    st.lastFrameHash = frameHash;
    st.totalResets += 1;
    const resetMs = Date.now() - t0;
    st.resetMsSamples.push(resetMs);
    if (st.resetMsSamples.length > 100) st.resetMsSamples.shift();

    this._appendTrajectory(st, {
      episode_id: st.episodeId, step: 0, action: "reset", reward: 0, done: false, truncated: false,
      frame_hash: frameHash, foreground_package: obs.foreground_package, reset_ms: resetMs, ts_ms: Date.now(),
    });
    return {
      ok: true,
      phone_id: slot.id,
      episode_id: st.episodeId,
      step: 0,
      obs,
      info: {
        snapshot: snapshot || null,
        snapshot_ms: snapshotMs,
        adb_ready: adbReady,
        reset_ms: resetMs,
        max_steps: st.maxSteps,
        max_stale_steps: st.maxStaleSteps,
        obs_mode: obsMode,
      },
    };
  }

  observe(slot, opts = {}) {
    return this._withSlotLock(slot, () => this._observeLocked(slot, opts));
  }

  async _observeLocked(slot, opts = {}) {
    await slot.ensureAwake();
    const st = this._getState(slot);
    const { obs } = await this._captureObs(slot, st, {
      obsMode: opts.obs_mode || st.obsMode,
      width: opts.width ? Math.max(64, Math.min(2160, Math.trunc(Number(opts.width)))) : st.width,
      height: opts.height ? Math.max(64, Math.min(2160, Math.trunc(Number(opts.height)))) : st.height,
      includeActivity: opts.include_activity !== false,
      includeFrame: opts.include_frame !== false,
      binaryFrame: wantsBinaryFrame(opts),
    });
    return { ok: true, phone_id: slot.id, episode_id: st.episodeId, step: st.step, obs };
  }

  step(slot, opts = {}) {
    return this._withSlotLock(slot, () => this._stepLocked(slot, opts));
  }

  async _stepLocked(slot, opts = {}) {
    const t0 = Date.now();
    await slot.ensureAwake();
    const st = this._getState(slot);
    if (!st.episodeId) st.episodeId = `ep_${crypto.randomBytes(6).toString("hex")}`;
    if (st.done) {
      throw Object.assign(new Error("episode already terminated; call reset before stepping again"), { status: 409, code: "episode_done" });
    }
    const nextStep = st.step + 1;
    const rawAction = (opts.action && typeof opts.action === "object" && !Array.isArray(opts.action)) ? opts.action : opts;
    const norm = normalizeRlAction(rawAction, { width: st.width, height: st.height, elements: st.lastElements });
    const hasValidTarget = norm.action === "open_app" ? Boolean(norm.package)
      : norm.action === "open_url" ? Boolean(norm.url)
        : (norm.action === "key" || norm.action === "back" || norm.action === "home" || norm.action === "recents") ? Boolean(norm.key)
          : true;

    const guard = mobile_sandbox_guard_action({
      action: ACTION_KIND_MAP[norm.action],
      sensitive_detected: Boolean(opts.sensitive_detected),
      has_coords: norm.has_coords,
      has_element_id: norm.has_element_id,
      has_valid_target: hasValidTarget,
      step: nextStep,
      max_steps: st.maxSteps,
    });
    if (guard.verdict === MobileSandboxActionGuardVerdict.DenyBudget) {
      st.done = true;
      throw Object.assign(new Error(`episode step budget exceeded (${nextStep} > ${st.maxSteps}); call reset`), { status: 409, code: "step_budget_exceeded" });
    }
    if (guard.verdict === MobileSandboxActionGuardVerdict.DenyInvalid) {
      throw Object.assign(new Error(`invalid target for RL action: ${norm.action}`), { status: 400, code: "invalid_action" });
    }
    const needHuman = guard.verdict === MobileSandboxActionGuardVerdict.ForceNeedHuman || norm.action === "need_human";
    const agentDone = norm.action === "done";

    const te0 = Date.now();
    if (!needHuman && !agentDone && guard.verdict === MobileSandboxActionGuardVerdict.Allow) {
      await this._executeRlAction(slot, norm, st);
    }
    // Commit executed step accounting immediately after action execution, before
    // cache invalidation or observation, so a later error cannot let the caller replay.
    st.step = nextStep;
    st.totalSteps += 1;
    if (nextStep >= st.maxSteps) st.done = true;
    if (!needHuman && !agentDone && guard.verdict === MobileSandboxActionGuardVerdict.Allow) {
      slot.invalidateFrameCache?.();
    }
    const execMs = Date.now() - te0;

    const settleMs = Math.max(0, Math.min(3000, Math.trunc(Number(opts.settle_ms) || 0)));
    if (settleMs > 0 && !needHuman && !agentDone && norm.action !== "wait") await sleep(settleMs);

    const checkCrash = opts.detect_crashes !== undefined ? Boolean(opts.detect_crashes) : st.detectCrashes;
    const defaultCrash = { crash_detected: false, anr_detected: false, fatal_count: 0, anr_count: 0, events: [] };
    const includeActivity = opts.include_activity !== false;
    const [obsRes, crashScan] = await Promise.all([
      this._captureObs(slot, st, {
        obsMode: opts.obs_mode || st.obsMode,
        width: st.width,
        height: st.height,
        includeActivity,
        includeFrame: opts.include_frame !== false,
        binaryFrame: wantsBinaryFrame(opts),
      }),
      checkCrash
        ? scanCrashAndAnr({ adbBin: this.adbBin, serial: slot.adbSerial, execAdb: slot.execAdb || this.execAdb, adbShell: slot.adbShell || null }).catch(() => defaultCrash)
        : Promise.resolve(defaultCrash),
    ]);
    const { obs, frameHash, frameBuf, actualFormat, wantTree, xml: obsXml } = obsRes;
    const frameChanged = Boolean(!st.lastFrameHash || !frameHash || frameHash !== st.lastFrameHash);
    st.staleSteps = frameChanged ? 0 : st.staleSteps + 1;
    st.lastFrameHash = frameHash;
    if (checkCrash && (crashScan.crash_detected || crashScan.anr_detected)) st.totalCrashes += 1;

    const shouldVerify = Boolean(st.verifyCfg && (agentDone || opts.verify_now || nextStep >= st.maxSteps));
    const shouldEvalSubgoals = st.subgoals.length > 0 && !shouldVerify;
    let verification = null;
    let evidence = null;
    let subgoalResults = [];
    const obsUiText = obsXml ? extractAllUiText(obsXml) : null;
    const canEvalSubgoalsInMemory = shouldEvalSubgoals && st.subgoals.every((sg) => {
      const k = String(sg?.kind || "").trim().toLowerCase();
      if (!IN_MEMORY_SUBGOAL_KINDS.has(k)) return false;
      if (k === "ui_text") return wantTree && Boolean(obsXml) && !obsUiText?.truncated;
      return includeActivity;
    });
    if (canEvalSubgoalsInMemory) {
      const combinedUiText = obsUiText ? obsUiText.text : "";
      subgoalResults = evaluateSubgoals(st.subgoals, {
        resumedPackage: obs.foreground_package,
        resumedActivity: obs.resumed_activity,
        combinedUiText,
      });
    } else if (shouldVerify || shouldEvalSubgoals) {
      const vcfg = st.verifyCfg || {};
      const subgoalSettings = st.subgoals
        .filter((s) => s?.kind === "setting" && s.namespace && s.key)
        .map((s) => ({ namespace: s.namespace, key: s.key }));
      const mergedSettingsKeys = [...(shouldVerify ? (vcfg.settingsKeys || []) : []), ...subgoalSettings];
      const captured = await captureAndroidEvidence({
        grpc: slot.grpcClient,
        adbBin: this.adbBin,
        serial: slot.adbSerial,
        execAdb: slot.execAdb || this.execAdb,
        adbShell: slot.adbShell || null,
        dumpHierarchy: (dOpts) => this.dumpHierarchyForSlot(slot, dOpts),
        ...(shouldVerify ? {
          nonce: vcfg.nonce,
          expectedPackage: vcfg.expectedPackage,
          expectedActivity: vcfg.expectedActivity,
          expectedTimezone: vcfg.expectedTimezone,
          expectedSender: vcfg.expectedSender,
          expectedClipboard: vcfg.expectedClipboard,
          expectedUiText: vcfg.expectedUiText,
          forbiddenUiText: vcfg.forbiddenUiText,
          expectedNotifications: vcfg.expectedNotifications,
          fileChecks: vcfg.fileChecks,
          contentQueries: vcfg.contentQueries,
          requireNoCrash: vcfg.requireNoCrash,
          requireNoAnr: vcfg.requireNoAnr,
          checkSms: vcfg.checkSms,
          smsLimit: vcfg.smsLimit,
          minSmsDateMs: vcfg.minSmsDateMs,
        } : {}),
        settingsKeys: mergedSettingsKeys,
        subgoals: st.subgoals,
        afterPng: actualFormat === "png" && frameBuf.length ? frameBuf : null,
        uiXml: st.lastUiXml || "",
        uiXmlFromFallback: Boolean(st.lastUiXmlFromFallback),
        uiNodes: obs.elements,
      });
      evidence = captured.bundle;
      subgoalResults = captured.meta?.subgoal_results || [];
      if (shouldVerify) {
        verification = await verifyTask({ goal: st.task || "verify rl episode", rubric: vcfg.rubric || {}, bundle: captured.bundle, swapCheck: false });
      }
    }

    // Fail-closed anti-reward-hacking: terminal reward requires an active verify config AND passing L0 verdict.
    const l0TerminalOk = Boolean(shouldVerify && verification?.verdict === "pass");

    const kernelStep = mobile_sandbox_rl_episode_step({
      step: nextStep,
      max_steps: st.maxSteps,
      crash_detected: Boolean(crashScan.crash_detected),
      anr_detected: Boolean(crashScan.anr_detected),
      stale_steps: st.staleSteps,
      max_stale_steps: st.maxStaleSteps,
      agent_done: agentDone,
      need_human: needHuman,
      l0_terminal_ok: l0TerminalOk,
    });
    st.done = Boolean(kernelStep.done);

    let subgoalReward = 0;
    const newlyCompletedSubgoals = [];
    for (const sr of subgoalResults) {
      if (sr.ok && !st.completedSubgoals.has(sr.id)) {
        st.completedSubgoals.add(sr.id);
        newlyCompletedSubgoals.push(sr.id);
        subgoalReward += sr.weight * st.rewardConfig.subgoalScale;
      }
    }
    const reward = Number((
      st.rewardConfig.stepPenalty
      + (!frameChanged ? st.rewardConfig.stalePenalty : 0)
      + ((crashScan.crash_detected || crashScan.anr_detected) ? st.rewardConfig.crashPenalty : 0)
      + subgoalReward
      + (kernelStep.allow_terminal_reward ? st.rewardConfig.terminalReward : 0)
    ).toFixed(4));

    const stepMs = Date.now() - t0;
    st.stepMsSamples.push(stepMs);
    if (st.stepMsSamples.length > 200) st.stepMsSamples.shift();

    const outcomeName = RL_OUTCOME_NAMES[kernelStep.outcome] || "continue";
    const info = {
      action: norm.action,
      exec_ms: execMs,
      settle_ms: settleMs,
      obs_ms: obs.obs_ms,
      step_ms: stepMs,
      frame_changed: frameChanged,
      stale_steps: st.staleSteps,
      crash_detected: crashScan.crash_detected,
      anr_detected: crashScan.anr_detected,
      crash_events: crashScan.events,
      subgoal_results: subgoalResults,
      newly_completed_subgoals: newlyCompletedSubgoals,
      reward_breakdown: {
        step_penalty: st.rewardConfig.stepPenalty,
        stale_penalty: !frameChanged ? st.rewardConfig.stalePenalty : 0,
        crash_penalty: (crashScan.crash_detected || crashScan.anr_detected) ? st.rewardConfig.crashPenalty : 0,
        subgoal_reward: Number(subgoalReward.toFixed(4)),
        terminal_reward: kernelStep.allow_terminal_reward ? st.rewardConfig.terminalReward : 0,
      },
      ...(verification ? { verification, evidence } : {}),
    };

    this._appendTrajectory(st, {
      episode_id: st.episodeId,
      step: nextStep,
      action: norm,
      reward,
      terminated: kernelStep.done && !kernelStep.truncated,
      truncated: kernelStep.truncated,
      done: kernelStep.done,
      outcome: outcomeName,
      frame_hash: frameHash,
      foreground_package: obs.foreground_package,
      crash_detected: crashScan.crash_detected,
      anr_detected: crashScan.anr_detected,
      step_ms: stepMs,
      obs_ms: obs.obs_ms,
      exec_ms: execMs,
      ts_ms: Date.now(),
    });

    return {
      ok: true,
      phone_id: slot.id,
      episode_id: st.episodeId,
      step: nextStep,
      obs,
      reward,
      terminated: kernelStep.done && !kernelStep.truncated,
      truncated: kernelStep.truncated,
      done: kernelStep.done,
      outcome: outcomeName,
      info,
    };
  }

  async batch(ops = [], runWithSlot, { binaryFrame = false } = {}) {
    if (!Array.isArray(ops) || !ops.length) {
      throw Object.assign(new Error("ops must be a non-empty array"), { status: 400, code: "invalid_batch" });
    }
    const t0 = Date.now();
    const settled = await Promise.allSettled(ops.map((item) => runWithSlot(item, (slot) => {
      const op = String(item?.op || "step").toLowerCase();
      const opOpts = binaryFrame ? { ...item, binaryFrame: true } : item;
      if (op === "reset") return this.reset(slot, opOpts);
      if (op === "observe") return this.observe(slot, opOpts);
      return this.step(slot, opOpts);
    })));
    const wallMs = Date.now() - t0;
    const results = settled.map((r, i) => r.status === "fulfilled"
      ? r.value
      : { ok: false, phone_id: ops[i]?.phone_id || ops[i]?.phone || "", error: r.reason?.code || "batch_error", message: String(r.reason?.message || r.reason) });
    const succeeded = results.filter((r) => r.ok).length;
    return {
      ok: succeeded === results.length,
      wall_ms: wallMs,
      count: results.length,
      succeeded,
      failed: results.length - succeeded,
      steps_per_sec: wallMs > 0 ? Number(((succeeded * 1000) / wallMs).toFixed(2)) : 0,
      results,
    };
  }

  getTrajectory(slot) {
    const st = this._getState(slot);
    return { ok: true, phone_id: slot.id, episode_id: st.episodeId, count: st.trajectory.length, steps: [...st.trajectory] };
  }

  getStats(slot) {
    const st = this._getState(slot);
    const stepLat = summarizeLatencies(st.stepMsSamples);
    return {
      ok: true,
      phone_id: slot.id,
      episode_id: st.episodeId,
      current_step: st.step,
      total_resets: st.totalResets,
      total_steps: st.totalSteps,
      total_crashes: st.totalCrashes,
      reset_latency: summarizeLatencies(st.resetMsSamples),
      step_latency: stepLat,
      obs_latency: summarizeLatencies(st.obsMsSamples),
      est_steps_per_sec: stepLat.mean_ms > 0 ? Number((1000 / stepLat.mean_ms).toFixed(2)) : 0,
    };
  }
}
