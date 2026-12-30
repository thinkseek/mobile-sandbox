// Zero-dependency Node 22 ESM Multi-Tenant Mobile Sandbox Gateway.
// Features: HTTP/2 gRPC capture (PNG/RGB888/RGBA8888), persistent UiHierarchyDaemon & ADB shell,
// hardened exclusive slot leases & bijective fleet validation, frame cache invalidation,
// broadened Android device/app/sensor/file/logcat/notification APIs, first-class RL Env / VecEnv,
// Cairn-verified VM FSM + L0 verification + RL episode kernel, and loopback/token security guards.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { EmulatorGrpcClient, clampCoord, findAdbBin, mapKeyName, runAdb, sleep } from "./grpc_client.mjs";
import {
  applyPersona,
  clearAppData,
  clearLogcat,
  clearNotifications,
  forceStopApp,
  grantPermissions,
  injectSms,
  listNotifications,
  listPackages,
  openAndroidUrl,
  probeAndroidHost,
  probeDeviceCapabilities,
  pullFile,
  pushFile,
  readLogcat,
  readSmsInbox,
  resolveJailedHostPath,
  revokePermissions,
  scanCrashAndAnr,
  setAnimationScales,
  setNetworkState,
  setOrientation,
  startIntent,
  statRemoteFile,
  uninstallApp,
  waitForAdbReady,
} from "./driver_android.mjs";
import { dumpAndroidHierarchy, frameDigest, parseUiHierarchy } from "./hybrid_perception.mjs";
import { UiHierarchyDaemon, fastHierarchyEnabled, resolveHierarchyDumper } from "./fast_hierarchy.mjs";
import { PersistentAdbShell } from "./adb_shell.mjs";
import { RlEnvironmentManager, decodeBinaryRlPayload, encodeBinaryRlPayload } from "./rl_env.mjs";
import { renderUiConsoleHtml } from "./ui_console.mjs";
export { decodeBinaryRlPayload, encodeBinaryRlPayload };
import { MultiOsRlEnvManager } from "./vm_rl_env.mjs";
import { launchAndroidPackage, runVerifiedLoop, runVisionTask, validateHttpUrl, validatePackageName } from "./vision_agent.mjs";
import { captureAndroidEvidence } from "./evidence_collector.mjs";
import { normalizeVerifyConfig, verifyTask } from "./verifier.mjs";
import { createVmFleetManager } from "./vm_fleet.mjs";
import {
  MobileSandboxVmState,
  MobileSandboxVmEvent,
  MobileSandboxVmTransitionStatus,
  mobile_sandbox_vm_transition,
} from "./generated/cairn_verified.ts";

const SNAPSHOT_NAME_RE = /^[a-zA-Z0-9_-]{1,40}$/;
const USER_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const ALLOWED_VLM_REASONING_EFFORTS = new Set(["none", "minimal", "low", "medium", "high"]);
const MAX_JSON_BODY = 262_144;
const BOUNDARY = "msframe";
const JPEG_SOI = Buffer.from([0xff, 0xd8]);
const JPEG_EOI = Buffer.from([0xff, 0xd9]);

export function findFfmpegBin() {
  for (const c of [process.env.MOBILE_SANDBOX_FFMPEG_BIN, process.env.PA_FFMPEG_BIN, "/opt/tiger/ss_bin/ffmpeg", "/usr/bin/ffmpeg", "/usr/local/bin/ffmpeg"].filter(Boolean)) {
    try { if (fs.existsSync(c)) return c; } catch {}
  }
  return null;
}

class PersistentJpegEncoder {
  constructor({ ffmpegBin, width, height, qv = 8 }) {
    Object.assign(this, { ffmpegBin, width, height, qv, proc: null, buf: Buffer.alloc(0), waiters: [], queue: Promise.resolve() });
  }
  _ensureProc() {
    if (this.proc && !this.proc.killed && this.proc.exitCode === null) return this.proc;
    const p = spawn(this.ffmpegBin, [
      "-loglevel", "error", "-probesize", "32", "-analyzeduration", "0",
      "-fflags", "nobuffer", "-flags", "low_delay", "-threads", "1",
      "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", `${this.width}x${this.height}`, "-r", "30", "-i", "pipe:0",
      "-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", String(this.qv), "-threads", "1", "-flush_packets", "1", "pipe:1",
    ], { stdio: ["pipe", "pipe", "ignore"] });
    this.buf = Buffer.alloc(0);
    p.stdout.on("data", (chunk) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
      while (true) {
        const s = this.buf.indexOf(JPEG_SOI);
        if (s < 0) { this.buf = Buffer.alloc(0); break; }
        const e = this.buf.indexOf(JPEG_EOI, s + 2);
        if (e < 0) { if (s > 0) this.buf = this.buf.subarray(s); break; }
        const jpg = Buffer.from(this.buf.subarray(s, e + 2));
        this.buf = this.buf.subarray(e + 2);
        const w = this.waiters.shift();
        if (w) w.resolve(jpg);
      }
    });
    const failAll = () => {
      if (this.proc === p) this.proc = null;
      while (this.waiters.length) this.waiters.shift().reject(new Error("ffmpeg encoder closed"));
    };
    p.on("error", failAll);
    p.on("exit", failAll);
    p.stdin.on("error", () => {});
    return (this.proc = p);
  }
  encode(rawBuf) {
    const task = () => new Promise((resolve, reject) => {
      const p = this._ensureProc();
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(entry);
        if (idx >= 0) this.waiters.splice(idx, 1);
        this.close();
        reject(new Error("ffmpeg encode timeout"));
      }, 2500);
      const entry = {
        resolve: (jpg) => { clearTimeout(timer); resolve(jpg); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      };
      this.waiters.push(entry);
      try { p.stdin.write(rawBuf); } catch (err) { entry.reject(err); }
    });
    const out = this.queue.then(task, task);
    this.queue = out.catch(() => {});
    return out;
  }
  close() {
    const p = this.proc;
    this.proc = null;
    if (p) { try { p.kill(); } catch {} }
    while (this.waiters.length) this.waiters.shift().reject(new Error("ffmpeg encoder stopped"));
    this.buf = Buffer.alloc(0);
  }
}

export class FrameBroadcaster {
  constructor({ grpc, width, height, ffmpegBin = findFfmpegBin(), qv = 8, shouldStop = null }) {
    Object.assign(this, {
      grpc, width, height, qv, shouldStop, clients: new Set(), draining: new WeakSet(),
      pendingFrames: new WeakMap(), maxClientBufferBytes: 4 * 1024 * 1024, abortCtrl: null,
      lastFrame: null, lastHash: "", cacheEpoch: 0, lastEncodeMs: 0, serverFps: 0, skippedDuplicates: 0,
      encoder: ffmpegBin ? new PersistentJpegEncoder({ ffmpegBin, width, height, qv }) : null,
    });
    this.useRgbaJpeg = Boolean(this.encoder);
  }
  addClient(req, res) {
    res.writeHead(200, {
      "Content-Type": `multipart/x-mixed-replace; boundary=${BOUNDARY}`,
      "Cache-Control": "no-store, no-cache",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    req.socket?.setNoDelay?.(true);
    res.socket?.setNoDelay?.(true);
    this.clients.add(res);
    if (this.lastFrame) this._writeFrame(res, this.lastFrame);
    const cleanup = () => {
      this.clients.delete(res);
      this.draining.delete(res);
      this.pendingFrames.delete(res);
      if (this.clients.size === 0) this.stop();
    };
    req.on("close", cleanup);
    res.on("close", cleanup);
    res.on("error", cleanup);
    if (!this.abortCtrl) this._start();
  }
  _writeFrame(res, buf) {
    if (res.destroyed || res.writableEnded) {
      this.clients.delete(res);
      this.draining.delete(res);
      this.pendingFrames.delete(res);
      return;
    }
    const ct = this.useRgbaJpeg ? "image/jpeg" : "image/png";
    const header = Buffer.from(`--${BOUNDARY}\r\nContent-Type: ${ct}\r\nContent-Length: ${buf.length}\r\n\r\n`);
    const projectedBytes = (res.writableLength || 0) + header.length + buf.length + 2;
    if (projectedBytes > this.maxClientBufferBytes) {
      this.clients.delete(res);
      this.draining.delete(res);
      this.pendingFrames.delete(res);
      try { res.destroy(); } catch {}
      return;
    }
    if (this.draining.has(res) || res.writableNeedDrain) {
      this.pendingFrames.set(res, buf);
      return;
    }
    const chunk = Buffer.concat([header, buf, Buffer.from("\r\n")]);
    try {
      const ok = res.write(chunk);
      if (ok === false) {
        this.draining.add(res);
        res.once?.("drain", () => {
          this.draining.delete(res);
          const pending = this.pendingFrames.get(res);
          if (pending !== undefined && this.clients.has(res)) {
            this.pendingFrames.delete(res);
            this._writeFrame(res, pending);
          }
        });
      }
    } catch {
      this.clients.delete(res);
      this.draining.delete(res);
      this.pendingFrames.delete(res);
    }
  }
  async _start() {
    const ctrl = new AbortController();
    this.abortCtrl = ctrl;
    let frames = 0, winStart = Date.now(), backoffMs = 250;
    try {
      while (this.clients.size > 0 && !ctrl.signal.aborted) {
        if (this.shouldStop?.()) { this.stop(); break; }
        try {
          const format = this.useRgbaJpeg ? 2 : 0;
          for await (const raw of this.grpc.streamScreenshot({ width: this.width, height: this.height, format, signal: ctrl.signal })) {
            if (this.clients.size === 0 || ctrl.signal.aborted) break;
            if (this.shouldStop?.()) { this.stop(); break; }
            backoffMs = 250;
            const hash = frameDigest(raw);
            if (hash === this.lastHash && this.lastFrame) {
              this.skippedDuplicates += 1;
              continue;
            }
            const t0 = Date.now();
            const startCacheEpoch = this.cacheEpoch;
            const frame = this.encoder ? await this.encoder.encode(raw) : raw;
            if (this.clients.size === 0 || ctrl.signal.aborted || this.shouldStop?.()) { this.stop(); break; }
            this.lastEncodeMs = Date.now() - t0;
            if (this.cacheEpoch === startCacheEpoch) {
              this.lastHash = hash;
              this.lastFrame = frame;
            }
            for (const c of this.clients) this._writeFrame(c, frame);
            frames += 1;
            const now = Date.now();
            if (now - winStart >= 1000) {
              this.serverFps = Math.round((frames * 1000) / (now - winStart));
              frames = 0; winStart = now;
            }
          }
        } catch (err) {
          if (this.useRgbaJpeg && /status 9|not posted|unsupported|invalid/i.test(String(err?.message || ""))) {
            this.useRgbaJpeg = false;
            this.encoder?.close?.();
            this.encoder = null;
            this.clearCache();
            backoffMs = 0;
            continue;
          }
        }
        if (this.clients.size === 0 || ctrl.signal.aborted) break;
        if (backoffMs > 0) await sleep(backoffMs);
        backoffMs = backoffMs > 0 ? Math.min(2000, backoffMs * 2) : 250;
      }
    } finally {
      if (this.abortCtrl === ctrl) this.abortCtrl = null;
    }
  }
  clearCache() {
    this.cacheEpoch += 1;
    this.lastFrame = null;
    this.lastHash = "";
  }
  stop() {
    if (this.abortCtrl) { this.abortCtrl.abort(); this.abortCtrl = null; }
    for (const c of this.clients) { try { c.end(); } catch {} }
    this.clients.clear();
    this.encoder?.close();
    this.clearCache();
    this.serverFps = 0;
  }
}

export function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": body.length, "Cache-Control": "no-store" });
  res.end(body);
}

function wantsBinaryRlResponse(req, body) {
  if (String(req.headers.accept || "").toLowerCase().includes("application/octet-stream")) return true;
  return body?.binary === true
    || body?.binaryFrame === true
    || body?.binary_frame === true
    || String(body?.obs_encoding ?? body?.obsEncoding ?? "").trim().toLowerCase() === "binary";
}

function sendBinaryRl(res, status, payload) {
  const body = encodeBinaryRlPayload(payload);
  res.writeHead(status, { "Content-Type": "application/octet-stream", "Content-Length": body.length, "Cache-Control": "no-store" });
  res.end(body);
}

function sendRlResponse(req, reqBody, res, status, payload) {
  return wantsBinaryRlResponse(req, reqBody) ? sendBinaryRl(res, status, payload) : sendJson(res, status, payload);
}

export function normalizeHostHeader(hostHeader) {
  const raw = String(hostHeader || "").trim().toLowerCase();
  if (!raw) return "";
  return raw.startsWith("[")
    ? raw.slice(1, raw.indexOf("]") > 0 ? raw.indexOf("]") : undefined)
    : raw.split(":")[0];
}

export function isLoopbackHost(hostHeader) {
  const host = normalizeHostHeader(hostHeader);
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

export function parseAllowedHosts(input = process.env.MOBILE_SANDBOX_ALLOWED_HOSTS || "") {
  const list = Array.isArray(input) ? input : String(input || "").split(",");
  const set = new Set();
  for (const item of list) {
    const h = normalizeHostHeader(item);
    if (h) set.add(h);
  }
  return set;
}

export function isAllowedHost(hostHeader, allowedHosts = null, { hasAuth = false } = {}) {
  if (isLoopbackHost(hostHeader)) return true;
  if (!hasAuth || !allowedHosts || allowedHosts.size === 0) return false;
  const host = normalizeHostHeader(hostHeader);
  if (!host) return false;
  return allowedHosts.has("*") || allowedHosts.has(host);
}

export function parseUserTokens(input = null, filePath = process.env.MOBILE_SANDBOX_USERS_FILE || "") {
  const map = new Map();
  let src = input;
  if (src === null || src === undefined) {
    const envJson = String(process.env.MOBILE_SANDBOX_USERS_JSON || "").trim();
    if (envJson) {
      try { src = JSON.parse(envJson); } catch { src = null; }
    } else if (filePath && fs.existsSync(filePath)) {
      try { src = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch { src = null; }
    }
  } else if (typeof src === "string" && src.trim()) {
    try { src = JSON.parse(src); } catch { src = null; }
  }
  if (src && typeof src === "object" && !Array.isArray(src)) {
    for (const [rawUser, rawTok] of Object.entries(src)) {
      const u = String(rawUser || "").trim();
      const t = String(rawTok || "").trim();
      if (u && t) map.set(u, t);
    }
  }
  return map;
}

export function resolveRequestAuth(req, { token = "", userTokens = null } = {}) {
  const hasAdmin = Boolean(token);
  const hasUsers = Boolean(userTokens && userTokens.size > 0);
  if (!hasAdmin && !hasUsers) return { ok: true, auth_enabled: false, role: "open", user: "" };
  const presented = String(
    req.headers["x-sandbox-token"]
      || req.headers["x-pa-gateway-token"]
      || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "")
      || "",
  ).trim();
  if (!presented) return { ok: false, auth_enabled: true, role: "none", user: "" };
  if (hasAdmin && safeEqualToken(presented, token)) {
    return { ok: true, auth_enabled: true, role: "admin", user: "" };
  }
  let matchedUser = "";
  if (hasUsers) {
    for (const [u, t] of userTokens.entries()) {
      if (safeEqualToken(presented, t)) matchedUser = u;
    }
  }
  if (matchedUser) return { ok: true, auth_enabled: true, role: "user", user: matchedUser };
  return { ok: false, auth_enabled: true, role: "none", user: "" };
}

export function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_JSON_BODY) { reject(Object.assign(new Error("request body too large"), { status: 413 })); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return reject(Object.assign(new Error("JSON body must be an object"), { status: 400 }));
        resolve(parsed);
      } catch { reject(Object.assign(new Error("invalid JSON body"), { status: 400 })); }
    });
    req.on("error", reject);
  });
}

function safeEqualToken(provided, expected) {
  const a = Buffer.from(String(provided || ""), "utf8");
  const b = Buffer.from(String(expected || ""), "utf8");
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

export function normalizeGrpcOrigin(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl || "").trim()); } catch { return null; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  let host = u.hostname.toLowerCase();
  const v4Hex = host.match(/^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/);
  if (v4Hex) {
    const hi = parseInt(v4Hex[1], 16);
    const lo = parseInt(v4Hex[2], 16);
    host = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  } else {
    const v4Dec = host.match(/^\[::ffff:(\d+\.\d+\.\d+\.\d+)\]$/);
    if (v4Dec) host = v4Dec[1];
  }
  if (host === "0.0.0.0" || host === "[::]") return null;
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  const canonicalHost = (host === "localhost" || host === "localhost.") ? "127.0.0.1" : host;
  const ipLiteral = canonicalHost.startsWith("[") && canonicalHost.endsWith("]")
    ? canonicalHost.slice(1, -1)
    : canonicalHost;
  if (!net.isIP(ipLiteral)) return null;
  const dedupHost = (canonicalHost === "[::1]" || /^127(?:\.\d{1,3}){3}$/.test(canonicalHost)) ? "127.0.0.1" : canonicalHost;
  return {
    url: `${u.protocol}//${canonicalHost}:${port}`,
    key: `${u.protocol}//${dedupHost}:${port}`,
  };
}

function validateAndNormalizeFleet(rawFleet) {
  const multiSlot = rawFleet.length > 1;
  const seenIds = new Set();
  const seenSerials = new Set();
  const seenAvds = new Set();
  const seenGrpcUrls = new Set();
  const seenGrpcClients = new Set();
  const out = [];

  for (const spec of rawFleet) {
    const id = String(spec.id || (multiSlot ? "" : "u1")).trim();
    if (!id || id === "default" || seenIds.has(id)) {
      throw new Error(`invalid or duplicate slot id in fleet: ${id || "(empty)"}`);
    }
    seenIds.add(id);
    const serial = String(spec.adbSerial || "").trim();
    const avd = String(spec.avd || (multiSlot ? "" : id)).trim();
    const injected = spec.grpcClient || spec.grpc || null;
    if (serial) {
      if (seenSerials.has(serial)) throw new Error(`duplicate adbSerial in fleet: ${serial}`);
      seenSerials.add(serial);
    } else if (multiSlot && !avd && !injected) {
      throw new Error(`multi-slot phone ${id} must specify a unique adbSerial or avd`);
    }
    if (avd) {
      if (seenAvds.has(avd)) throw new Error(`duplicate avd in fleet: ${avd}`);
      seenAvds.add(avd);
    }
    if (injected) {
      if (seenGrpcClients.has(injected)) throw new Error(`duplicate grpc client in fleet for ${id}`);
      seenGrpcClients.add(injected);
      const injRaw = String(injected.grpcUrl || spec.grpcUrl || "").trim();
      if (injRaw) {
        const normInj = normalizeGrpcOrigin(injRaw);
        if (!normInj) throw new Error(`invalid grpcUrl in fleet for ${id}: ${injRaw}`);
        if (seenGrpcUrls.has(normInj.key)) throw new Error(`duplicate grpcUrl in fleet: ${normInj.key}`);
        seenGrpcUrls.add(normInj.key);
      }
      out.push({ ...spec, id, avd, adbSerial: serial, grpcClient: injected, grpcUrl: injRaw });
    } else {
      const rawGrpc = String(spec.grpcUrl || (multiSlot ? "" : "http://127.0.0.1:8554")).trim();
      const norm = normalizeGrpcOrigin(rawGrpc);
      if (!norm) throw new Error(`invalid grpcUrl in fleet for ${id}: ${rawGrpc || "(empty)"}`);
      if (seenGrpcUrls.has(norm.key)) throw new Error(`duplicate grpcUrl in fleet: ${norm.key}`);
      seenGrpcUrls.add(norm.key);
      out.push({ ...spec, id, avd, adbSerial: serial, grpcClient: null, grpcUrl: norm.url });
    }
  }
  return out;
}

function parseFleetFromEnv({ adbSerial, grpc }) {
  const raw = process.env.MOBILE_SANDBOX_FLEET_JSON;
  if (raw && raw.trim()) {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed.map((item) => ({
        id: String(item.id || ""),
        avd: String(item.avd || item.id || ""),
        grpcUrl: String(item.grpcUrl || ""),
        adbSerial: String(item.adbSerial || ""),
        width: Number(item.width || 540),
        height: Number(item.height || 960),
        grpcClient: null,
      }));
    }
  }
  return [{
    id: "u1", avd: process.env.MOBILE_SANDBOX_AVD || process.env.PA_PHONE_AVD || "u1",
    grpcUrl: process.env.MOBILE_SANDBOX_GRPC_URL || process.env.PA_PHONE_GRPC_URL || "http://127.0.0.1:8554",
    adbSerial, width: Number(process.env.MOBILE_SANDBOX_WIDTH || 540), height: Number(process.env.MOBILE_SANDBOX_HEIGHT || 960),
    grpcClient: grpc || null,
  }];
}

function getRequestOwner(req, body = null, urlObj = null) {
  if (req?._authUser) return req._authUser;
  return String(
    body?.owner
      || body?.by
      || body?.user_id
      || urlObj?.searchParams?.get("owner")
      || urlObj?.searchParams?.get("by")
      || urlObj?.searchParams?.get("user_id")
      || req.headers["x-sandbox-owner"]
      || req.headers["x-phone-owner"]
      || "",
  ).trim();
}

export function createSandboxGateway({
  host = process.env.MOBILE_SANDBOX_HOST || "127.0.0.1",
  port = Number(process.env.MOBILE_SANDBOX_PORT || 8796),
  fleet = null,
  grpc = null,
  adbBin = findAdbBin(),
  adbSerial = process.env.MOBILE_SANDBOX_ADB_SERIAL || process.env.PA_PHONE_ADB_SERIAL || "",
  apkDir = process.env.MOBILE_SANDBOX_APK_DIR || process.cwd(),
  filesDir = process.env.MOBILE_SANDBOX_FILES_DIR || "",
  idlePauseMs = Number(process.env.MOBILE_SANDBOX_IDLE_PAUSE_MS || 60_000),
  exclusiveLeaseMs = 10 * 60_000,
  verifySnapshotAdb = null,
  token = process.env.MOBILE_SANDBOX_TOKEN || "",
  userTokens = null,
  allowedHosts = process.env.MOBILE_SANDBOX_ALLOWED_HOSTS || "",
  execAdb = runAdb,
  dumpHierarchy = dumpAndroidHierarchy,
  uiDaemonFactory = null,
  adbShellFactory = null,
  fetchImpl = fetch,
  vlmUrl,
  vlmModel,
  vlmToken = "",
  vlmReasoningEffort = "",
  vmFleet = null,
  vmFleetCacheTtlMs = 2500,
  vmFleetFrameCacheMs = 500,
  vmFleetBackgroundRefreshMs = 0,
} = {}) {
  const allowedHostSet = parseAllowedHosts(allowedHosts);
  const userTokenMap = userTokens instanceof Map ? userTokens : parseUserTokens(userTokens);
  const hasAuthConfigured = Boolean(token) || userTokenMap.size > 0;
  const uiConsoleHtml = renderUiConsoleHtml();
  const ownsFleetMgr = !vmFleet;
  const fleetMgr = vmFleet || createVmFleetManager({
    statusCacheTtlMs: vmFleetCacheTtlMs,
    frameCacheMs: vmFleetFrameCacheMs,
    backgroundRefreshMs: vmFleetBackgroundRefreshMs,
  });
  const vmRlEnv = new MultiOsRlEnvManager({ fleetMgr });
  if (vlmReasoningEffort !== undefined && vlmReasoningEffort !== null && typeof vlmReasoningEffort !== "string") {
    throw new Error("invalid vlmReasoningEffort: must be a string (none|minimal|low|medium|high)");
  }
  const defaultVlmReasoningEffort = String(vlmReasoningEffort || "").trim().toLowerCase();
  if (defaultVlmReasoningEffort && !ALLOWED_VLM_REASONING_EFFORTS.has(defaultVlmReasoningEffort)) {
    throw new Error(`invalid vlmReasoningEffort: ${vlmReasoningEffort} (must be one of none|minimal|low|medium|high)`);
  }
  const rawFleet = validateAndNormalizeFleet(fleet || parseFleetFromEnv({ adbSerial, grpc }));
  const multiSlot = rawFleet.length > 1;
  const requireAdbVerify = verifySnapshotAdb === null ? (execAdb === runAdb) : Boolean(verifySnapshotAdb);
  let closed = false;

  const slots = new Map();
  const userBindings = new Map();
  for (const cfg of rawFleet) {
    const width = Number(cfg.width || 540), height = Number(cfg.height || 960);
    const client = cfg.grpcClient || new EmulatorGrpcClient({ grpcUrl: cfg.grpcUrl, width, height, adbBin, adbSerial: cfg.adbSerial || "" });
    const uiDaemon = uiDaemonFactory
      ? uiDaemonFactory({ id: cfg.id, avd: cfg.avd, adbSerial: cfg.adbSerial })
      : (execAdb === runAdb && dumpHierarchy === dumpAndroidHierarchy ? new UiHierarchyDaemon({ idleTimeoutMs: 20_000 }) : null);
    const adbShell = adbShellFactory
      ? adbShellFactory({ id: cfg.id, avd: cfg.avd, adbSerial: cfg.adbSerial })
      : (execAdb === runAdb && cfg.adbSerial ? new PersistentAdbShell({ adbBin, serial: cfg.adbSerial, idleTimeoutMs: 30_000, requireSerial: multiSlot }) : null);
    const slot = {
      id: cfg.id, avd: cfg.avd || cfg.id, width, height, adbSerial: cfg.adbSerial || "",
      grpcClient: client, uiDaemon, adbShell, execAdb,
      broadcaster: new FrameBroadcaster({ grpc: client, width, height }),
      lastPngFrame: null, lastPngAt: 0, lastActivityAt: Date.now(), autoPaused: false, knownRunning: false, panelSynced: false,
      agentRunning: false, inFlightWrites: 0, exclusiveOwner: null, exclusiveExpiresAt: 0, leaseTimer: null, clearOnDrain: false, clipboardDirty: false,
      lastTask: null, vmState: MobileSandboxVmState.Paused, vmEpoch: 0, frameEpoch: 0, leaseEpoch: 0,
      invalidateFrameCache() {
        slot.frameEpoch += 1;
        slot.lastPngFrame = null;
        slot.lastPngAt = 0;
        slot.broadcaster?.clearCache?.();
      },
      transitionVm(event) {
        const tr = mobile_sandbox_vm_transition({
          state: slot.vmState,
          event,
          active_streams: slot.broadcaster.clients.size,
        });
        slot.vmState = tr.next_state;
        slot.vmEpoch += 1;
        return tr;
      },
      async ensurePanelSize() {
        if (slot.panelSynced || !slot.adbSerial) return;
        try {
          const { stdout } = slot.adbShell
            ? await slot.adbShell.exec("wm size", { serial: slot.adbSerial, timeoutMs: 3000 })
            : await execAdb(["shell", "wm", "size"], { adbBin, serial: slot.adbSerial, timeoutMs: 3000 });
          const m = String(stdout || "").match(/Override size:\s*(\d+)x(\d+)/) || String(stdout || "").match(/Physical size:\s*(\d+)x(\d+)/);
          if (m) {
            client.touchWidth = Number(m[1]);
            client.touchHeight = Number(m[2]);
            slot.panelSynced = true;
          }
        } catch {}
      },
      async ensureAwake() {
        slot.lastActivityAt = Date.now();
        if (slot.vmState === MobileSandboxVmState.Paused || !slot.knownRunning) {
          const vm = await client.getVmState();
          if (vm.state === "INTERNAL_ERROR") {
            slot.transitionVm(MobileSandboxVmEvent.Fault);
            throw Object.assign(new Error("emulator reported an internal error"), { status: 503, code: "vm_faulted" });
          }
          const wake = slot.transitionVm(MobileSandboxVmEvent.Wake);
          if (wake.status !== MobileSandboxVmTransitionStatus.Allowed) {
            throw Object.assign(new Error("emulator is faulted; recover before waking"), { status: 503, code: "vm_faulted" });
          }
          if (vm.state !== "RUNNING") {
            await client.setVmState("RUNNING");
          }
          slot.autoPaused = false;
          slot.knownRunning = true;
        }
        await slot.ensurePanelSize();
      },
    };
    slots.set(slot.id, slot);
  }
  const defaultSlot = slots.values().next().value;

  const dumpHierarchyForSlot = (slot, dOpts = {}) => resolveHierarchyDumper({
    daemon: slot.uiDaemon,
    adbBin,
    serial: slot.adbSerial,
    execAdb,
    dumpHierarchy,
  }).dump({ adbBin, serial: slot.adbSerial, execAdb, ...dOpts });

  const maybeWarmUpSlotDaemon = (slot) => {
    if (
      closed
      || dumpHierarchy !== dumpAndroidHierarchy
      || !slot.uiDaemon
      || typeof slot.uiDaemon.warmUp !== "function"
      || slot.uiDaemon.running
      || !fastHierarchyEnabled()
      || !slot.adbSerial
      || slot.autoPaused
    ) return;
    Promise.resolve()
      .then(() => {
        if (
          closed
          || slot.autoPaused
          || !slot.uiDaemon
          || typeof slot.uiDaemon.warmUp !== "function"
          || slot.uiDaemon.running
          || !fastHierarchyEnabled()
        ) return;
        return slot.uiDaemon.warmUp({ adbBin, serial: slot.adbSerial, execAdb });
      })
      .catch(() => {});
  };

  const requestedSlotId = (urlObj, req) => String(
    urlObj.searchParams.get("phone_id")
      || urlObj.searchParams.get("phone")
      || req.headers["x-sandbox-phone-id"]
      || req.headers["x-pa-phone-id"]
      || "",
  ).trim();

  const pickSlot = (urlObj, req) => {
    const requested = requestedSlotId(urlObj, req);
    if (!requested) return defaultSlot;
    if (slots.has(requested)) return slots.get(requested);
    if (requested.startsWith("android-") && slots.has(requested.slice("android-".length))) {
      return slots.get(requested.slice("android-".length));
    }
    return null;
  };
  const linkedAndroidSlot = (vmSlotName) => {
    const s = String(vmSlotName || "").trim();
    if (slots.has(s)) return slots.get(s);
    if (s.startsWith("android-") && slots.has(s.slice("android-".length))) {
      return slots.get(s.slice("android-".length));
    }
    return null;
  };
  const linkedVmSlotName = (androidSlotId) => {
    const id = String(androidSlotId || "").trim();
    return id.startsWith("android-") ? id : `android-${id}`;
  };

  const verifyAndroid = async (slot, { goal, cfg, beforePng = null, afterPng = null, beforeSms = null, beforeSmsFailed = false }) => {
    const captured = await captureAndroidEvidence({
      grpc: slot.grpcClient, adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell,
      dumpHierarchy: (dOpts) => dumpHierarchyForSlot(slot, dOpts),
      nonce: cfg.nonce,
      expectedPackage: cfg.expectedPackage,
      expectedActivity: cfg.expectedActivity,
      expectedTimezone: cfg.expectedTimezone,
      expectedSender: cfg.expectedSender,
      expectedClipboard: cfg.expectedClipboard,
      expectedUiText: cfg.expectedUiText,
      forbiddenUiText: cfg.forbiddenUiText,
      expectedNotifications: cfg.expectedNotifications,
      fileChecks: cfg.fileChecks,
      contentQueries: cfg.contentQueries,
      requireNoCrash: cfg.requireNoCrash,
      requireNoAnr: cfg.requireNoAnr,
      checkSms: cfg.checkSms,
      smsLimit: cfg.smsLimit,
      minSmsDateMs: cfg.minSmsDateMs,
      beforeSms,
      beforeSmsFailed,
      settingsKeys: cfg.settingsKeys,
      beforePng,
      afterPng,
    });
    const verification = await verifyTask({
      goal: goal || "verify android state",
      rubric: cfg.rubric,
      bundle: captured.bundle,
      swapCheck: false,
    });
    return { verification, evidence: captured.bundle, meta: captured.meta || {} };
  };

  const rlEnv = new RlEnvironmentManager({
    adbBin, execAdb, dumpHierarchyForSlot, verifyConfigValidator: normalizeVerifyConfig,
  });

  const clearLeaseTimer = (slot) => {
    if (slot.leaseTimer) {
      clearTimeout(slot.leaseTimer);
      slot.leaseTimer = null;
    }
  };

  const clearSlotClipboard = async (slot) => {
    if (typeof slot.grpcClient?.setClipboard !== "function") {
      slot.clipboardDirty = false;
      return { ok: true };
    }
    const epoch = slot.leaseEpoch;
    try {
      await slot.grpcClient.setClipboard("");
      if (slot.leaseEpoch === epoch) slot.clipboardDirty = false;
      return { ok: true };
    } catch (err) {
      if (slot.leaseEpoch === epoch) slot.clipboardDirty = true;
      return { ok: false, error: String(err?.message || err).slice(0, 200) };
    }
  };

  const scheduleTrackedClipboardClear = (slot) => {
    if (typeof slot.grpcClient?.setClipboard !== "function") {
      slot.clipboardDirty = false;
      return;
    }
    slot.inFlightWrites += 1;
    clearSlotClipboard(slot)
      .catch(() => {})
      .finally(() => {
        releaseWriteGuard(slot, { clearClipboard: false });
      });
  };

  const clearSlotTenantState = (slot, { clearClipboard = true } = {}) => {
    slot.leaseEpoch += 1;
    slot.broadcaster?.stop?.();
    slot.invalidateFrameCache();
    rlEnv.clearSlotState(slot, { resetStats: true });
    slot.lastTask = null;
    slot.clipboardDirty = true;
    if (clearClipboard) scheduleTrackedClipboardClear(slot);
  };

  const releaseWriteGuard = (slot, { clearClipboard = true } = {}) => {
    slot.inFlightWrites = Math.max(0, slot.inFlightWrites - 1);
    if (slot.inFlightWrites === 0) {
      if (!slot.agentRunning && slot.clearOnDrain) {
        slot.clearOnDrain = false;
        clearSlotTenantState(slot, { clearClipboard });
      }
    }
  };

  const runGuardedClipboardClear = async (slot) => {
    const startEpoch = slot.leaseEpoch;
    slot.inFlightWrites += 1;
    let clipRes = { ok: false };
    try {
      clipRes = await clearSlotClipboard(slot);
    } finally {
      releaseWriteGuard(slot, { clearClipboard: false });
    }
    return { ok: clipRes.ok, leaseChanged: slot.leaseEpoch !== startEpoch || slot.clearOnDrain };
  };

  const expireSlotLease = (slot, { clearClipboard = true } = {}) => {
    slot.leaseEpoch += 1;
    clearLeaseTimer(slot);
    const prevOwner = slot.exclusiveOwner;
    slot.exclusiveOwner = null;
    slot.exclusiveExpiresAt = 0;
    if (prevOwner && userBindings.get(prevOwner) === slot.id) userBindings.delete(prevOwner);
    slot.broadcaster?.stop?.();
    slot.invalidateFrameCache();
    slot.clipboardDirty = true;
    if (slot.inFlightWrites > 0 || slot.agentRunning) {
      slot.clearOnDrain = true;
    } else {
      slot.clearOnDrain = false;
      rlEnv.clearSlotState(slot, { resetStats: true });
      slot.lastTask = null;
      if (clearClipboard) scheduleTrackedClipboardClear(slot);
    }
  };

  const scheduleLeaseExpiry = (slot, ttlMs) => {
    clearLeaseTimer(slot);
    slot.leaseTimer = setTimeout(() => {
      slot.leaseTimer = null;
      if (slot.exclusiveOwner && slot.exclusiveExpiresAt > 0 && Date.now() >= slot.exclusiveExpiresAt) {
        expireSlotLease(slot);
      }
    }, Math.max(1, ttlMs));
    slot.leaseTimer.unref?.();
  };

  const checkSlotLeaseActive = (slot, now = Date.now(), { clearClipboard = true } = {}) => {
    if (!slot.exclusiveOwner) return false;
    if (slot.exclusiveExpiresAt > 0 && now >= slot.exclusiveExpiresAt) {
      expireSlotLease(slot, { clearClipboard });
      return false;
    }
    return true;
  };

  for (const s of slots.values()) {
    s.broadcaster.shouldStop = () => Boolean(s.exclusiveOwner && s.exclusiveExpiresAt > 0 && Date.now() >= s.exclusiveExpiresAt && !checkSlotLeaseActive(s));
  }

  const checkLeaseAccess = (slot, owner) => {
    const dirtyFence = () => (slot.inFlightWrites > 0
      ? { status: 409, body: { ok: false, error: "slot_busy", phone_id: slot.id, in_flight_writes: slot.inFlightWrites } }
      : { status: 503, body: { ok: false, error: "clipboard_cleanup_failed", phone_id: slot.id } });
    if (checkSlotLeaseActive(slot)) {
      if (owner && owner === slot.exclusiveOwner) {
        return slot.clipboardDirty ? dirtyFence() : null;
      }
      return { status: 409, body: { ok: false, error: "slot_reserved", phone_id: slot.id, owner: slot.exclusiveOwner, expires_at: slot.exclusiveExpiresAt } };
    }
    if (slot.clearOnDrain) {
      return { status: 409, body: { ok: false, error: "slot_busy", phone_id: slot.id, in_flight_writes: slot.inFlightWrites } };
    }
    if (slot.clipboardDirty) return dirtyFence();
    const vmLeaseDenied = fleetMgr?.checkLeaseAccess?.(linkedVmSlotName(slot.id), owner);
    if (vmLeaseDenied) return vmLeaseDenied;
    return null;
  };

  const checkVmRouteLease = (slotName, owner) => {
    const vmDenied = fleetMgr?.checkLeaseAccess?.(slotName, owner);
    if (vmDenied) return vmDenied;
    const androidLinked = linkedAndroidSlot(slotName);
    if (androidLinked) {
      const andDenied = checkLeaseAccess(androidLinked, owner);
      if (andDenied) return andDenied;
    }
    return null;
  };

  const prepareSlotForOwner = async (slot, uid, { switchingOwner = false, clearLease = false } = {}) => {
    if (switchingOwner) {
      if (clearLease) {
        clearLeaseTimer(slot);
        slot.exclusiveOwner = null;
        slot.exclusiveExpiresAt = 0;
      }
      for (const [k, v] of userBindings.entries()) {
        if (v === slot.id && k !== uid) userBindings.delete(k);
      }
      clearSlotTenantState(slot, { clearClipboard: false });
    }
    if (switchingOwner || slot.clipboardDirty) {
      const clip = await runGuardedClipboardClear(slot);
      if (!clip.ok) return { status: 503, body: { ok: false, error: "clipboard_cleanup_failed", phone_id: slot.id } };
      if (clip.leaseChanged) return { status: 409, body: { ok: false, error: "lease_changed", phone_id: slot.id } };
    }
    return null;
  };

  const DEVICE_POST_ROUTES = Object.freeze({
    "/device/battery": {
      invalidateFrame: true,
      run: ({ grpcClient, b }) => grpcClient.setBattery({
        hasBattery: b.has_battery ?? b.hasBattery, isPresent: b.is_present ?? b.isPresent,
        charger: b.charger, chargeLevel: b.charge_level ?? b.chargeLevel, health: b.health, status: b.status,
      }),
    },
    "/device/gps": {
      run: ({ grpcClient, b }) => grpcClient.setGps({
        latitude: b.latitude ?? b.lat, longitude: b.longitude ?? b.lon,
        altitude: b.altitude, speed: b.speed, bearing: b.bearing, satellites: b.satellites, passiveUpdate: b.passive_update,
      }),
    },
    "/device/sensor": { run: ({ grpcClient, b }) => grpcClient.setSensor(b.target, b.values) },
    "/device/physical": { run: ({ grpcClient, b }) => grpcClient.setPhysicalModel(b.target, b.values, b.interpolation) },
    "/device/fingerprint": { invalidateFrame: true, run: ({ grpcClient, b }) => grpcClient.touchFingerprint(b.touch_id ?? 1, b.hold_ms ?? 120) },
    "/device/phone": {
      invalidateFrame: true,
      statusOf: (r) => (r.ok ? 200 : 400),
      run: ({ grpcClient, b }) => grpcClient.sendPhone({ operation: b.operation, number: b.number }),
    },
    "/device/network": {
      invalidateFrame: true,
      run: ({ slot, b }) => setNetworkState({ airplane: b.airplane, wifi: b.wifi, mobileData: b.mobile_data, adbBin, serial: slot.adbSerial, execAdb }),
    },
    "/device/orientation": {
      invalidateFrame: true,
      run: ({ slot, b }) => setOrientation(b.mode ?? b.orientation, { adbBin, serial: slot.adbSerial, execAdb }),
    },
    "/device/brightness": { invalidateFrame: true, run: ({ grpcClient, b }) => grpcClient.setBrightness(b.target || "LCD", b.value) },
    "/device/posture": { invalidateFrame: true, run: ({ grpcClient, b }) => grpcClient.setPosture(b.posture) },
    "/device/animations": { run: ({ slot, b }) => setAnimationScales(b.scale ?? 0, { adbBin, serial: slot.adbSerial, execAdb }) },
  });

  const idleTimer = idlePauseMs > 0 ? setInterval(async () => {
    const now = Date.now();
    for (const s of slots.values()) {
      if (now - s.lastActivityAt < idlePauseMs) continue;
      if (s.agentRunning || s.inFlightWrites > 0 || checkSlotLeaseActive(s, now) || s.broadcaster.clients.size > 0 || s.vmState !== MobileSandboxVmState.Running) continue;
      const epoch = s.vmEpoch;
      const vm = await s.grpcClient.getVmState().catch(() => null);
      if (s.vmEpoch !== epoch || s.agentRunning || s.inFlightWrites > 0 || checkSlotLeaseActive(s) || s.broadcaster.clients.size > 0 || s.vmState !== MobileSandboxVmState.Running) continue;
      await s.uiDaemon?.stop?.().catch(() => {});
      await s.adbShell?.stop?.().catch(() => {});
      const tr = s.transitionVm(MobileSandboxVmEvent.IdleTimeout);
      if (tr.status === MobileSandboxVmTransitionStatus.Allowed && tr.should_call_pause) {
        if (vm?.state === "RUNNING") await s.grpcClient.setVmState("PAUSED").catch(() => {});
        s.autoPaused = true;
        s.knownRunning = false;
      }
    }
  }, Math.min(idlePauseMs, 15_000)) : null;
  idleTimer?.unref?.();

  const handleFrameRequest = async (slot, urlObj, res, reqOwner = "") => {
    const startLeaseEpoch = slot.leaseEpoch;
    const leaseMismatch = () => checkLeaseAccess(slot, reqOwner)
      || (slot.leaseEpoch !== startLeaseEpoch ? { status: 409, body: { ok: false, error: "lease_changed", phone_id: slot.id } } : null);
    await slot.ensureAwake();
    const afterWake = leaseMismatch();
    if (afterWake) return sendJson(res, afterWake.status, afterWake.body);
    const fresh = urlObj.searchParams.get("fresh") === "1" || urlObj.searchParams.get("fresh") === "true";
    const reqFmt = String(urlObj.searchParams.get("format") || "png").toLowerCase();
    const wParam = Number(urlObj.searchParams.get("width") || 0);
    const hParam = Number(urlObj.searchParams.get("height") || 0);
    const width = wParam >= 64 ? Math.min(2160, Math.trunc(wParam)) : slot.width;
    const height = hParam >= 64 ? Math.min(2160, Math.trunc(hParam)) : slot.height;
    const isDefaultPng = reqFmt === "png" && width === slot.width && height === slot.height;

    if (!fresh && isDefaultPng && slot.lastPngFrame && Date.now() - slot.lastPngAt < 150) {
      res.writeHead(200, { "Content-Type": "image/png", "Content-Length": slot.lastPngFrame.length, "Cache-Control": "no-store", "X-Frame-Format": "png", "X-Frame-Width": String(width), "X-Frame-Height": String(height) });
      return res.end(slot.lastPngFrame);
    }

    const fmtCode = reqFmt === "rgba8888" ? 1 : reqFmt === "rgb888" ? 2 : 0;
    let outFmt = fmtCode === 1 ? "rgba8888" : fmtCode === 2 ? "rgb888" : "png";
    const startFrameEpoch = slot.frameEpoch;
    let frame;
    try {
      frame = await slot.grpcClient.getScreenshot({ width, height, format: fmtCode });
    } catch (err) {
      if (fmtCode !== 0 && /status 9|not posted/i.test(String(err?.message || ""))) {
        outFmt = "png";
        frame = await slot.grpcClient.getScreenshot({ width, height, format: 0 });
      } else {
        throw err;
      }
    }
    const afterCapture = leaseMismatch();
    if (afterCapture) return sendJson(res, afterCapture.status, afterCapture.body);
    if (outFmt === "png" && width === slot.width && height === slot.height && slot.frameEpoch === startFrameEpoch) {
      slot.lastPngFrame = frame;
      slot.lastPngAt = Date.now();
    }
    res.writeHead(200, {
      "Content-Type": outFmt === "png" ? "image/png" : "application/octet-stream",
      "Content-Length": frame.length,
      "Cache-Control": "no-store",
      "X-Frame-Format": outFmt,
      "X-Frame-Width": String(width),
      "X-Frame-Height": String(height),
    });
    return res.end(frame);
  };

  const server = http.createServer(async (req, res) => {
    let urlObj;
    try {
      urlObj = new URL(req.url || "/", `http://${host}:${port}`);
    } catch {
      return sendJson(res, 400, { ok: false, error: "invalid_request_target" });
    }
    try {
      const method = (req.method || "GET").toUpperCase();
      const pathname = urlObj.pathname;

      if (!isAllowedHost(req.headers.host, allowedHostSet, { hasAuth: hasAuthConfigured })) return sendJson(res, 403, { ok: false, error: "forbidden_host" });
      if (String(req.headers["sec-fetch-site"] || "").toLowerCase() === "cross-site") return sendJson(res, 403, { ok: false, error: "cross_site_forbidden" });
      if (req.headers.origin) {
        try {
          if (!isAllowedHost(new URL(String(req.headers.origin)).host, allowedHostSet, { hasAuth: hasAuthConfigured })) return sendJson(res, 403, { ok: false, error: "forbidden_origin" });
        } catch { return sendJson(res, 403, { ok: false, error: "forbidden_origin" }); }
      }
      if (method === "POST" || method === "PUT" || method === "PATCH") {
        const ct = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
        if (ct === "text/plain" || ct === "application/x-www-form-urlencoded" || ct === "multipart/form-data") {
          return sendJson(res, 415, { ok: false, error: "unsupported_media_type" });
        }
      }
      if (method === "GET" && (pathname === "/ui" || pathname === "/ui/")) {
        const body = Buffer.from(uiConsoleHtml, "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": body.length,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'",
        });
        return res.end(body);
      }
      const auth = resolveRequestAuth(req, { token, userTokens: userTokenMap });
      if (hasAuthConfigured && pathname !== "/health") {
        if (!auth.ok) return sendJson(res, 401, { ok: false, error: "unauthorized" });
      }
      if (auth.user) req._authUser = auth.user;
      req._authRole = auth.role;

      if (method === "GET" && pathname === "/auth/whoami") {
        return sendJson(res, 200, { ok: true, auth_enabled: auth.auth_enabled, role: auth.role, user: auth.user || null });
      }

      if (method === "GET" && pathname === "/fleet") {
        const now = Date.now();
        const phones = await Promise.all(Array.from(slots.values()).map(async (s) => {
          const vm = await s.grpcClient.getVmState().catch(() => ({ state: "OFFLINE" }));
          const active = checkSlotLeaseActive(s, now);
          return {
            id: s.id, avd: s.avd, width: s.width, height: s.height, vm_state: vm.state,
            auto_paused: s.autoPaused, agent_busy: s.agentRunning, in_flight_writes: s.inFlightWrites,
            exclusive_owner: active ? s.exclusiveOwner : null, exclusive_expires_at: active ? s.exclusiveExpiresAt : 0,
            stream_clients: s.broadcaster.clients.size, skipped_duplicates: s.broadcaster.skippedDuplicates,
          };
        }));
        return sendJson(res, 200, { ok: true, default_phone: defaultSlot.id, phones });
      }
      if (method === "POST" && pathname === "/fleet/assign") {
        const b = await readJsonBody(req), uid = String(b.user_id || "").trim();
        if (!USER_ID_RE.test(uid)) return sendJson(res, 400, { ok: false, error: "invalid_user_id" });
        const exclusive = Boolean(b.exclusive);
        const ttlMs = Math.max(5_000, Math.min(3600_000, Math.trunc(Number(b.ttl_ms) || exclusiveLeaseMs)));
        const forceReclaim = Boolean(b.force_reclaim);
        const hintId = String(b.phone_id || b.phone || "").trim();
        const now = Date.now();

        if (exclusive) {
          let target = hintId ? slots.get(hintId) : null;
          if (hintId && !target) return sendJson(res, 404, { ok: false, error: "phone_not_found" });
          if (target) {
            if (checkSlotLeaseActive(target, now, { clearClipboard: false }) && target.exclusiveOwner !== uid && !forceReclaim) {
              return sendJson(res, 409, { ok: false, error: "slot_reserved", phone_id: target.id, owner: target.exclusiveOwner, expires_at: target.exclusiveExpiresAt });
            }
          } else {
            const owned = Array.from(slots.values()).find((s) => checkSlotLeaseActive(s, now, { clearClipboard: false }) && s.exclusiveOwner === uid);
            target = owned || Array.from(slots.values()).find((s) => !checkSlotLeaseActive(s, now, { clearClipboard: false }) && !s.agentRunning && s.inFlightWrites === 0 && !s.clearOnDrain);
            if (!target) return sendJson(res, 409, { ok: false, error: "no_free_slot" });
          }
          if (target.agentRunning || target.inFlightWrites > 0 || target.clearOnDrain) {
            return sendJson(res, 409, { ok: false, error: "slot_busy", phone_id: target.id, in_flight_writes: target.inFlightWrites });
          }
          const wasActive = checkSlotLeaseActive(target, now, { clearClipboard: false });
          const switchingOwner = !wasActive || target.exclusiveOwner !== uid;
          const prepErr = await prepareSlotForOwner(target, uid, { switchingOwner, clearLease: true });
          if (prepErr) return sendJson(res, prepErr.status, prepErr.body);
          target.exclusiveOwner = uid;
          target.exclusiveExpiresAt = now + ttlMs;
          scheduleLeaseExpiry(target, ttlMs);
          userBindings.set(uid, target.id);
          return sendJson(res, 200, { ok: true, user_id: uid, phone_id: target.id, exclusive: true, expires_at: target.exclusiveExpiresAt, shared: false });
        }

        for (const s of slots.values()) checkSlotLeaseActive(s, now, { clearClipboard: false });
        const existing = userBindings.get(uid);
        if (existing && slots.has(existing)) {
          const ex = slots.get(existing);
          if (!checkSlotLeaseActive(ex, now, { clearClipboard: false }) || ex.exclusiveOwner === uid) {
            if (ex.agentRunning || ex.inFlightWrites > 0 || ex.clearOnDrain) {
              return sendJson(res, 409, { ok: false, error: "slot_busy", phone_id: ex.id, in_flight_writes: ex.inFlightWrites });
            }
            const prepErr = await prepareSlotForOwner(ex, uid, { switchingOwner: false });
            if (prepErr) return sendJson(res, prepErr.status, prepErr.body);
            return sendJson(res, 200, { ok: true, user_id: uid, phone_id: existing, shared: false });
          }
        }
        const unlocked = Array.from(slots.values()).filter((s) => !checkSlotLeaseActive(s, now, { clearClipboard: false }));
        if (!unlocked.length) return sendJson(res, 409, { ok: false, error: "no_free_slot" });
        const used = new Set(userBindings.values());
        const isIdle = (s) => !s.agentRunning && s.inFlightWrites === 0 && !s.clearOnDrain;
        const free = unlocked.find((s) => !used.has(s.id) && isIdle(s));
        const fallback = unlocked.find(isIdle);
        const chosen = free || fallback;
        if (!chosen) return sendJson(res, 409, { ok: false, error: "slot_busy" });
        const prepErr = await prepareSlotForOwner(chosen, uid, { switchingOwner: true });
        if (prepErr) return sendJson(res, prepErr.status, prepErr.body);
        userBindings.set(uid, chosen.id);
        return sendJson(res, 200, { ok: true, user_id: uid, phone_id: chosen.id, shared: !free });
      }
      if (method === "POST" && pathname === "/fleet/release") {
        const b = await readJsonBody(req);
        const uid = getRequestOwner(req, b);
        const pid = String(b.phone_id || b.phone || "").trim();
        const target = pid ? slots.get(pid) : Array.from(slots.values()).find((s) => uid && s.exclusiveOwner === uid);
        if (!target) return sendJson(res, 404, { ok: false, error: "phone_not_found" });
        if (checkSlotLeaseActive(target, Date.now(), { clearClipboard: false }) && !b.force && (!uid || target.exclusiveOwner !== uid)) {
          return sendJson(res, 409, { ok: false, error: "slot_reserved", phone_id: target.id, owner: target.exclusiveOwner });
        }
        expireSlotLease(target, { clearClipboard: false });
        if (uid && userBindings.get(uid) === target.id) userBindings.delete(uid);
        if (target.clearOnDrain) {
          return sendJson(res, 200, { ok: true, phone_id: target.id, released: true, clipboard_cleared: false });
        }
        const clip = await runGuardedClipboardClear(target);
        return sendJson(res, 200, { ok: true, phone_id: target.id, released: true, clipboard_cleared: clip.ok });
      }
      if (method === "GET" && pathname === "/host/probe") {
        return sendJson(res, 200, { ok: true, host: await probeAndroidHost() });
      }
      if (method === "GET" && pathname === "/vms") {
        const fresh = urlObj.searchParams.get("fresh") === "1" || urlObj.searchParams.get("fresh") === "true";
        return sendJson(res, 200, await fleetMgr.getFleetStatus({ fresh }));
      }
      if (method === "GET" && pathname === "/vms/capabilities") {
        const slotName = String(urlObj.searchParams.get("slot") || "").trim();
        return sendJson(res, 200, fleetMgr.getCapabilities(slotName));
      }
      if (method === "POST" && pathname === "/vms/claim") {
        const b = await readJsonBody(req);
        if (req._authRole === "user" && b.force) return sendJson(res, 403, { ok: false, error: "force_requires_admin" });
        const slotName = String(b.slot || "").trim();
        const owner = req._authUser || String(b.by || getRequestOwner(req, b, urlObj) || "").trim();
        const androidLinked = linkedAndroidSlot(slotName);
        if (androidLinked && !b.force) {
          const andDenied = checkLeaseAccess(androidLinked, owner);
          if (andDenied) return sendJson(res, andDenied.status, andDenied.body);
        }
        const r = fleetMgr.claimSlot(slotName, {
          by: owner,
          purpose: b.purpose,
          ttlMin: b.ttl_min ?? b.ttlMin,
          force: Boolean(b.force),
        });
        return sendJson(res, r.status || (r.ok ? 200 : 409), r);
      }
      if (method === "POST" && pathname === "/vms/release") {
        const b = await readJsonBody(req);
        if (req._authRole === "user" && b.force) return sendJson(res, 403, { ok: false, error: "force_requires_admin" });
        const owner = req._authUser || String(b.by || getRequestOwner(req, b, urlObj) || "").trim();
        const r = fleetMgr.releaseSlot(b.slot, { by: owner, force: Boolean(b.force) });
        if (r.ok) vmRlEnv.clearSlot(b.slot);
        return sendJson(res, r.status || (r.ok ? 200 : 409), r);
      }
      if (method === "GET" && (pathname === "/vms/frame.png" || pathname === "/vms/frame")) {
        const slotName = String(urlObj.searchParams.get("slot") || "").trim();
        const owner = getRequestOwner(req, null, urlObj);
        const deniedVm = checkVmRouteLease(slotName, owner);
        if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
        const format = String(urlObj.searchParams.get("format") || "png").toLowerCase();
        const width = Number(urlObj.searchParams.get("width") || 0);
        const height = Number(urlObj.searchParams.get("height") || 0);
        const fresh = urlObj.searchParams.get("fresh") === "1" || urlObj.searchParams.get("fresh") === "true";
        const settle = urlObj.searchParams.get("settle") === "1" || urlObj.searchParams.get("settle") === "true";
        const som = urlObj.searchParams.get("som") === "1" || urlObj.searchParams.get("som") === "true";
        const source = String(urlObj.searchParams.get("source") || "auto").toLowerCase();
        const frame = typeof fleetMgr.captureSlotFrame === "function"
          ? await fleetMgr.captureSlotFrame(slotName, { format, width, height, fresh, settle, source, som })
          : { buffer: await fleetMgr.captureSlotScreenshot(slotName), contentType: "image/png", format: "png", cached: false, transport: "default" };
        res.writeHead(200, {
          "Content-Type": frame.contentType || "image/png",
          "Content-Length": frame.buffer.length,
          "Cache-Control": "no-store",
          "X-VM-Slot": slotName,
          "X-Frame-Format": frame.format || "png",
          "X-Frame-Cached": frame.cached ? "1" : "0",
          "X-Frame-Transport": frame.transport || "default",
          ...(frame.width ? { "X-Frame-Width": String(frame.width) } : {}),
          ...(frame.height ? { "X-Frame-Height": String(frame.height) } : {}),
          ...(frame.viewport?.width ? { "X-Viewport-Width": String(frame.viewport.width) } : {}),
          ...(frame.viewport?.height ? { "X-Viewport-Height": String(frame.viewport.height) } : {}),
          ...(frame.viewport?.unit ? { "X-Viewport-Unit": String(frame.viewport.unit) } : {}),
          ...(frame.frame_hash ? { "X-Frame-Hash": String(frame.frame_hash) } : {}),
          ...(frame.som ? { "X-Frame-Som": "1" } : {}),
        });
        return res.end(frame.buffer);
      }
      if (method === "POST" && pathname === "/vms/action") {
        const b = await readJsonBody(req);
        const owner = getRequestOwner(req, b, urlObj);
        const deniedVm = checkVmRouteLease(b.slot, owner);
        if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
        const out = await fleetMgr.execSlotAction(b.slot, b);
        const androidLinked = linkedAndroidSlot(b.slot);
        if (androidLinked && !["snapshot", "foreground", "logs", "processes", "apps", "network", "verify", "file_pull"].includes(b.action)) {
          androidLinked.invalidateFrameCache();
        }
        const statusCode = out?.ok === false ? (Number(out.status) || 400) : 200;
        return sendJson(res, statusCode, out);
      }
      if (method === "POST" && pathname === "/vms/batch") {
        const b = await readJsonBody(req);
        const headerOwner = getRequestOwner(req, b, urlObj);
        if (Array.isArray(b.ops)) {
          for (const item of b.ops) {
            const slotName = String(item?.slot || "").trim();
            const itemOwner = String(item?.owner || item?.by || headerOwner || "").trim();
            const deniedVm = checkVmRouteLease(slotName, itemOwner);
            if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
          }
        }
        const out = await fleetMgr.execBatch(b.ops);
        return sendJson(res, out.ok ? 200 : 207, out);
      }
      if (pathname.startsWith("/vms/env/")) {
        const sub = pathname.slice("/vms/env/".length);
        if (method === "GET" && sub === "stats") {
          return sendJson(res, 200, vmRlEnv.getStats());
        }
        if (method === "GET" && sub === "trajectory") {
          const slotName = String(urlObj.searchParams.get("slot") || "").trim();
          const owner = getRequestOwner(req, null, urlObj);
          const deniedVm = checkVmRouteLease(slotName, owner);
          if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
          return sendJson(res, 200, vmRlEnv.getTrajectory(slotName));
        }
        if (method === "POST" && (sub === "reset" || sub === "step" || sub === "observe")) {
          const b = await readJsonBody(req);
          const slotName = String(b.slot || urlObj.searchParams.get("slot") || "").trim();
          const owner = getRequestOwner(req, b, urlObj);
          const deniedVm = checkVmRouteLease(slotName, owner);
          if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
          const binaryOut = wantsBinaryRlResponse(req, b);
          const r = sub === "reset"
            ? await vmRlEnv.reset(slotName, b, { binaryFrame: binaryOut })
            : sub === "step"
              ? await vmRlEnv.step(slotName, b, { binaryFrame: binaryOut })
              : await vmRlEnv.observe(slotName, b, { binaryFrame: binaryOut });
          if (binaryOut) {
            return sendBinaryRl(res, 200, r);
          }
          return sendJson(res, 200, r);
        }
        if (method === "POST" && sub === "batch") {
          const b = await readJsonBody(req);
          const headerOwner = getRequestOwner(req, b, urlObj);
          if (Array.isArray(b.ops)) {
            for (const item of b.ops) {
              const slotName = String(item?.slot || "").trim();
              const itemOwner = String(item?.owner || item?.by || headerOwner || "").trim();
              const deniedVm = checkVmRouteLease(slotName, itemOwner);
              if (deniedVm) return sendJson(res, deniedVm.status, deniedVm.body);
            }
          }
          const binaryOut = wantsBinaryRlResponse(req, b);
          const out = await vmRlEnv.batch(b.ops, { binaryFrame: binaryOut });
          return binaryOut ? sendBinaryRl(res, out.ok ? 200 : 207, out) : sendJson(res, out.ok ? 200 : 207, out);
        }
      }
      if (method === "POST" && pathname === "/env/batch") {
        const b = await readJsonBody(req);
        if (!Array.isArray(b.ops) || !b.ops.length) {
          return sendJson(res, 400, { ok: false, error: "invalid_batch", message: "ops must be a non-empty array" });
        }
        const batchSlots = new Set();
        for (const item of b.ops) {
          const id = String(item?.phone_id || item?.phone || "").trim();
          const target = id ? slots.get(id) : defaultSlot;
          if (!target) return sendJson(res, 404, { ok: false, error: "phone_not_found", phone_id: id });
          if (batchSlots.has(target.id)) {
            return sendJson(res, 400, { ok: false, error: "duplicate_slot_in_batch", phone_id: target.id });
          }
          batchSlots.add(target.id);
        }
        const headerOwner = getRequestOwner(req, b);
        const binaryOut = wantsBinaryRlResponse(req, b);
        const out = await rlEnv.batch(b.ops, async (item, fn) => {
          const id = String(item?.phone_id || item?.phone || "").trim();
          const target = id ? slots.get(id) : defaultSlot;
          if (!target) throw Object.assign(new Error(`phone not found: ${id}`), { status: 404, code: "phone_not_found" });
          const owner = String(item?.owner || headerOwner || "").trim();
          const denied = checkLeaseAccess(target, owner);
          if (denied) throw Object.assign(new Error(denied.body.error), { status: denied.status, code: denied.body.error });
          if (target.inFlightWrites > 0 || target.agentRunning) {
            throw Object.assign(new Error("slot_busy"), { status: 409, code: "slot_busy" });
          }
          target.inFlightWrites += 1;
          try { return await fn(target); } finally {
            releaseWriteGuard(target);
          }
        }, { binaryFrame: binaryOut });
        return binaryOut ? sendBinaryRl(res, out.ok ? 200 : 207, out) : sendJson(res, out.ok ? 200 : 207, out);
      }

      const requestedPhone = requestedSlotId(urlObj, req);
      const slot = pickSlot(urlObj, req);
      if (!slot) return sendJson(res, 404, { ok: false, error: "phone_not_found" });

      if (method === "GET" && pathname === "/health") {
        const probes = await Promise.all(Array.from(slots.values()).map(async (s) => {
          const vm = await s.grpcClient.getVmState()
            .then((v) => ({ ready: true, state: v.state }))
            .catch(() => ({ ready: false, state: "OFFLINE" }));
          return { slot: s, ...vm };
        }));
        const selected = requestedPhone
          ? probes.find((p) => p.slot.id === slot.id)
          : probes.find((p) => p.ready && p.state === "RUNNING")
            || probes.find((p) => p.ready)
            || probes[0];
        const online = probes.filter((p) => p.ready).length;
        return sendJson(res, 200, {
          ok: true,
          phone_id: selected.slot.id,
          emulator_ready: selected.ready,
          vm_state: selected.state,
          width: selected.slot.width,
          height: selected.slot.height,
          fleet_online: online,
          fleet_offline: probes.length - online,
          fleet_size: probes.length,
          slots: probes.map((p) => ({ phone_id: p.slot.id, ready: p.ready, vm_state: p.state })),
        });
      }

      const { grpcClient, broadcaster } = slot;
      const reqBody = method === "POST" ? await readJsonBody(req) : null;
      const reqOwner = getRequestOwner(req, reqBody, urlObj);
      // Default-deny exclusive lease on ALL per-slot routes after /health (covers OTP/clipboard/screen/logs/verify/writes).
      const denied = checkLeaseAccess(slot, reqOwner);
      if (denied) return sendJson(res, denied.status, denied.body);

      const withWriteGuard = async (fn, { invalidateFrame = false } = {}) => {
        if (slot.inFlightWrites > 0) {
          return sendJson(res, 409, { ok: false, error: "slot_busy", phone_id: slot.id, in_flight_writes: slot.inFlightWrites });
        }
        slot.inFlightWrites += 1;
        try {
          const out = await fn();
          if (invalidateFrame) slot.invalidateFrameCache();
          return out;
        } finally {
          releaseWriteGuard(slot);
        }
      };

      const checkReadEpoch = (startLeaseEpoch) => {
        const nowDenied = checkLeaseAccess(slot, reqOwner);
        if (nowDenied) return nowDenied;
        if (slot.leaseEpoch !== startLeaseEpoch) {
          return { status: 409, body: { ok: false, error: "lease_changed", phone_id: slot.id } };
        }
        return null;
      };

      const withReadGuard = async (fn, { wake = true } = {}) => {
        const startLeaseEpoch = slot.leaseEpoch;
        if (wake) {
          await slot.ensureAwake();
          const afterWake = checkReadEpoch(startLeaseEpoch);
          if (afterWake) return sendJson(res, afterWake.status, afterWake.body);
        }
        const payload = await fn();
        const afterRead = checkReadEpoch(startLeaseEpoch);
        if (afterRead) return sendJson(res, afterRead.status, afterRead.body);
        return sendJson(res, 200, payload);
      };

      if (method === "GET" && pathname === "/capabilities") {
        return await withReadGuard(async () => ({ ok: true, phone_id: slot.id, ...(await probeDeviceCapabilities({ adbBin, serial: slot.adbSerial, execAdb })) }), { wake: false });
      }
      if (method === "GET" && (pathname === "/frame.png" || pathname === "/frame")) {
        return await handleFrameRequest(slot, urlObj, res, reqOwner);
      }
      if (method === "GET" && pathname === "/hierarchy") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const dumped = await dumpHierarchyForSlot(slot, { maxElements: Number(urlObj.searchParams.get("max") || 60) });
          const xml = typeof dumped === "string" ? dumped : (dumped?.xml || "");
          const elements = parseUiHierarchy(xml, {
            maxElements: Number(urlObj.searchParams.get("max") || 60),
            sourceWidth: grpcClient.touchWidth || slot.width,
            sourceHeight: grpcClient.touchHeight || slot.height,
            targetWidth: slot.width,
            targetHeight: slot.height,
          });
          return sendJson(res, 200, { ok: true, phone_id: slot.id, count: elements.length, method: dumped?.method || "uiautomator", elements });
        });
      }
      if (method === "GET" && pathname === "/stream") {
        const startLeaseEpoch = slot.leaseEpoch;
        await slot.ensureAwake();
        const afterWake = checkReadEpoch(startLeaseEpoch);
        if (afterWake) return sendJson(res, afterWake.status, afterWake.body);
        if (req.destroyed || res.writableEnded) return;
        return broadcaster.addClient(req, res);
      }
      if (method === "POST" && pathname === "/touch") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const b = reqBody, action = String(b.action || "").toLowerCase();
          const x = clampCoord(b.x, slot.width), y = clampCoord(b.y, slot.height);
          if (action === "tap") await grpcClient.tap(x, y);
          else if (action === "double_tap") await grpcClient.doubleTap(x, y, b.interval_ms);
          else if (action === "long_press") await grpcClient.longPress(x, y, b.ms);
          else if (action === "down") await grpcClient.touchDown(x, y, Number(b.identifier) || 0);
          else if (action === "move") await grpcClient.touchMove(x, y, Number(b.identifier) || 0);
          else if (action === "up") await grpcClient.touchUp(x, y, Number(b.identifier) || 0);
          else if (action === "swipe") await grpcClient.swipe(x, y, clampCoord(b.x2, slot.width), clampCoord(b.y2, slot.height), b.steps || 8);
          else if (action === "drag") await grpcClient.drag(x, y, clampCoord(b.x2, slot.width), clampCoord(b.y2, slot.height), { holdMs: b.hold_ms ?? b.ms, steps: b.steps });
          else if (action === "pinch") await grpcClient.pinch(clampCoord(b.cx ?? x, slot.width), clampCoord(b.cy ?? y, slot.height), b.start_dist, b.end_dist, { steps: b.steps, angleRad: b.angle_rad });
          else return sendJson(res, 400, { ok: false, error: "invalid_action" });
          return sendJson(res, 200, { ok: true, phone_id: slot.id, action, x, y });
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/key") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const b = reqBody;
          if (typeof b.text === "string" && b.text.length > 0) {
            await grpcClient.typeText(b.text, { adbSerial: slot.adbSerial, adbShell: slot.adbShell });
            return sendJson(res, 200, { ok: true, phone_id: slot.id, typed: true });
          }
          const key = mapKeyName(b.key);
          if (!key) return sendJson(res, 400, { ok: false, error: "missing_key" });
          await grpcClient.sendKey({ key });
          return sendJson(res, 200, { ok: true, phone_id: slot.id, key });
        }, { invalidateFrame: true });
      }
      if (method === "GET" && pathname === "/clipboard") {
        return await withReadGuard(async () => ({ ok: true, phone_id: slot.id, text: await grpcClient.getClipboard() }));
      }
      if (method === "POST" && pathname === "/clipboard") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          await grpcClient.setClipboard(String(reqBody.text ?? ""));
          return sendJson(res, 200, { ok: true, phone_id: slot.id });
        });
      }
      if (method === "POST" && pathname === "/launch") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const b = reqBody;
          if (b.url) {
            const url = validateHttpUrl(b.url);
            if (!url) return sendJson(res, 400, { ok: false, error: "invalid_url" });
            await openAndroidUrl(url, { adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell, timeoutMs: 8000 });
            return sendJson(res, 200, { ok: true, launched: "url", url });
          }
          const pkg = validatePackageName(b.package);
          if (!pkg) return sendJson(res, 400, { ok: false, error: "invalid_package" });
          await launchAndroidPackage(pkg, { adbBin, adbSerial: slot.adbSerial, execAdb, adbShell: slot.adbShell });
          return sendJson(res, 200, { ok: true, launched: "package", package: pkg });
        }, { invalidateFrame: true });
      }
      if (method === "GET" && pathname === "/apps") {
        const scope = String(urlObj.searchParams.get("scope") || "third-party");
        return await withReadGuard(async () => ({ phone_id: slot.id, ...(await listPackages({ scope, adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell })) }));
      }
      if (method === "POST" && pathname === "/apps/action") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const b = reqBody, action = String(b.action || "").toLowerCase();
          if (action === "launch") {
            const pkg = validatePackageName(b.package);
            if (!pkg) return sendJson(res, 400, { ok: false, error: "invalid_package" });
            await launchAndroidPackage(pkg, { adbBin, adbSerial: slot.adbSerial, execAdb, adbShell: slot.adbShell });
            return sendJson(res, 200, { ok: true, action, package: pkg });
          }
          if (action === "force_stop") return sendJson(res, 200, await forceStopApp(b.package, { adbBin, serial: slot.adbSerial, execAdb }));
          if (action === "clear_data") return sendJson(res, 200, await clearAppData(b.package, { adbBin, serial: slot.adbSerial, execAdb }));
          if (action === "uninstall") return sendJson(res, 200, await uninstallApp(b.package, { keepData: Boolean(b.keep_data), adbBin, serial: slot.adbSerial, execAdb }));
          if (action === "grant_permissions") return sendJson(res, 200, await grantPermissions(b.package, b.permissions, { adbBin, serial: slot.adbSerial, execAdb }));
          if (action === "revoke_permissions") return sendJson(res, 200, await revokePermissions(b.package, b.permissions, { adbBin, serial: slot.adbSerial, execAdb }));
          if (action === "intent") {
            return sendJson(res, 200, await startIntent({
              action: b.intent_action || "", dataUri: b.data_uri || b.url || "", packageName: b.package || "",
              component: b.component || "", category: b.category || "", extras: b.extras || {},
              adbBin, serial: slot.adbSerial, execAdb,
            }));
          }
          return sendJson(res, 400, { ok: false, error: "invalid_action" });
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/apk/install") {
        return await withWriteGuard(async () => {
          const raw = String(reqBody.path || "").trim();
          if (!raw || raw.includes("\0") || !raw.toLowerCase().endsWith(".apk")) return sendJson(res, 400, { ok: false, error: "invalid_apk_path" });
          const check = resolveJailedHostPath(raw, apkDir, { allowMissing: false });
          if (!check.ok) {
            const apkErr = check.error === "file_not_found" ? "apk_not_found"
              : check.error === "invalid_file_path" ? "invalid_apk_path"
                : "apk_path_forbidden";
            return sendJson(res, check.status, { ok: false, error: apkErr, message: check.message });
          }
          await slot.ensureAwake();
          const { stdout, stderr } = await execAdb(["install", "-r", check.path], { adbBin, serial: slot.adbSerial, timeoutMs: 90_000 });
          return sendJson(res, 200, { ok: true, path: check.path, output: (stdout || stderr).trim() });
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/sms/send") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          return sendJson(res, 200, await injectSms({ sender: reqBody.sender, message: reqBody.message, grpc: grpcClient, adbBin, serial: slot.adbSerial, execAdb }));
        }, { invalidateFrame: true });
      }
      if (method === "GET" && pathname === "/sms/inbox") {
        return await withReadGuard(async () => ({ ok: true, messages: await readSmsInbox({ limit: Number(urlObj.searchParams.get("limit") || 10), adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell }) }));
      }
      if (method === "POST" && pathname === "/persona") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const b = reqBody;
          return sendJson(res, 200, await applyPersona({ timezone: b.timezone || "", locale: b.locale || "", lat: b.lat ?? null, lon: b.lon ?? null, grpc: grpcClient, adbBin, serial: slot.adbSerial, execAdb }));
        }, { invalidateFrame: true });
      }
      if (method === "GET" && pathname === "/device/status") {
        return await withReadGuard(async () => {
          const [status, battery, gps] = await Promise.all([
            grpcClient.getStatus?.().catch(() => null),
            grpcClient.getBattery?.().catch(() => null),
            grpcClient.getGps?.().catch(() => null),
          ]);
          return { ok: true, phone_id: slot.id, status, battery, gps };
        }, { wake: false });
      }
      if (method === "POST" && Object.hasOwn(DEVICE_POST_ROUTES, pathname)) {
        const route = DEVICE_POST_ROUTES[pathname];
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const r = await route.run({ slot, grpcClient, b: reqBody });
          return sendJson(res, route.statusOf ? route.statusOf(r) : 200, r);
        }, { invalidateFrame: Boolean(route.invalidateFrame) });
      }
      if (method === "GET" && pathname === "/notifications") {
        return await withReadGuard(async () => ({ phone_id: slot.id, ...(await listNotifications({ limit: Number(urlObj.searchParams.get("limit") || 20), adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell })) }));
      }
      if (method === "POST" && pathname === "/notifications/clear") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          const r = await clearNotifications({ adbBin, serial: slot.adbSerial, execAdb });
          return sendJson(res, r.ok ? 200 : 500, r);
        }, { invalidateFrame: true });
      }
      if (method === "GET" && pathname === "/logcat") {
        return await withReadGuard(async () => ({
          phone_id: slot.id,
          ...(await readLogcat({
            lines: Number(urlObj.searchParams.get("lines") || 100),
            filter: urlObj.searchParams.get("filter") || "",
            priority: urlObj.searchParams.get("priority") || "",
            adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell,
          })),
        }));
      }
      if (method === "POST" && pathname === "/logcat/clear") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          return sendJson(res, 200, await clearLogcat({ adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell }));
        });
      }
      if (method === "GET" && pathname === "/logcat/crashes") {
        return await withReadGuard(async () => ({
          ok: true, phone_id: slot.id,
          ...(await scanCrashAndAnr({ lines: Number(urlObj.searchParams.get("lines") || 250), adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell })),
        }));
      }
      if (method === "POST" && pathname === "/files/push") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          return sendJson(res, 200, await pushFile({ localPath: reqBody.local_path, remotePath: reqBody.remote_path, filesDir, adbBin, serial: slot.adbSerial, execAdb }));
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/files/pull") {
        return await withWriteGuard(async () => {
          await slot.ensureAwake();
          return sendJson(res, 200, await pullFile({ remotePath: reqBody.remote_path, localPath: reqBody.local_path, filesDir, adbBin, serial: slot.adbSerial, execAdb }));
        });
      }
      if (method === "GET" && pathname === "/files/stat") {
        return await withReadGuard(async () => await statRemoteFile({
          remotePath: urlObj.searchParams.get("path") || "",
          sha256: urlObj.searchParams.get("sha256") === "1",
          readTextMaxBytes: Number(urlObj.searchParams.get("read_bytes") || 0),
          adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell,
        }));
      }
      if (method === "POST" && pathname === "/snapshot") {
        return await withWriteGuard(async () => {
          const b = reqBody, action = String(b.action || "").toLowerCase();
          if (action === "list") return sendJson(res, 200, { ok: true, snapshots: await grpcClient.listSnapshots() });
          const name = String(b.name || "").trim();
          if (!SNAPSHOT_NAME_RE.test(name)) return sendJson(res, 400, { ok: false, error: "invalid_snapshot_name" });
          if (action === "delete") {
            const r = await grpcClient.deleteSnapshot(name);
            return sendJson(res, r.success ? 200 : 500, { ok: r.success, action, ...r });
          }
          if (action === "save" || action === "load") {
            await slot.ensureAwake();
            if (action === "load") {
              await slot.uiDaemon?.stop?.();
              await slot.adbShell?.stop?.();
            }
            const t0 = Date.now();
            const r = action === "save" ? await grpcClient.saveSnapshot(name) : await grpcClient.loadSnapshot(name);
            const resetMs = Date.now() - t0;
            let adbReady = null;
            if (action === "load" && r.success) {
              rlEnv.clearSlotState(slot);
              slot.lastTask = null;
              if (requireAdbVerify && slot.adbSerial) {
                adbReady = await waitForAdbReady({ adbBin, serial: slot.adbSerial, execAdb, timeoutMs: 15_000 });
              }
              if (!adbReady || adbReady.ok) {
                maybeWarmUpSlotDaemon(slot);
              }
            }
            return sendJson(res, r.success ? 200 : 500, {
              ok: r.success, action, ...r, reset_ms: resetMs,
              ...(adbReady ? { adb_ready: adbReady.ok, adb_wait_ms: adbReady.elapsed_ms } : {}),
            });
          }
          return sendJson(res, 400, { ok: false, error: "invalid_action" });
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/power") {
        return await withWriteGuard(async () => {
          const state = String(reqBody.state || "").toLowerCase();
          const event = state === "pause" ? MobileSandboxVmEvent.ManualPause
            : state === "resume" ? MobileSandboxVmEvent.ManualResume
              : state === "recover" ? MobileSandboxVmEvent.Recover : null;
          if (event === null) return sendJson(res, 400, { ok: false, error: "invalid_state" });
          const tr = slot.transitionVm(event);
          if (tr.status === MobileSandboxVmTransitionStatus.Conflict) return sendJson(res, 409, { ok: false, error: "agent_busy" });
          if (tr.status === MobileSandboxVmTransitionStatus.Rejected) return sendJson(res, 503, { ok: false, error: "vm_faulted" });
          if (event === MobileSandboxVmEvent.Recover) {
            slot.autoPaused = true; slot.knownRunning = false;
            return sendJson(res, 200, { ok: true, vm_state: "PAUSED" });
          }
          if (state === "pause") {
            await slot.uiDaemon?.stop?.();
            await slot.adbShell?.stop?.();
          }
          const vm = await grpcClient.setVmState(state === "pause" ? 3 : 1);
          slot.autoPaused = state === "pause";
          slot.knownRunning = state !== "pause";
          return sendJson(res, 200, { ok: true, vm_state: vm.state });
        }, { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/env/reset") {
        const binaryOut = wantsBinaryRlResponse(req, reqBody);
        return await withWriteGuard(async () => sendRlResponse(req, reqBody, res, 200, await rlEnv.reset(slot, binaryOut ? { ...reqBody, binaryFrame: true } : reqBody)), { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/env/step") {
        const binaryOut = wantsBinaryRlResponse(req, reqBody);
        return await withWriteGuard(async () => sendRlResponse(req, reqBody, res, 200, await rlEnv.step(slot, binaryOut ? { ...reqBody, binaryFrame: true } : reqBody)), { invalidateFrame: true });
      }
      if (method === "POST" && pathname === "/env/observe") {
        const binaryOut = wantsBinaryRlResponse(req, reqBody);
        return await withWriteGuard(async () => sendRlResponse(req, reqBody, res, 200, await rlEnv.observe(slot, binaryOut ? { ...reqBody, binaryFrame: true } : reqBody)));
      }
      if (method === "GET" && pathname === "/env/trajectory") {
        return sendJson(res, 200, rlEnv.getTrajectory(slot));
      }
      if (method === "GET" && pathname === "/env/stats") {
        return sendJson(res, 200, rlEnv.getStats(slot));
      }
      if (method === "POST" && pathname === "/agent/run") {
        const b = reqBody;
        if (!String(b.goal || "").trim()) {
          return sendJson(res, 400, { ok: false, error: "invalid_goal", message: "goal must be a non-empty string" });
        }
        const maxAttempts = b.max_attempts !== undefined ? Number(b.max_attempts) : 1;
        const maxNoProgress = b.max_no_progress !== undefined ? Number(b.max_no_progress) : 2;
        if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 5) return sendJson(res, 400, { ok: false, error: "invalid_max_attempts" });
        if (!Number.isInteger(maxNoProgress) || maxNoProgress < 1 || maxNoProgress > 5) return sendJson(res, 400, { ok: false, error: "invalid_max_no_progress" });
        let reqReasoningEffort = defaultVlmReasoningEffort;
        if (b.vlm_reasoning_effort !== undefined && b.vlm_reasoning_effort !== null) {
          if (typeof b.vlm_reasoning_effort !== "string") {
            return sendJson(res, 400, { ok: false, error: "invalid_vlm_reasoning_effort", message: "vlm_reasoning_effort must be a string (none|minimal|low|medium|high)" });
          }
          // Empty/whitespace string explicitly inherits the gateway default.
          const eff = b.vlm_reasoning_effort.trim().toLowerCase();
          if (eff && !ALLOWED_VLM_REASONING_EFFORTS.has(eff)) {
            return sendJson(res, 400, { ok: false, error: "invalid_vlm_reasoning_effort", message: "vlm_reasoning_effort must be one of none|minimal|low|medium|high" });
          }
          if (eff) reqReasoningEffort = eff;
        }
        let reqTimeoutMs = 0;
        if (b.timeout_ms !== undefined && b.timeout_ms !== null) {
          if (
            typeof b.timeout_ms !== "number"
            || !Number.isFinite(b.timeout_ms)
            || b.timeout_ms < 0
            || (b.timeout_ms > 0 && b.timeout_ms < 1)
            || b.timeout_ms > 600_000
          ) {
            return sendJson(res, 400, { ok: false, error: "invalid_timeout_ms", message: "timeout_ms must be 0 or a finite number between 1 and 600000" });
          }
          reqTimeoutMs = Math.trunc(b.timeout_ms);
        }
        let reqMaxTokens;
        if (b.vlm_max_tokens !== undefined && b.vlm_max_tokens !== null) {
          if (typeof b.vlm_max_tokens !== "number" || !Number.isInteger(b.vlm_max_tokens) || b.vlm_max_tokens < 128 || b.vlm_max_tokens > 4096) {
            return sendJson(res, 400, { ok: false, error: "invalid_vlm_max_tokens", message: "vlm_max_tokens must be an integer 128..4096" });
          }
          reqMaxTokens = b.vlm_max_tokens;
        }
        const verifyCfg = b.verify !== undefined && b.verify !== null ? normalizeVerifyConfig(b.verify) : null;
        if (maxAttempts > 1 && !verifyCfg) {
          return sendJson(res, 400, { ok: false, error: "verify_required_for_loop", message: "verify config is required when max_attempts > 1" });
        }
        if (slot.agentRunning || slot.inFlightWrites > 0) return sendJson(res, 409, { ok: false, error: slot.agentRunning ? "agent_busy" : "slot_busy" });
        const start = slot.transitionVm(MobileSandboxVmEvent.AgentStart);
        if (start.status === MobileSandboxVmTransitionStatus.Conflict) return sendJson(res, 409, { ok: false, error: "agent_busy" });
        if (start.status === MobileSandboxVmTransitionStatus.Rejected) return sendJson(res, 503, { ok: false, error: "vm_faulted" });
        slot.agentRunning = true;
        slot.inFlightWrites += 1;
        try {
          await slot.ensureAwake();
          if ((b.perception || "hybrid") !== "vision") maybeWarmUpSlotDaemon(slot);
          let beforeSms = null;
          let beforeSmsFailed = false;
          if (verifyCfg?.checkSms) {
            try {
              beforeSms = await readSmsInbox({ limit: verifyCfg.smsLimit, adbBin, serial: slot.adbSerial, execAdb, adbShell: slot.adbShell });
            } catch {
              beforeSms = null;
              beforeSmsFailed = true;
            }
          }
          const slotDump = (dOpts) => dumpHierarchyForSlot(slot, dOpts);
          const sharedAgentOpts = {
            goal: b.goal,
            maxSteps: b.max_steps || 8,
            perception: b.perception || "hybrid",
            grpc: grpcClient,
            adbBin,
            adbSerial: slot.adbSerial,
            width: slot.width,
            height: slot.height,
            settleMs: b.settle_ms ?? 500,
            kvCache: b.kv_cache,
            fetchImpl,
            execAdb,
            dumpHierarchy: slotDump,
            adbShell: slot.adbShell,
            ...(reqTimeoutMs > 0 ? { timeoutMs: reqTimeoutMs } : {}),
            ...(reqReasoningEffort ? { vlmReasoningEffort: reqReasoningEffort } : {}),
            ...(reqMaxTokens !== undefined ? { vlmMaxTokens: reqMaxTokens } : {}),
            ...(vlmUrl ? { vlmUrl } : {}),
            ...(vlmModel ? { vlmModel } : {}),
            ...(vlmToken ? { vlmToken } : {}),
          };
          const result = verifyCfg
            ? await runVerifiedLoop({
                ...sharedAgentOpts,
                maxAttempts,
                maxNoProgress,
                verifyAttempt: ({ beforePng, afterPng }) => verifyAndroid(slot, { goal: b.goal, cfg: verifyCfg, beforePng, afterPng, beforeSms, beforeSmsFailed }),
              })
            : await runVisionTask(sharedAgentOpts);
          slot.lastTask = result;
          slot.invalidateFrameCache();
          return sendJson(res, 200, result);
        } finally {
          slot.agentRunning = false;
          releaseWriteGuard(slot);
          slot.transitionVm(MobileSandboxVmEvent.AgentFinish);
        }
      }
      if (method === "POST" && pathname === "/verify") {
        return await withWriteGuard(async () => {
          const cfg = normalizeVerifyConfig(reqBody);
          await slot.ensureAwake();
          const verified = await verifyAndroid(slot, { goal: reqBody.goal, cfg });
          return sendJson(res, 200, { ok: true, phone_id: slot.id, ...verified });
        });
      }
      return sendJson(res, 404, { ok: false, error: "not_found" });
    } catch (err) {
      const status = Number(err?.status) || 500;
      return sendJson(res, status, {
        ok: false,
        error: err?.code || "sandbox_error",
        message: String(err?.message || err),
        ...(Array.isArray(err?.candidates) ? { candidates: err.candidates } : {}),
        ...(Number.isFinite(err?.element_count) ? { element_count: err.element_count } : {}),
        ...(err?.foreground ? { foreground: err.foreground } : {}),
        ...(err?.role ? { role: err.role } : {}),
      });
    }
  });

  const close = () => {
    closed = true;
    if (idleTimer) clearInterval(idleTimer);
    if (ownsFleetMgr) fleetMgr.close?.();
    for (const s of slots.values()) {
      clearLeaseTimer(s);
      s.uiDaemon?.stop?.().catch(() => {});
      s.adbShell?.stop?.().catch(() => {});
      s.broadcaster.stop();
      s.grpcClient.close();
    }
    return new Promise((r) => {
      server.close(r);
      server.closeAllConnections?.();
    });
  };
  return { server, slots, close, rlEnv, vmRlEnv, vmFleet: fleetMgr };
}
