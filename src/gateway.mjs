// Zero-dependency Node 22 ESM Multi-Tenant Mobile Sandbox Gateway.
// Features: HTTP/2 gRPC capture, persistent ffmpeg MJPEG stream with idle-frame hash skip,
// auto-PAUSE / transparent wake, SMS OTP + persona APIs, hybrid UI hierarchy endpoint,
// APK symlink jail, and Host/Origin/Sec-Fetch-Site/token security guards.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn } from "node:child_process";
import { EmulatorGrpcClient, clampCoord, findAdbBin, mapKeyName, runAdb, sleep } from "./grpc_client.mjs";
import { applyPersona, injectSms, probeAndroidHost, probeDeviceCapabilities, readSmsInbox } from "./driver_android.mjs";
import { dumpAndroidHierarchy, frameDigest, parseUiHierarchy } from "./hybrid_perception.mjs";
import { launchAndroidPackage, posixSingleQuote, runVerifiedLoop, runVisionTask, validateHttpUrl, validatePackageName } from "./vision_agent.mjs";
import { captureAndroidEvidence } from "./evidence_collector.mjs";
import { normalizeRubric, verifyTask } from "./verifier.mjs";
import {
  MobileSandboxVmState,
  MobileSandboxVmEvent,
  MobileSandboxVmTransitionStatus,
  mobile_sandbox_vm_transition,
} from "./generated/cairn_verified.ts";

const SNAPSHOT_NAME_RE = /^[a-zA-Z0-9_-]{1,40}$/;
const USER_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const MAX_JSON_BODY = 262_144;
const BOUNDARY = "msframe";
const JPEG_SOI = Buffer.from([0xff, 0xd8]);
const JPEG_EOI = Buffer.from([0xff, 0xd9]);

function findFfmpegBin() {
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
  encode(rgbaBuf) {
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
      try { p.stdin.write(rgbaBuf); } catch (err) { entry.reject(err); }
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
  constructor({ grpc, width, height, ffmpegBin = findFfmpegBin(), qv = 8 }) {
    Object.assign(this, {
      grpc, width, height, qv, clients: new Set(), abortCtrl: null,
      lastFrame: null, lastHash: "", lastEncodeMs: 0, serverFps: 0, skippedDuplicates: 0,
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
      if (this.clients.size === 0) this.stop();
    };
    req.on("close", cleanup);
    res.on("close", cleanup);
    res.on("error", cleanup);
    if (!this.abortCtrl) this._start();
  }
  _writeFrame(res, buf) {
    const ct = this.useRgbaJpeg ? "image/jpeg" : "image/png";
    try {
      res.write(`--${BOUNDARY}\r\nContent-Type: ${ct}\r\nContent-Length: ${buf.length}\r\n\r\n`);
      res.write(buf);
      res.write("\r\n");
    } catch { this.clients.delete(res); }
  }
  async _start() {
    const ctrl = new AbortController();
    this.abortCtrl = ctrl;
    let frames = 0, winStart = Date.now(), backoffMs = 250;
    try {
      while (this.clients.size > 0 && !ctrl.signal.aborted) {
        try {
          const format = this.useRgbaJpeg ? 2 : 0;
          for await (const raw of this.grpc.streamScreenshot({ width: this.width, height: this.height, format, signal: ctrl.signal })) {
            if (this.clients.size === 0 || ctrl.signal.aborted) break;
            backoffMs = 250;
            const hash = frameDigest(raw);
            if (hash === this.lastHash && this.lastFrame) {
              this.skippedDuplicates += 1;
              continue;
            }
            const t0 = Date.now();
            const frame = this.encoder ? await this.encoder.encode(raw) : raw;
            this.lastEncodeMs = Date.now() - t0;
            this.lastHash = hash;
            this.lastFrame = frame;
            for (const c of this.clients) this._writeFrame(c, frame);
            frames += 1;
            const now = Date.now();
            if (now - winStart >= 1000) {
              this.serverFps = Math.round((frames * 1000) / (now - winStart));
              frames = 0; winStart = now;
            }
          }
        } catch {}
        if (this.clients.size === 0 || ctrl.signal.aborted) break;
        await sleep(backoffMs);
        backoffMs = Math.min(2000, backoffMs * 2);
      }
    } finally {
      if (this.abortCtrl === ctrl) this.abortCtrl = null;
    }
  }
  stop() {
    if (this.abortCtrl) { this.abortCtrl.abort(); this.abortCtrl = null; }
    for (const c of this.clients) {
      try { c.end(); } catch {}
    }
    this.clients.clear();
    this.encoder?.close();
    this.serverFps = 0;
  }
}

function sendJson(res, status, payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": body.length, "Cache-Control": "no-store" });
  res.end(body);
}

function isLoopbackHost(hostHeader) {
  const raw = String(hostHeader || "").trim().toLowerCase();
  if (!raw) return true;
  const host = raw.startsWith("[")
    ? raw.slice(1, raw.indexOf("]") > 0 ? raw.indexOf("]") : undefined)
    : raw.split(":")[0];
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

function readJsonBody(req) {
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

function resolveJailedApkPath(rawPath, apkDir) {
  const root = fs.realpathSync(apkDir);
  const candidate = path.isAbsolute(rawPath) ? rawPath : path.join(root, rawPath);
  let real;
  try { real = fs.realpathSync(candidate); } catch { return { ok: false, status: 404, error: "apk_not_found", message: "APK file not found inside apkDir" }; }
  if (!real.startsWith(root + path.sep)) return { ok: false, status: 403, error: "apk_path_forbidden", message: "APK path escapes configured apkDir" };
  return { ok: true, path: real };
}

function parseFleetFromEnv({ adbSerial, grpc }) {
  const raw = process.env.MOBILE_SANDBOX_FLEET_JSON;
  if (raw && raw.trim()) {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed.map((item) => ({
        id: String(item.id || "u1"),
        avd: String(item.avd || item.id || "u1"),
        grpcUrl: String(item.grpcUrl || "http://127.0.0.1:8554"),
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

export function createSandboxGateway({
  host = process.env.MOBILE_SANDBOX_HOST || "127.0.0.1",
  port = Number(process.env.MOBILE_SANDBOX_PORT || 8796),
  fleet = null,
  grpc = null,
  adbBin = findAdbBin(),
  adbSerial = process.env.MOBILE_SANDBOX_ADB_SERIAL || process.env.PA_PHONE_ADB_SERIAL || "",
  apkDir = process.env.MOBILE_SANDBOX_APK_DIR || process.cwd(),
  idlePauseMs = Number(process.env.MOBILE_SANDBOX_IDLE_PAUSE_MS || 60_000),
  token = process.env.MOBILE_SANDBOX_TOKEN || "",
  execAdb = runAdb,
  dumpHierarchy = dumpAndroidHierarchy,
  fetchImpl = fetch,
  vlmUrl,
  vlmModel,
} = {}) {
  const rawFleet = fleet || parseFleetFromEnv({ adbSerial, grpc });

  const slots = new Map();
  const userBindings = new Map();
  for (const cfg of rawFleet) {
    const width = Number(cfg.width || 540), height = Number(cfg.height || 960);
    const client = cfg.grpcClient || new EmulatorGrpcClient({ grpcUrl: cfg.grpcUrl, width, height, adbBin, adbSerial: cfg.adbSerial || "" });
    const slot = {
      id: cfg.id, avd: cfg.avd || cfg.id, width, height, adbSerial: cfg.adbSerial || "",
      grpcClient: client,
      broadcaster: new FrameBroadcaster({ grpc: client, width, height }),
      lastPngFrame: null, lastPngAt: 0, lastActivityAt: Date.now(), autoPaused: false, knownRunning: false, panelSynced: false, lastResumeMs: 0,
      agentRunning: false, lastTask: null, vmState: MobileSandboxVmState.Paused, vmEpoch: 0,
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
          const { stdout } = await execAdb(["shell", "wm", "size"], { adbBin, serial: slot.adbSerial, timeoutMs: 3000 });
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
            const t0 = Date.now();
            await client.setVmState("RUNNING");
            slot.lastResumeMs = Date.now() - t0;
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

  const idleTimer = idlePauseMs > 0 ? setInterval(async () => {
    const now = Date.now();
    for (const s of slots.values()) {
      if (now - s.lastActivityAt < idlePauseMs) continue;
      if (s.agentRunning || s.broadcaster.clients.size > 0 || s.vmState !== MobileSandboxVmState.Running) continue;
      const epoch = s.vmEpoch;
      const vm = await s.grpcClient.getVmState().catch(() => null);
      if (s.vmEpoch !== epoch || s.agentRunning || s.broadcaster.clients.size > 0 || s.vmState !== MobileSandboxVmState.Running) continue;
      const tr = s.transitionVm(MobileSandboxVmEvent.IdleTimeout);
      if (tr.status === MobileSandboxVmTransitionStatus.Allowed && tr.should_call_pause) {
        if (vm?.state === "RUNNING") {
          await s.grpcClient.setVmState("PAUSED").catch(() => {});
        }
        s.autoPaused = true;
        s.knownRunning = false;
      }
    }
  }, Math.min(idlePauseMs, 15_000)) : null;
  idleTimer?.unref?.();

  const requestedSlotId = (urlObj, req) => String(
    urlObj.searchParams.get("phone_id")
      || urlObj.searchParams.get("phone")
      || req.headers["x-sandbox-phone-id"]
      || req.headers["x-pa-phone-id"]
      || "",
  ).trim();

  const pickSlot = (urlObj, req) => {
    const requested = requestedSlotId(urlObj, req);
    return requested ? slots.get(requested) || null : defaultSlot;
  };

  const validateVerifyConfig = (values = {}) => {
    if (!values || typeof values !== "object" || Array.isArray(values)) {
      throw Object.assign(new Error("verify config must be a JSON object"), { status: 400, code: "invalid_verify" });
    }
    if (values.bundle !== undefined) {
      throw Object.assign(new Error("caller-supplied bundle is not accepted on /verify; evidence must be captured from the device"), { status: 400, code: "untrusted_bundle_rejected" });
    }
    if (values.l0_checks !== undefined) {
      throw Object.assign(new Error("caller-supplied l0_checks are not accepted on /verify"), { status: 400, code: "untrusted_l0_rejected" });
    }
    const rubric = normalizeRubric(values.rubric);
    const hasRubricItems = ["essential", "important", "optional", "pitfall"].some((k) => rubric[k].length > 0);
    if (hasRubricItems) {
      throw Object.assign(new Error("rubric criteria require an external judge; gateway /verify runs deterministic L0 Android checks only"), { status: 400, code: "judge_required" });
    }
    const nonce = String(values.nonce || "").trim();
    const expectedPackage = String(values.expected_package || "").trim();
    const expectedTimezone = String(values.expected_timezone || "").trim();
    const expectedSender = String(values.expected_sender || "").trim();
    if (values.settings_keys !== undefined && !Array.isArray(values.settings_keys)) {
      throw Object.assign(new Error("settings_keys must be an array"), { status: 400, code: "invalid_settings_keys" });
    }
    const settingsKeys = [];
    let effectiveSettingAssertions = 0;
    for (const entry of values.settings_keys || []) {
      const ns = String(entry?.namespace || "").trim();
      const key = String(entry?.key || "").trim();
      if (!/^(system|secure|global)$/.test(ns) || !/^[A-Za-z0-9._-]{1,80}$/.test(key)) {
        throw Object.assign(new Error("invalid settings_keys entry: expected { namespace: system|secure|global, key }"), { status: 400, code: "invalid_settings_keys" });
      }
      const norm = { namespace: ns, key };
      if (entry.expected !== undefined) {
        norm.expected = String(entry.expected);
        effectiveSettingAssertions += 1;
      }
      settingsKeys.push(norm);
    }
    if (values.expected_package !== undefined && !validatePackageName(expectedPackage)) {
      throw Object.assign(new Error("invalid expected_package"), { status: 400, code: "invalid_package" });
    }
    if (values.expected_timezone !== undefined && !expectedTimezone) {
      throw Object.assign(new Error("expected_timezone must be non-empty"), { status: 400, code: "invalid_timezone" });
    }
    if (!nonce && !expectedPackage && !expectedTimezone && effectiveSettingAssertions === 0) {
      throw Object.assign(new Error("at least one effective verification assertion is required (nonce, expected_package, expected_timezone, or settings_keys entry with expected)"), { status: 400, code: "missing_verification_assertion" });
    }
    return {
      nonce,
      expectedPackage,
      expectedTimezone,
      expectedSender,
      checkSms: Boolean(values.check_sms),
      smsLimit: values.sms_limit || 5,
      minSmsDateMs: Number(values.min_sms_date_ms) || 0,
      settingsKeys,
      rubric,
    };
  };

  const verifyAndroid = async (slot, { goal, cfg, beforePng = null, afterPng = null, beforeSms = null }) => {
    const captured = await captureAndroidEvidence({
      grpc: slot.grpcClient, adbBin, serial: slot.adbSerial, execAdb,
      nonce: cfg.nonce,
      expectedPackage: cfg.expectedPackage,
      expectedTimezone: cfg.expectedTimezone,
      expectedSender: cfg.expectedSender,
      checkSms: cfg.checkSms,
      smsLimit: cfg.smsLimit,
      minSmsDateMs: cfg.minSmsDateMs,
      beforeSms,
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

      if (!isLoopbackHost(req.headers.host)) return sendJson(res, 403, { ok: false, error: "forbidden_host" });
      if (String(req.headers["sec-fetch-site"] || "").toLowerCase() === "cross-site") return sendJson(res, 403, { ok: false, error: "cross_site_forbidden" });
      if (req.headers.origin) {
        try {
          if (!isLoopbackHost(new URL(String(req.headers.origin)).host)) return sendJson(res, 403, { ok: false, error: "forbidden_origin" });
        } catch { return sendJson(res, 403, { ok: false, error: "forbidden_origin" }); }
      }
      if (method === "POST" || method === "PUT" || method === "PATCH") {
        const ct = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
        if (ct === "text/plain" || ct === "application/x-www-form-urlencoded" || ct === "multipart/form-data") {
          return sendJson(res, 415, { ok: false, error: "unsupported_media_type" });
        }
      }
      if (token && pathname !== "/health") {
        const presented = req.headers["x-sandbox-token"] || req.headers["x-pa-gateway-token"] || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        if (!safeEqualToken(presented, token)) return sendJson(res, 401, { ok: false, error: "unauthorized" });
      }

      if (method === "GET" && pathname === "/fleet") {
        const phones = await Promise.all(Array.from(slots.values()).map(async (s) => {
          const vm = await s.grpcClient.getVmState().catch(() => ({ state: "OFFLINE" }));
          return { id: s.id, avd: s.avd, width: s.width, height: s.height, vm_state: vm.state, auto_paused: s.autoPaused, agent_busy: s.agentRunning, stream_clients: s.broadcaster.clients.size, skipped_duplicates: s.broadcaster.skippedDuplicates };
        }));
        return sendJson(res, 200, { ok: true, default_phone: defaultSlot.id, phones });
      }
      if (method === "POST" && pathname === "/fleet/assign") {
        const b = await readJsonBody(req), uid = String(b.user_id || "").trim();
        if (!USER_ID_RE.test(uid)) return sendJson(res, 400, { ok: false, error: "invalid_user_id" });
        const existing = userBindings.get(uid);
        if (existing && slots.has(existing)) return sendJson(res, 200, { ok: true, user_id: uid, phone_id: existing, shared: false });
        const used = new Set(userBindings.values());
        const free = Array.from(slots.values()).find((s) => !used.has(s.id));
        const chosen = free || defaultSlot;
        userBindings.set(uid, chosen.id);
        return sendJson(res, 200, { ok: true, user_id: uid, phone_id: chosen.id, shared: !free });
      }
      if (method === "GET" && pathname === "/host/probe") {
        return sendJson(res, 200, { ok: true, host: await probeAndroidHost() });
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
      if (method === "GET" && pathname === "/capabilities") {
        return sendJson(res, 200, { ok: true, phone_id: slot.id, ...(await probeDeviceCapabilities({ adbBin, serial: slot.adbSerial, execAdb })) });
      }
      if (method === "GET" && pathname === "/frame.png") {
        await slot.ensureAwake();
        if (slot.lastPngFrame && Date.now() - slot.lastPngAt < 150) {
          res.writeHead(200, { "Content-Type": "image/png", "Content-Length": slot.lastPngFrame.length, "Cache-Control": "no-store" });
          return res.end(slot.lastPngFrame);
        }
        const png = await grpcClient.getScreenshot({ width: slot.width, height: slot.height, format: 0 });
        slot.lastPngFrame = png; slot.lastPngAt = Date.now();
        res.writeHead(200, { "Content-Type": "image/png", "Content-Length": png.length, "Cache-Control": "no-store" });
        return res.end(png);
      }
      if (method === "GET" && pathname === "/hierarchy") {
        await slot.ensureAwake();
        const xml = await dumpHierarchy({ adbBin, serial: slot.adbSerial, execAdb });
        const elements = parseUiHierarchy(xml, { maxElements: Number(urlObj.searchParams.get("max") || 60), targetWidth: slot.width, targetHeight: slot.height });
        return sendJson(res, 200, { ok: true, phone_id: slot.id, count: elements.length, elements });
      }
      if (method === "GET" && pathname === "/stream") {
        await slot.ensureAwake();
        return broadcaster.addClient(req, res);
      }
      if (method === "POST" && pathname === "/touch") {
        await slot.ensureAwake();
        const b = await readJsonBody(req), action = String(b.action || "").toLowerCase();
        const x = clampCoord(b.x, slot.width), y = clampCoord(b.y, slot.height);
        if (action === "tap") await grpcClient.tap(x, y);
        else if (action === "down") await grpcClient.touchDown(x, y, Number(b.identifier) || 0);
        else if (action === "move") await grpcClient.touchMove(x, y, Number(b.identifier) || 0);
        else if (action === "up") await grpcClient.touchUp(x, y, Number(b.identifier) || 0);
        else if (action === "swipe") await grpcClient.swipe(x, y, clampCoord(b.x2, slot.width), clampCoord(b.y2, slot.height), b.steps || 8);
        else return sendJson(res, 400, { ok: false, error: "invalid_action" });
        return sendJson(res, 200, { ok: true, phone_id: slot.id, action, x, y });
      }
      if (method === "POST" && pathname === "/key") {
        await slot.ensureAwake();
        const b = await readJsonBody(req);
        if (typeof b.text === "string" && b.text.length > 0) {
          await grpcClient.typeText(b.text, { adbSerial: slot.adbSerial });
          return sendJson(res, 200, { ok: true, phone_id: slot.id, typed: true });
        }
        const key = mapKeyName(b.key);
        if (!key) return sendJson(res, 400, { ok: false, error: "missing_key" });
        await grpcClient.sendKey({ key });
        return sendJson(res, 200, { ok: true, phone_id: slot.id, key });
      }
      if (method === "POST" && pathname === "/launch") {
        await slot.ensureAwake();
        const b = await readJsonBody(req);
        if (b.url) {
          const url = validateHttpUrl(b.url);
          if (!url) return sendJson(res, 400, { ok: false, error: "invalid_url" });
          await execAdb(["shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", posixSingleQuote(url)], { adbBin, serial: slot.adbSerial, timeoutMs: 8000 });
          return sendJson(res, 200, { ok: true, launched: "url", url });
        }
        const pkg = validatePackageName(b.package);
        if (!pkg) return sendJson(res, 400, { ok: false, error: "invalid_package" });
        await launchAndroidPackage(pkg, { adbBin, adbSerial: slot.adbSerial, execAdb });
        return sendJson(res, 200, { ok: true, launched: "package", package: pkg });
      }
      if (method === "POST" && pathname === "/apk/install") {
        const b = await readJsonBody(req), raw = String(b.path || "").trim();
        if (!raw || raw.includes("\0") || !raw.toLowerCase().endsWith(".apk")) return sendJson(res, 400, { ok: false, error: "invalid_apk_path" });
        const check = resolveJailedApkPath(raw, apkDir);
        if (!check.ok) return sendJson(res, check.status, { ok: false, error: check.error, message: check.message });
        await slot.ensureAwake();
        const { stdout, stderr } = await execAdb(["install", "-r", check.path], { adbBin, serial: slot.adbSerial, timeoutMs: 90_000 });
        return sendJson(res, 200, { ok: true, path: check.path, output: (stdout || stderr).trim() });
      }
      if (method === "POST" && pathname === "/sms/send") {
        await slot.ensureAwake();
        const b = await readJsonBody(req);
        return sendJson(res, 200, await injectSms({ sender: b.sender, message: b.message, adbBin, serial: slot.adbSerial, execAdb }));
      }
      if (method === "GET" && pathname === "/sms/inbox") {
        await slot.ensureAwake();
        return sendJson(res, 200, { ok: true, messages: await readSmsInbox({ limit: Number(urlObj.searchParams.get("limit") || 10), adbBin, serial: slot.adbSerial, execAdb }) });
      }
      if (method === "POST" && pathname === "/persona") {
        await slot.ensureAwake();
        const b = await readJsonBody(req);
        return sendJson(res, 200, await applyPersona({ timezone: b.timezone || "", locale: b.locale || "", lat: b.lat ?? null, lon: b.lon ?? null, adbBin, serial: slot.adbSerial, execAdb }));
      }
      if (method === "POST" && pathname === "/snapshot") {
        const b = await readJsonBody(req), action = String(b.action || "").toLowerCase();
        if (action === "list") return sendJson(res, 200, { ok: true, snapshots: await grpcClient.listSnapshots() });
        if (action === "save" || action === "load") {
          await slot.ensureAwake();
          const name = String(b.name || "").trim();
          if (!SNAPSHOT_NAME_RE.test(name)) return sendJson(res, 400, { ok: false, error: "invalid_snapshot_name" });
          const r = action === "save" ? await grpcClient.saveSnapshot(name) : await grpcClient.loadSnapshot(name);
          return sendJson(res, r.success ? 200 : 500, { ok: r.success, action, ...r });
        }
        return sendJson(res, 400, { ok: false, error: "invalid_action" });
      }
      if (method === "POST" && pathname === "/power") {
        const b = await readJsonBody(req), state = String(b.state || "").toLowerCase();
        const event = state === "pause" ? MobileSandboxVmEvent.ManualPause
          : state === "resume" ? MobileSandboxVmEvent.ManualResume
            : state === "recover" ? MobileSandboxVmEvent.Recover : null;
        if (event === null) return sendJson(res, 400, { ok: false, error: "invalid_state" });
        const tr = slot.transitionVm(event);
        if (tr.status === MobileSandboxVmTransitionStatus.Conflict) return sendJson(res, 409, { ok: false, error: "agent_busy" });
        if (tr.status === MobileSandboxVmTransitionStatus.Rejected) return sendJson(res, 503, { ok: false, error: "vm_faulted" });
        if (event === MobileSandboxVmEvent.Recover) {
          slot.autoPaused = true;
          slot.knownRunning = false;
          return sendJson(res, 200, { ok: true, vm_state: "PAUSED" });
        }
        const vm = await grpcClient.setVmState(state === "pause" ? 3 : 1);
        slot.autoPaused = state === "pause";
        slot.knownRunning = state !== "pause";
        return sendJson(res, 200, { ok: true, vm_state: vm.state });
      }
      if (method === "POST" && pathname === "/agent/run") {
        const b = await readJsonBody(req);
        if (!String(b.goal || "").trim()) {
          return sendJson(res, 400, { ok: false, error: "invalid_goal", message: "goal must be a non-empty string" });
        }
        const maxAttempts = b.max_attempts !== undefined ? Number(b.max_attempts) : 1;
        const maxNoProgress = b.max_no_progress !== undefined ? Number(b.max_no_progress) : 2;
        if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 5) {
          return sendJson(res, 400, { ok: false, error: "invalid_max_attempts" });
        }
        if (!Number.isInteger(maxNoProgress) || maxNoProgress < 1 || maxNoProgress > 5) {
          return sendJson(res, 400, { ok: false, error: "invalid_max_no_progress" });
        }
        const verifyCfg = b.verify !== undefined && b.verify !== null ? validateVerifyConfig(b.verify) : null;
        if (maxAttempts > 1 && !verifyCfg) {
          return sendJson(res, 400, {
            ok: false,
            error: "verify_required_for_loop",
            message: "verify config is required when max_attempts > 1",
          });
        }
        if (slot.agentRunning) return sendJson(res, 409, { ok: false, error: "agent_busy" });
        const start = slot.transitionVm(MobileSandboxVmEvent.AgentStart);
        if (start.status === MobileSandboxVmTransitionStatus.Conflict) return sendJson(res, 409, { ok: false, error: "agent_busy" });
        if (start.status === MobileSandboxVmTransitionStatus.Rejected) return sendJson(res, 503, { ok: false, error: "vm_faulted" });
        slot.agentRunning = true;
        try {
          await slot.ensureAwake();
          const beforeSms = verifyCfg?.checkSms
            ? await readSmsInbox({ limit: verifyCfg.smsLimit, adbBin, serial: slot.adbSerial, execAdb }).catch(() => [])
            : null;
          let result;
          if (verifyCfg) {
            result = await runVerifiedLoop({
              goal: b.goal,
              maxAttempts,
              maxNoProgress,
              maxSteps: b.max_steps || 8,
              perception: b.perception || "hybrid",
              grpc: grpcClient,
              adbBin,
              adbSerial: slot.adbSerial,
              width: slot.width,
              height: slot.height,
              settleMs: b.settle_ms ?? 500,
              fetchImpl,
              execAdb,
              dumpHierarchy,
              ...(vlmUrl ? { vlmUrl } : {}),
              ...(vlmModel ? { vlmModel } : {}),
              verifyAttempt: ({ beforePng, afterPng }) => verifyAndroid(slot, {
                goal: b.goal,
                cfg: verifyCfg,
                beforePng,
                afterPng,
                beforeSms,
              }),
            });
          } else {
            result = await runVisionTask({
              goal: b.goal, maxSteps: b.max_steps || 8, perception: b.perception || "hybrid",
              grpc: grpcClient, adbBin, adbSerial: slot.adbSerial, width: slot.width, height: slot.height,
              settleMs: b.settle_ms ?? 500, fetchImpl, execAdb, dumpHierarchy,
              ...(vlmUrl ? { vlmUrl } : {}),
              ...(vlmModel ? { vlmModel } : {}),
            });
          }
          slot.lastTask = result;
          return sendJson(res, 200, result);
        } finally {
          slot.agentRunning = false;
          slot.transitionVm(MobileSandboxVmEvent.AgentFinish);
        }
      }
      if (method === "POST" && pathname === "/verify") {
        const b = await readJsonBody(req);
        const cfg = validateVerifyConfig(b);
        await slot.ensureAwake();
        const verified = await verifyAndroid(slot, { goal: b.goal, cfg });
        return sendJson(res, 200, { ok: true, phone_id: slot.id, ...verified });
      }
      return sendJson(res, 404, { ok: false, error: "not_found" });
    } catch (err) {
      const status = Number(err?.status) || 500;
      return sendJson(res, status, { ok: false, error: err?.code || "sandbox_error", message: String(err?.message || err) });
    }
  });

  const close = () => {
    if (idleTimer) clearInterval(idleTimer);
    for (const s of slots.values()) { s.broadcaster.stop(); s.grpcClient.close(); }
    return new Promise((r) => {
      server.close(r);
      server.closeAllConnections?.();
    });
  };
  return { server, slots, close };
}
