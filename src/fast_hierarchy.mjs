// Persistent per-slot Android UIAutomator hierarchy daemon over bidirectional `adb shell -T`.
// Avoids cold-spawning ART `app_process` + `waitForIdle(1000, 10000)` on every perception step,
// cutting Android 15 KVM dump latency from ~2.1-2.6s to ~20-40ms while keeping real element_id nodes.

import { spawn as nodeSpawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { forceKillProc, waitForProcClose } from "./adb_shell.mjs";
import { extractAllUiText } from "./hybrid_perception.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DAEMON_JAR_PATH = path.resolve(__dirname, "..", "android", "ms-ui-daemon.jar");
export const FAST_HIERARCHY_ENV = "MOBILE_SANDBOX_FAST_HIERARCHY";
export const LEGACY_FAST_HIERARCHY_ENV = "PA_PHONE_FAST_HIERARCHY";
const MAX_XML_BYTES = 4 * 1024 * 1024;
const MAX_LINE_BYTES = 65_536;
const DISABLED_VALUES = new Set(["0", "false", "off", "no"]);

export function fastHierarchyEnabled() {
  const raw = String(process.env[FAST_HIERARCHY_ENV] ?? process.env[LEGACY_FAST_HIERARCHY_ENV] ?? "").trim().toLowerCase();
  if (!raw) return true;
  return !DISABLED_VALUES.has(raw);
}

function createStoppedError(message = "ui hierarchy daemon stopped") {
  return Object.assign(new Error(message), { code: "daemon_stopped" });
}

function createStreamReader(stdout) {
  let buf = Buffer.alloc(0);
  let closed = false;
  let closeErr = null;
  let pending = null;

  const clearPending = () => {
    const p = pending;
    pending = null;
    if (p?.timer) clearTimeout(p.timer);
    return p;
  };

  const tryFulfill = () => {
    if (!pending) return;
    if (pending.mode === "line") {
      const idx = buf.indexOf(0x0a);
      if (idx > MAX_LINE_BYTES || (idx < 0 && buf.length > MAX_LINE_BYTES)) {
        const err = new Error(`ui hierarchy daemon line exceeded ${MAX_LINE_BYTES} bytes`);
        closeErr = err;
        closed = true;
        buf = Buffer.alloc(0);
        const p = clearPending();
        p.reject(err);
        return;
      }
      if (idx >= 0) {
        const line = buf.subarray(0, idx).toString("utf8").replace(/\r$/, "");
        buf = buf.subarray(idx + 1);
        const p = clearPending();
        p.resolve(line);
        return;
      }
    } else if (pending.mode === "exact") {
      if (buf.length >= pending.count) {
        const chunk = buf.subarray(0, pending.count);
        buf = buf.subarray(pending.count);
        const p = clearPending();
        p.resolve(chunk);
        return;
      }
    }
    if (closed) {
      const p = clearPending();
      p.reject(closeErr || new Error("ui hierarchy daemon stdout closed"));
    }
  };

  const onData = (chunk) => {
    if (closed) return;
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (!b.length) return;
    buf = buf.length ? Buffer.concat([buf, b]) : b;
    if (buf.length > MAX_XML_BYTES + 1024 && !pending) {
      const err = new Error("ui hierarchy daemon output buffer exceeded limit");
      closeErr = err;
      closed = true;
      buf = Buffer.alloc(0);
    }
    tryFulfill();
  };

  const onEnd = () => { closed = true; tryFulfill(); };
  const onError = (err) => { closeErr = err || new Error("ui hierarchy daemon stdout error"); closed = true; tryFulfill(); };

  stdout.on("data", onData);
  stdout.on("end", onEnd);
  stdout.on("close", onEnd);
  stdout.on("error", onError);

  const waitFor = (mode, count, timeoutMs) => new Promise((resolve, reject) => {
    if (pending) {
      reject(new Error("concurrent reader operation on ui hierarchy daemon"));
      return;
    }
    const timer = timeoutMs > 0
      ? setTimeout(() => {
          const p = clearPending();
          p?.reject(new Error(`ui hierarchy daemon timed out after ${timeoutMs}ms`));
        }, timeoutMs)
      : null;
    timer?.unref?.();
    pending = { mode, count, resolve, reject, timer };
    tryFulfill();
  });

  return {
    readLine: (timeoutMs) => waitFor("line", 0, timeoutMs),
    readExact: (count, timeoutMs) => waitFor("exact", count, timeoutMs),
    cancel: (err) => {
      closeErr = err || createStoppedError();
      closed = true;
      const p = clearPending();
      p?.reject(closeErr);
      try {
        stdout.off("data", onData);
        stdout.off("end", onEnd);
        stdout.off("close", onEnd);
        stdout.off("error", onError);
      } catch {}
    },
  };
}

export class UiHierarchyDaemon {
  constructor({
    jarPath = DEFAULT_DAEMON_JAR_PATH,
    spawnImpl = nodeSpawn,
    skipJarSync = false,
    idleTimeoutMs = 20_000,
    startupTimeoutMs = 4_000,
    dumpTimeoutMs = 2_500,
  } = {}) {
    this._jarPath = jarPath;
    this._spawnImpl = spawnImpl;
    this._skipJarSync = Boolean(skipJarSync);
    this._idleTimeoutMs = Math.max(0, Number(idleTimeoutMs) || 0);
    this._startupTimeoutMs = Math.max(200, Number(startupTimeoutMs) || 4_000);
    this._dumpTimeoutMs = Math.max(200, Number(dumpTimeoutMs) || 2_500);
    this._remoteJar = "";
    this._pushedSerial = "";
    this._proc = null;
    this._serial = "";
    this._reader = null;
    this._idleTimer = null;
    this._pendingCount = 0;
    this._generation = 0;
    this._chain = Promise.resolve();
    this._stopPromise = Promise.resolve();
    this._terminating = new WeakMap();
  }

  get serial() { return this._serial; }

  _clearIdleTimer() {
    if (this._idleTimer) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
  }

  _armIdleTimer() {
    this._clearIdleTimer();
    if (this._idleTimeoutMs <= 0 || !this._proc || this._pendingCount > 0) return;
    this._idleTimer = setTimeout(() => {
      if (this._pendingCount > 0) return;
      this.stop().catch(() => {});
    }, this._idleTimeoutMs);
    this._idleTimer.unref?.();
  }

  _resolveRemoteJar() {
    if (this._remoteJar) return this._remoteJar;
    if (fs.existsSync(this._jarPath)) {
      const digest = crypto.createHash("sha256").update(fs.readFileSync(this._jarPath)).digest("hex").slice(0, 12);
      this._remoteJar = `/data/local/tmp/ms-ui-daemon-${digest}.jar`;
      return this._remoteJar;
    }
    if (this._skipJarSync) {
      this._remoteJar = "/data/local/tmp/ms-ui-daemon-injected.jar";
      return this._remoteJar;
    }
    throw new Error(`ui hierarchy daemon jar not found: ${this._jarPath}`);
  }

  _terminateProc(proc, reader, reason) {
    reader?.cancel?.(reason || createStoppedError());
    if (!proc) return Promise.resolve();
    const existing = this._terminating.get(proc);
    if (existing) return existing;
    const p = (async () => {
      try {
        if (proc.stdin && !proc.stdin.destroyed && !proc.stdin.writableEnded && !proc.stdin.writableFinished) {
          proc.stdin.write("QUIT\n");
          proc.stdin.end();
        }
      } catch {}
      await waitForProcClose(proc, 350);
      if (proc.exitCode === null && proc.signalCode === null) {
        forceKillProc(proc);
        await waitForProcClose(proc, 250);
      }
    })();
    this._terminating.set(proc, p);
    return p;
  }

  _detachActive(reason) {
    const proc = this._proc;
    const reader = this._reader;
    this._proc = null;
    this._serial = "";
    this._reader = null;
    this._clearIdleTimer();
    if (reader) reader.cancel(reason || createStoppedError());
    return { proc, reader };
  }

  async _ensureStarted(gen, { adbBin, serial, execAdb, verifySerial = null }) {
    await this._stopPromise;
    if (gen !== this._generation) throw createStoppedError();
    if (this._proc && this._serial === serial) return;
    if (this._proc && this._serial !== serial) {
      const old = this._detachActive(createStoppedError("ui hierarchy daemon serial changed"));
      this._pushedSerial = "";
      await this._terminateProc(old.proc, null);
    }
    if (gen !== this._generation) throw createStoppedError();
    const remoteJar = this._resolveRemoteJar();
    let targetSerial = serial;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (!this._skipJarSync && this._pushedSerial !== targetSerial) {
        let exists = false;
        try {
          await execAdb(["shell", "test", "-s", remoteJar], { adbBin, serial: targetSerial, timeoutMs: 2500 });
          exists = true;
        } catch (err) {
          if (err?.code === "adb_serial_unavailable") throw err;
          exists = false;
        }
        if (gen !== this._generation) throw createStoppedError();
        if (!exists) {
          await execAdb(["push", this._jarPath, remoteJar], { adbBin, serial: targetSerial, timeoutMs: 5000 });
          if (gen !== this._generation) throw createStoppedError();
        }
        this._pushedSerial = targetSerial;
      }
      if (gen !== this._generation) throw createStoppedError();
      if (!verifySerial) break;
      const verified = String(await verifySerial() || "").trim();
      if (gen !== this._generation) throw createStoppedError();
      if (!verified) {
        throw Object.assign(new Error("device adb serial unavailable for requested slot"), { status: 503, code: "adb_serial_unavailable" });
      }
      if (verified === targetSerial) break;
      targetSerial = verified;
      if (attempt === 1) {
        throw Object.assign(new Error("device adb serial unavailable for requested slot"), { status: 503, code: "adb_serial_unavailable" });
      }
    }
    if (gen !== this._generation) throw createStoppedError();
    const cmd = `ANDROID_DATA=/data/local/tmp CLASSPATH=/system/framework/uiautomator.jar:${remoteJar} exec app_process /system/bin MsUiDaemon`;
    const proc = this._spawnImpl(adbBin, ["-s", targetSerial, "shell", "-T", cmd], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    proc.stdin?.on?.("error", (err) => {
      if (this._proc === proc) {
        this._pushedSerial = "";
        const reason = err || new Error("ui hierarchy daemon stdin error");
        this._detachActive(reason);
        this._terminateProc(proc, null, reason).catch(() => {});
      }
    });
    proc.stderr?.on?.("error", () => {});
    const reader = createStreamReader(proc.stdout);
    proc.stderr?.resume?.();
    const onUnexpectedEnd = () => {
      if (this._proc === proc) {
        this._pushedSerial = "";
        this._detachActive(new Error("ui hierarchy daemon exited unexpectedly"));
      }
    };
    proc.once("close", onUnexpectedEnd);
    proc.once("error", (err) => {
      if (this._proc === proc) {
        this._pushedSerial = "";
        this._detachActive(err || new Error("ui hierarchy daemon process error"));
      } else {
        reader.cancel(err || new Error("ui hierarchy daemon spawn error"));
      }
    });
    if (gen !== this._generation) {
      reader.cancel(createStoppedError());
      forceKillProc(proc);
      await waitForProcClose(proc, 250);
      throw createStoppedError();
    }
    this._proc = proc;
    this._serial = targetSerial;
    this._reader = reader;
    let ready = "";
    try {
      ready = await reader.readLine(this._startupTimeoutMs);
    } catch (err) {
      if (this._proc === proc) this._detachActive(err);
      else reader.cancel(err);
      forceKillProc(proc);
      await waitForProcClose(proc, 250);
      throw err;
    }
    if (gen !== this._generation) {
      if (this._proc === proc) this._detachActive(createStoppedError());
      else reader.cancel(createStoppedError());
      forceKillProc(proc);
      await waitForProcClose(proc, 250);
      throw createStoppedError();
    }
    if (ready !== "READY") {
      const err = new Error(`ui hierarchy daemon unexpected handshake: ${String(ready || "").slice(0, 120)}`);
      if (this._proc === proc) this._detachActive(err);
      else reader.cancel(err);
      forceKillProc(proc);
      await waitForProcClose(proc, 250);
      throw err;
    }
  }

  dump({ adbBin, serial, execAdb, verifySerial = null, timeoutMs = this._dumpTimeoutMs } = {}) {
    const cleanSerial = String(serial || "").trim();
    if (!cleanSerial) return Promise.reject(new Error("ui hierarchy daemon requires non-empty serial"));
    const callGen = this._generation;
    this._pendingCount += 1;
    this._clearIdleTimer();
    const run = async () => {
      try {
        const startedAt = Date.now();
        this._clearIdleTimer();
        if (callGen !== this._generation) throw createStoppedError();
        await this._ensureStarted(callGen, { adbBin, serial: cleanSerial, execAdb, verifySerial });
        if (callGen !== this._generation || !this._proc || !this._reader) throw createStoppedError();
        if (verifySerial) {
          const verified = String(await verifySerial() || "").trim();
          if (callGen !== this._generation) throw createStoppedError();
          if (!verified) {
            const old = this._detachActive(createStoppedError("ui hierarchy daemon serial unavailable"));
            await this._terminateProc(old.proc, null);
            throw Object.assign(new Error("device adb serial unavailable for requested slot"), { status: 503, code: "adb_serial_unavailable" });
          }
          if (verified !== this._serial) {
            await this._ensureStarted(callGen, { adbBin, serial: verified, execAdb, verifySerial });
            if (callGen !== this._generation || !this._proc || !this._reader) throw createStoppedError();
          }
        }
        const proc = this._proc;
        const reader = this._reader;
        const budget = Math.max(200, Number(timeoutMs) || this._dumpTimeoutMs);
        const deadline = Date.now() + budget;
        const remainingMs = () => {
          const r = deadline - Date.now();
          if (r <= 0) throw new Error(`ui hierarchy daemon timed out after ${budget}ms`);
          return r;
        };
        let hdr = "";
        let xmlBuf = null;
        try {
          if (!proc.stdin || proc.stdin.destroyed || proc.stdin.writableEnded || proc.stdin.writableFinished) {
            throw new Error("ui hierarchy daemon stdin closed");
          }
          proc.stdin.write("DUMP\n");
          hdr = await reader.readLine(remainingMs());
          if (callGen !== this._generation) throw createStoppedError();
          if (hdr.startsWith("ERR ")) throw new Error(`ui hierarchy daemon error: ${hdr.slice(4).slice(0, 120)}`);
          const m = /^OK (\d+)$/.exec(hdr);
          if (!m) throw new Error(`ui hierarchy daemon malformed header: ${hdr.slice(0, 120)}`);
          const byteLen = Number(m[1]);
          if (!Number.isInteger(byteLen) || byteLen < 1 || byteLen > MAX_XML_BYTES) {
            throw new Error(`ui hierarchy daemon invalid byte length: ${byteLen}`);
          }
          xmlBuf = await reader.readExact(byteLen, remainingMs());
          await reader.readLine(Math.min(remainingMs(), 1000));
        } catch (err) {
          if (this._proc === proc) this._detachActive(err);
          await this._terminateProc(proc, null, err);
          throw err;
        }
        if (callGen !== this._generation) throw createStoppedError();
        const xml = xmlBuf.toString("utf8");
        if (!xml.includes("<hierarchy") && !xml.includes("<?xml")) {
          const err = new Error("ui hierarchy daemon returned non-xml payload");
          if (this._proc === proc) this._detachActive(err);
          await this._terminateProc(proc, null, err);
          throw err;
        }
        return {
          xml,
          method: "daemon",
          latency_ms: Date.now() - startedAt,
          attempts: [{ method: "daemon", timeout_ms: budget, ok: true, bytes: xmlBuf.length, error: "" }],
        };
      } finally {
        this._pendingCount = Math.max(0, this._pendingCount - 1);
        if (this._pendingCount === 0 && this._proc && callGen === this._generation) this._armIdleTimer();
      }
    };
    const next = this._chain.then(run, run);
    this._chain = next.catch(() => {});
    return next;
  }

  stop() {
    this._generation += 1;
    this._pushedSerial = "";
    const reason = createStoppedError();
    const old = this._detachActive(reason);
    const prev = this._stopPromise;
    const p = prev.then(
      () => this._terminateProc(old.proc, null, reason),
      () => this._terminateProc(old.proc, null, reason),
    );
    this._stopPromise = p.catch(() => {});
    return p;
  }
}

function isIncompleteHierarchyXml(xml) {
  const raw = String(xml || "");
  if (!raw) return true;
  return extractAllUiText(raw).truncated;
}

export async function dumpFastOrFallback({
  daemon,
  adbBin,
  serial,
  execAdb,
  verifySerial = null,
  timeoutMs = 2_500,
  requireComplete = false,
  skipDaemon = false,
  fallback,
}) {
  const startedAt = Date.now();
  let daemonErr = null;
  if (skipDaemon) {
    daemonErr = new Error("skipping truncated ui hierarchy daemon");
  } else {
    try {
      const res = await daemon.dump({ adbBin, serial, execAdb, verifySerial, timeoutMs });
      if (res?.xml) {
        if (!(requireComplete && isIncompleteHierarchyXml(res.xml))) return res;
        daemonErr = new Error("incomplete xml from ui hierarchy daemon");
      } else {
        daemonErr = new Error("empty xml from ui hierarchy daemon");
      }
    } catch (err) {
      if (err?.code === "adb_serial_unavailable") {
        await daemon.stop();
        throw err;
      }
      daemonErr = err;
    }
  }
  await daemon.stop();
  if (execAdb && serial && daemonErr?.code !== "daemon_stopped") {
    try {
      await execAdb(["shell", "pkill", "-f", "[M]sUiDaemon"], { adbBin, serial, timeoutMs: 2000 });
    } catch (pkillErr) {
      if (pkillErr?.code === "adb_serial_unavailable") throw pkillErr;
    }
  }
  const fb = await fallback();
  const failedAttempt = {
    method: "daemon",
    timeout_ms: timeoutMs,
    ok: false,
    bytes: 0,
    error: String(daemonErr?.message || daemonErr || "daemon failed").slice(0, 200),
    elapsed_ms: Date.now() - startedAt,
  };
  if (typeof fb === "string") {
    return { xml: fb, usedFallback: true, attempts: [failedAttempt] };
  }
  if (fb && typeof fb === "object" && !Array.isArray(fb)) {
    return {
      ...fb,
      usedFallback: true,
      ...(Array.isArray(fb.attempts) ? { attempts: [failedAttempt, ...fb.attempts] } : {}),
    };
  }
  return fb;
}

export function createFastHierarchyDumper({
  daemon,
  adbBin,
  serial,
  execAdb,
  verifySerial = null,
  timeoutMs = 2_500,
  fallback,
}) {
  return async (dOpts = {}) => {
    const targetSerial = String(dOpts?.serial || serial || "").trim();
    const targetAdbBin = dOpts?.adbBin || adbBin;
    const targetExecAdb = dOpts?.execAdb || execAdb;
    const targetTimeout = dOpts?.timeoutMs || timeoutMs;
    const runFallback = () => fallback(dOpts);
    if (daemon && fastHierarchyEnabled() && targetSerial) {
      return dumpFastOrFallback({
        daemon,
        adbBin: targetAdbBin,
        serial: targetSerial,
        execAdb: targetExecAdb,
        verifySerial,
        timeoutMs: targetTimeout,
        requireComplete: Boolean(dOpts?.requireComplete),
        skipDaemon: Boolean(dOpts?.skipDaemon),
        fallback: runFallback,
      });
    }
    const fb = await runFallback();
    if (typeof fb === "string") return { xml: fb, usedFallback: true };
    if (fb && typeof fb === "object" && !Array.isArray(fb)) return { ...fb, usedFallback: true };
    return fb;
  };
}
