// Persistent multiplexed ADB shell session over bidirectional `adb -s <serial> shell -T`.
// Eliminates per-command adb subprocess spawn + handshake overhead on hot RL paths
// (dumpsys, settings, logcat, getprop, content query, input).

import { spawn as nodeSpawn } from "node:child_process";
import crypto from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import { findAdbBin } from "./grpc_client.mjs";

const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;

function createProcessStoppedError(code, message) {
  return Object.assign(new Error(message), { code });
}

export function waitForProcClose(proc, timeoutMs) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      try { proc.off("close", finish); } catch {}
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    proc.once("close", finish);
  });
}

export function forceKillProc(proc) {
  if (!proc) return;
  try { proc.stdin?.destroy?.(); } catch {}
  try { proc.stdout?.destroy?.(); } catch {}
  try { proc.stderr?.destroy?.(); } catch {}
  try { proc.kill("SIGKILL"); } catch {}
}

/**
 * Shared lifecycle base for long-lived bidirectional `adb -s <serial> shell -T` processes
 * (reused by `PersistentAdbShell` and `UiHierarchyDaemon`).
 */
export class PersistentAdbProcess {
  constructor({
    spawnImpl = nodeSpawn,
    idleTimeoutMs = 30_000,
    stopErrorCode = "adb_process_stopped",
    stopErrorMessage = "persistent adb process stopped",
    quitCommand = "exit\n",
    closeGraceMs = 250,
  } = {}) {
    this._spawnImpl = spawnImpl;
    this._idleTimeoutMs = Math.max(0, Number(idleTimeoutMs) || 0);
    this._stopErrorCode = stopErrorCode;
    this._stopErrorMessage = stopErrorMessage;
    this._quitCommand = quitCommand;
    this._closeGraceMs = closeGraceMs;
    this._proc = null;
    this._activeSerial = "";
    this._idleTimer = null;
    this._pendingCount = 0;
    this._generation = 0;
    this._chain = Promise.resolve();
    this._stopPromise = Promise.resolve();
    this._terminating = new WeakMap();
  }

  get serial() { return this._activeSerial; }
  get running() { return Boolean(this._proc && this._proc.exitCode === null && this._proc.signalCode === null); }

  _stoppedError(message = this._stopErrorMessage) {
    return createProcessStoppedError(this._stopErrorCode, message);
  }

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

  _onDetach(_reason) {}
  _onStop() {}

  _terminateProc(proc, reason) {
    if (!proc) return Promise.resolve();
    const existing = this._terminating.get(proc);
    if (existing) return existing;
    const p = (async () => {
      try {
        if (proc.stdin && !proc.stdin.destroyed && !proc.stdin.writableEnded && !proc.stdin.writableFinished) {
          proc.stdin.write(this._quitCommand);
          proc.stdin.end();
        }
      } catch {}
      await waitForProcClose(proc, this._closeGraceMs);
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
    this._proc = null;
    this._activeSerial = "";
    this._clearIdleTimer();
    this._onDetach(reason || this._stoppedError());
    return { proc };
  }

  _enqueue(fn) {
    const callGen = this._generation;
    this._pendingCount += 1;
    this._clearIdleTimer();
    const run = async () => {
      try {
        return await fn(callGen);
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
    this._onStop();
    const reason = this._stoppedError();
    const old = this._detachActive(reason);
    const prev = this._stopPromise;
    const p = prev.then(
      () => this._terminateProc(old.proc, reason),
      () => this._terminateProc(old.proc, reason),
    );
    this._stopPromise = p.catch(() => {});
    return p;
  }
}

export class PersistentAdbShell extends PersistentAdbProcess {
  constructor({
    adbBin = findAdbBin(),
    serial = "",
    spawnImpl = nodeSpawn,
    idleTimeoutMs = 30_000,
    defaultTimeoutMs = 6_000,
    requireSerial = false,
  } = {}) {
    super({
      spawnImpl,
      idleTimeoutMs,
      stopErrorCode: "adb_shell_stopped",
      stopErrorMessage: "persistent adb shell stopped",
      quitCommand: "exit\n",
      closeGraceMs: 250,
    });
    this._adbBin = adbBin;
    this._serial = String(serial || "").trim();
    this._defaultTimeoutMs = Math.max(200, Number(defaultTimeoutMs) || 6_000);
    this._requireSerial = Boolean(requireSerial);
    this._buf = "";
    this._pending = null;
  }

  get serial() { return this._activeSerial || this._serial; }

  _rejectPending(err) {
    const p = this._pending;
    this._pending = null;
    if (!p) return;
    if (p.timer) clearTimeout(p.timer);
    p.reject(err);
  }

  _onDetach(reason) {
    this._buf = "";
    this._rejectPending(reason);
  }

  _terminateProc(proc, reason) {
    if (this._pending && (!this._proc || this._proc === proc)) {
      this._rejectPending(reason || this._stoppedError());
    }
    return super._terminateProc(proc, reason);
  }

  _tryFulfill() {
    const p = this._pending;
    if (!p) return;
    const markerIdx = this._buf.indexOf(p.marker);
    if (markerIdx >= 0) {
      const lineEnd = this._buf.indexOf("\n", markerIdx);
      if (lineEnd < 0) return;
      const stdout = this._buf.slice(0, markerIdx).replace(/\r\n/g, "\n");
      const metaLine = this._buf.slice(markerIdx + p.marker.length, lineEnd).trim();
      this._buf = this._buf.slice(lineEnd + 1);
      this._pending = null;
      if (p.timer) clearTimeout(p.timer);
      const exitCode = Number.parseInt(metaLine, 10);
      p.resolve({ stdout, exitCode: Number.isFinite(exitCode) ? exitCode : 0 });
    } else if (this._buf.length > MAX_OUTPUT_BYTES) {
      const err = new Error(`persistent adb shell output exceeded ${MAX_OUTPUT_BYTES} bytes`);
      this._buf = "";
      const old = this._detachActive(err);
      this._terminateProc(old.proc, err).catch(() => {});
    }
  }

  async _ensureStarted(gen, targetSerial) {
    await this._stopPromise;
    if (gen !== this._generation) throw this._stoppedError();
    if (this._proc && this._activeSerial === targetSerial) return;
    if (this._proc && this._activeSerial !== targetSerial) {
      const old = this._detachActive(this._stoppedError("adb shell serial changed"));
      await this._terminateProc(old.proc);
    }
    if (gen !== this._generation) throw this._stoppedError();
    if (this._requireSerial && !targetSerial) {
      throw Object.assign(new Error("persistent adb shell requires non-empty serial"), { status: 503, code: "adb_serial_unavailable" });
    }
    const args = targetSerial ? ["-s", targetSerial, "shell", "-T"] : ["shell", "-T"];
    const proc = this._spawnImpl(this._adbBin, args, { stdio: ["pipe", "pipe", "pipe"] });
    proc.stdin?.on?.("error", (err) => {
      if (this._proc === proc) {
        const reason = err || new Error("persistent adb shell stdin error");
        this._detachActive(reason);
        this._terminateProc(proc, reason).catch(() => {});
      }
    });
    proc.stderr?.on?.("error", () => {});
    proc.stderr?.resume?.();
    const decoder = new StringDecoder("utf8");
    let decoderFlushed = false;
    proc.stdout?.on?.("data", (chunk) => {
      if (this._proc !== proc) return;
      this._buf += Buffer.isBuffer(chunk) ? decoder.write(chunk) : String(chunk);
      this._tryFulfill();
    });
    const onEnd = () => {
      if (this._proc !== proc) return;
      if (!decoderFlushed) {
        decoderFlushed = true;
        const tail = decoder.end();
        if (tail) {
          this._buf += tail;
          this._tryFulfill();
        }
      }
      if (this._proc === proc) this._detachActive(new Error("persistent adb shell exited unexpectedly"));
    };
    proc.stdout?.on?.("end", onEnd);
    proc.stdout?.on?.("error", (err) => {
      if (this._proc === proc) this._detachActive(err || new Error("persistent adb shell stdout error"));
    });
    proc.once("close", onEnd);
    proc.once("error", (err) => {
      if (this._proc === proc) this._detachActive(err || new Error("persistent adb shell spawn error"));
    });
    if (gen !== this._generation) {
      forceKillProc(proc);
      await waitForProcClose(proc, 200);
      throw this._stoppedError();
    }
    this._proc = proc;
    this._activeSerial = targetSerial;
    this._buf = "";
  }

  exec(shellCmd, { serial = this._serial, timeoutMs = this._defaultTimeoutMs } = {}) {
    const cleanCmd = String(shellCmd ?? "");
    const cleanSerial = String(serial || this._serial || "").trim();
    if (!cleanCmd.trim()) return Promise.reject(new Error("shellCmd must be non-empty"));
    return this._enqueue(async (callGen) => {
      const startedAt = Date.now();
      if (callGen !== this._generation) throw this._stoppedError();
      await this._ensureStarted(callGen, cleanSerial);
      const proc = this._proc;
      if (callGen !== this._generation || !proc) throw this._stoppedError();
      if (!proc.stdin || proc.stdin.destroyed || proc.stdin.writableEnded || proc.stdin.writableFinished) {
        const err = new Error("persistent adb shell stdin closed");
        if (this._proc === proc) this._detachActive(err);
        await this._terminateProc(proc, err);
        throw err;
      }
      const nonce = crypto.randomBytes(8).toString("hex");
      const marker = `__MS_END_${nonce}__:`;
      const budget = Math.max(200, Number(timeoutMs) || this._defaultTimeoutMs);
      const result = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          const err = new Error(`persistent adb shell timed out after ${budget}ms`);
          if (this._proc === proc) this._detachActive(err);
          this._terminateProc(proc, err).catch(() => {});
          reject(err);
        }, budget);
        timer.unref?.();
        this._pending = { marker, resolve, reject, timer };
        try {
          // Run inside a subshell so `exit`, `cd`, or `set -e` never kills or pollutes the persistent shell.
          const script = `( ${cleanCmd}\n); __ms_rc=$?; printf '\\n${marker}%s\\n' "$__ms_rc"\n`;
          proc.stdin.write(script);
        } catch (writeErr) {
          if (this._proc === proc) this._detachActive(writeErr);
          else this._rejectPending(writeErr);
          this._terminateProc(proc, writeErr).catch(() => {});
        }
      });
      if (callGen !== this._generation) throw this._stoppedError();
      return {
        stdout: result.stdout.replace(/\n$/, ""),
        stderr: "",
        exitCode: result.exitCode,
        latency_ms: Date.now() - startedAt,
      };
    });
  }
}
