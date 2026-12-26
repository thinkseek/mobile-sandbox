// Zero-dependency Node 22 ESM HTTP/2 gRPC + minimal protobuf client for Android Emulator
// (`EmulatorController` + `SnapshotService`).
//
// Captures frames and injects multi-touch/keys directly over HTTP/2 gRPC (bypasses ADB screencap).

import http2 from "node:http2";
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const EC = "/android.emulation.control.EmulatorController";
const SS = "/android.emulation.control.SnapshotService";

export const VM_STATE_NAMES = Object.freeze({
  0: "UNKNOWN", 1: "RUNNING", 2: "RESTORE_VM", 3: "PAUSED", 4: "SAVE_VM",
  5: "SHUTDOWN", 7: "TERMINATE", 9: "RESET", 10: "INTERNAL_ERROR", 11: "RESTART", 12: "START", 13: "STOP",
});

const KEY_ALIASES = {
  back: "GoBack", goback: "GoBack", home: "GoHome", gohome: "GoHome",
  appswitch: "AppSwitch", recents: "AppSwitch", overview: "AppSwitch",
  enter: "Enter", return: "Enter", backspace: "Backspace", delete: "Backspace", power: "Power",
};

const envPick = (...keys) => {
  for (const k of keys) {
    const v = process.env[k];
    if (v !== undefined && String(v).trim() !== "") return String(v).trim();
  }
  return "";
};

export const mapKeyName = (raw) => {
  const s = String(raw || "").trim();
  return s ? KEY_ALIASES[s.toLowerCase()] || s : "";
};

export const clampCoord = (val, max) => {
  const n = Number(val);
  return Number.isFinite(n) ? Math.max(0, Math.min(Math.round(max), Math.round(n))) : 0;
};

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- Minimal Protobuf Wire Codec ----------

export function encodeVarint(value) {
  let n = BigInt.asUintN(64, BigInt(Math.trunc(Number(value) || 0)));
  const out = [];
  while (n > 0x7fn) { out.push(Number((n & 0x7fn) | 0x80n)); n >>= 7n; }
  out.push(Number(n));
  return Buffer.from(out);
}

export function decodeVarint(buf, offset = 0) {
  let result = 0n, shift = 0n, pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: Number(result), bigint: result, offset: pos };
    shift += 7n;
    if (shift > 63n) throw new Error("protobuf varint overflow");
  }
  throw new Error("truncated protobuf varint");
}

export function encodeFieldVarint(fieldNum, value, emitZero = false) {
  const num = Math.trunc(Number(value) || 0);
  if (num === 0 && !emitZero) return Buffer.alloc(0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(num)]);
}

export function encodeFieldBytes(fieldNum, bytes) {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes || "");
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(buf.length), buf]);
}

export function encodeFieldString(fieldNum, str) {
  return str === undefined || str === null || str === ""
    ? Buffer.alloc(0)
    : encodeFieldBytes(fieldNum, Buffer.from(String(str), "utf8"));
}

export function parseProtoFields(buf) {
  const fields = [];
  let offset = 0;
  while (offset < buf.length) {
    const tag = decodeVarint(buf, offset);
    offset = tag.offset;
    const field = tag.value >>> 3, wireType = tag.value & 0x7;
    if (wireType === 0) {
      const v = decodeVarint(buf, offset);
      offset = v.offset;
      fields.push({ field, wireType, value: v.value, bigint: v.bigint });
    } else if (wireType === 1 || wireType === 5) {
      const size = wireType === 1 ? 8 : 4;
      if (offset + size > buf.length) throw new Error("truncated fixed protobuf field");
      fields.push({ field, wireType, value: buf.subarray(offset, offset + size) });
      offset += size;
    } else if (wireType === 2) {
      const len = decodeVarint(buf, offset);
      offset = len.offset;
      if (offset + len.value > buf.length) throw new Error("truncated length-delimited field");
      fields.push({ field, wireType, value: buf.subarray(offset, offset + len.value) });
      offset += len.value;
    } else {
      throw new Error(`unsupported protobuf wire type ${wireType}`);
    }
  }
  return fields;
}

// ---------- gRPC 5-Byte Length-Prefixed Framing & Message Codecs ----------

export function frameGrpcMessage(payload) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.alloc(0);
  const frame = Buffer.allocUnsafe(5 + body.length);
  frame[0] = 0;
  frame.writeUInt32BE(body.length, 1);
  body.copy(frame, 5);
  return frame;
}

export class GrpcFrameDecoder {
  constructor() { this.buf = Buffer.alloc(0); }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
    const messages = [];
    while (this.buf.length >= 5) {
      if (this.buf[0] !== 0) throw new Error(`unsupported compressed gRPC frame (${this.buf[0]})`);
      const len = this.buf.readUInt32BE(1);
      if (this.buf.length < 5 + len) break;
      messages.push(Buffer.from(this.buf.subarray(5, 5 + len)));
      this.buf = this.buf.subarray(5 + len);
    }
    return messages;
  }
}

export const encodeImageFormat = ({ format = 0, width = 540, height = 960 } = {}) =>
  Buffer.concat([encodeFieldVarint(1, format), encodeFieldVarint(3, width), encodeFieldVarint(4, height)]);

export function decodeImageResponse(buf) {
  let image = Buffer.alloc(0), seq = 0;
  for (const f of parseProtoFields(buf)) {
    if (f.field === 4 && f.wireType === 2) image = Buffer.from(f.value);
    else if (f.field === 5 && f.wireType === 0) seq = f.value;
  }
  return { image, seq };
}

export function encodeTouchEvent(touches, display = 0) {
  const parts = touches.map((t) => encodeFieldBytes(1, Buffer.concat([
    encodeFieldVarint(1, t.x ?? 0), encodeFieldVarint(2, t.y ?? 0),
    encodeFieldVarint(3, t.identifier ?? 0), encodeFieldVarint(4, t.pressure ?? 0),
  ])));
  if (display) parts.push(encodeFieldVarint(2, display));
  return Buffer.concat(parts);
}

export const encodeKeyboardEvent = ({ eventType = 2, key, text } = {}) =>
  text !== undefined && text !== null && String(text).length > 0
    ? Buffer.concat([encodeFieldVarint(2, eventType), encodeFieldString(5, String(text))])
    : Buffer.concat([encodeFieldVarint(2, eventType), encodeFieldString(4, mapKeyName(key))]);

export function decodeSnapshotPackage(buf) {
  let snapshot_id = "", success = false, err = "";
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 2) snapshot_id = f.value.toString("utf8");
    else if (f.field === 3 && f.wireType === 0) success = f.value !== 0;
    else if (f.field === 4 && f.wireType === 2) err = f.value.toString("utf8");
  }
  return { snapshot_id, success, err };
}

export function decodeSnapshotList(buf) {
  const out = [];
  for (const f of parseProtoFields(buf)) {
    if (f.field !== 1 || f.wireType !== 2) continue;
    let id = "", status = 0, size = 0;
    for (const sf of parseProtoFields(f.value)) {
      if (sf.field === 1 && sf.wireType === 2) id = sf.value.toString("utf8");
      else if (sf.field === 3 && sf.wireType === 0) status = sf.value;
      else if (sf.field === 4 && sf.wireType === 0) size = sf.value;
    }
    if (id) out.push({ id, status: status === 2 ? "loaded" : status === 1 ? "incompatible" : "compatible", size_bytes: size });
  }
  return out;
}

// ---------- ADB Helpers ----------

export function findAdbBin() {
  for (const c of [
    envPick("MOBILE_SANDBOX_ADB_BIN", "PA_ADB_BIN"),
    "/data01/android-dev/sdk/platform-tools/adb",
    process.env.ANDROID_HOME && path.join(process.env.ANDROID_HOME, "platform-tools/adb"),
    process.env.ANDROID_SDK_ROOT && path.join(process.env.ANDROID_SDK_ROOT, "platform-tools/adb"),
  ].filter(Boolean)) {
    try { if (fs.existsSync(c)) return c; } catch {}
  }
  return "adb";
}

export async function runAdb(args, { adbBin = findAdbBin(), serial = "", timeoutMs = 6000 } = {}) {
  const full = serial ? ["-s", serial, ...args] : [...args];
  const { stdout, stderr } = await execFileAsync(adbBin, full, { timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 });
  return { stdout: String(stdout || ""), stderr: String(stderr || "") };
}

// ---------- Auto-Reconnecting HTTP/2 gRPC Client ----------

export class EmulatorGrpcClient {
  constructor({
    grpcUrl = envPick("MOBILE_SANDBOX_GRPC_URL", "PA_PHONE_GRPC_URL") || "http://127.0.0.1:8554",
    width = Number(envPick("MOBILE_SANDBOX_WIDTH", "PA_PHONE_WIDTH") || 540),
    height = Number(envPick("MOBILE_SANDBOX_HEIGHT", "PA_PHONE_HEIGHT") || 960),
    touchWidth = null,
    touchHeight = null,
    adbBin = findAdbBin(),
    adbSerial = envPick("MOBILE_SANDBOX_ADB_SERIAL", "PA_PHONE_ADB_SERIAL"),
    resolveAdbSerial = null,
    token = envPick("MOBILE_SANDBOX_GRPC_TOKEN", "PA_PHONE_GRPC_TOKEN"),
  } = {}) {
    Object.assign(this, {
      grpcUrl, width, height,
      touchWidth: Number(touchWidth) || width,
      touchHeight: Number(touchHeight) || height,
      adbBin, adbSerial, resolveAdbSerial, token, session: null,
    });
  }

  _resetSession() {
    const prev = this.session;
    this.session = null;
    if (prev && !prev.destroyed) try { prev.destroy(); } catch {}
  }

  _getSession() {
    if (this.session && !this.session.closed && !this.session.destroyed) return this.session;
    const c = http2.connect(this.grpcUrl);
    for (const ev of ["error", "close", "goaway"]) c.on(ev, () => { if (this.session === c) this.session = null; });
    return (this.session = c);
  }

  _headers(methodPath) {
    const h = { ":method": "POST", ":path": methodPath, "content-type": "application/grpc", te: "trailers" };
    if (this.token) h.authorization = `Bearer ${this.token}`;
    return h;
  }

  _unaryOnce(methodPath, payloadBuf, timeoutMs) {
    const session = this._getSession();
    return new Promise((resolve, reject) => {
      let settled = false, grpcStatus = null, grpcMsg = "";
      const done = (err, val) => { if (!settled) { settled = true; clearTimeout(timer); err ? reject(err) : resolve(val); } };
      const req = session.request(this._headers(methodPath));
      const decoder = new GrpcFrameDecoder(), messages = [];
      const timer = setTimeout(() => { try { req.close(http2.constants.NGHTTP2_CANCEL); } catch {} done(new Error(`gRPC timeout: ${methodPath}`)); }, timeoutMs);
      const readStatus = (hdr) => {
        if (hdr["grpc-status"] !== undefined) grpcStatus = Number(hdr["grpc-status"]);
        if (hdr["grpc-message"]) grpcMsg = decodeURIComponent(String(hdr["grpc-message"]));
      };
      req.on("response", readStatus);
      req.on("trailers", readStatus);
      req.on("data", (chunk) => { try { messages.push(...decoder.push(chunk)); } catch (e) { done(e); } });
      req.on("error", (e) => done(e));
      req.on("end", () => grpcStatus !== null && grpcStatus !== 0
        ? done(new Error(`gRPC status ${grpcStatus}${grpcMsg ? `: ${grpcMsg}` : ""}`))
        : done(null, messages[0] || Buffer.alloc(0)));
      req.end(frameGrpcMessage(payloadBuf));
    });
  }

  async unary(methodPath, payloadBuf = Buffer.alloc(0), timeoutMs = 8000) {
    try { return await this._unaryOnce(methodPath, payloadBuf, timeoutMs); } catch (err) {
      const retryable = /HTTP2|ECONNRESET|EPIPE|GOAWAY|SESSION/i.test(`${err?.code || ""} ${err?.message || ""}`);
      this._resetSession();
      if (!retryable) throw err;
      return this._unaryOnce(methodPath, payloadBuf, timeoutMs);
    }
  }

  async getScreenshot({ width = this.width, height = this.height, format = 0 } = {}) {
    const { image } = decodeImageResponse(await this.unary(`${EC}/getScreenshot`, encodeImageFormat({ format, width, height }), 8000));
    if (!image.length) throw new Error("empty screenshot frame from emulator");
    return image;
  }

  async *streamScreenshot({ width = this.width, height = this.height, format = 0, signal } = {}) {
    const req = this._getSession().request(this._headers(`${EC}/streamScreenshot`));
    const decoder = new GrpcFrameDecoder(), queue = [];
    let ended = false, streamErr = null, wake = null;
    const notify = () => { if (wake) { const w = wake; wake = null; w(); } };
    const onAbort = () => { ended = true; try { req.close(http2.constants.NGHTTP2_CANCEL); } catch {} notify(); };
    if (signal) { if (signal.aborted) { onAbort(); return; } signal.addEventListener("abort", onAbort, { once: true }); }
    req.on("data", (chunk) => {
      try {
        for (const msg of decoder.push(chunk)) {
          const { image } = decodeImageResponse(msg);
          if (image.length) { if (queue.length >= 2) queue.shift(); queue.push(image); notify(); }
        }
      } catch (e) { streamErr = e; ended = true; notify(); }
    });
    req.on("error", (e) => { streamErr = e; ended = true; this._resetSession(); notify(); });
    req.on("end", () => { ended = true; notify(); });
    req.on("close", () => { ended = true; notify(); });
    req.end(frameGrpcMessage(encodeImageFormat({ format, width, height })));
    try {
      while (true) {
        while (queue.length) yield queue.shift();
        if (ended) break;
        await new Promise((r) => { wake = r; });
      }
      if (streamErr && !signal?.aborted) throw streamErr;
    } finally {
      if (signal) signal.removeEventListener("abort", onAbort);
      try { req.close(http2.constants.NGHTTP2_CANCEL); } catch {}
    }
  }

  async sendTouch(touches, display = 0) {
    const tw = this.touchWidth || this.width;
    const th = this.touchHeight || this.height;
    const sx = this.width > 0 ? tw / this.width : 1;
    const sy = this.height > 0 ? th / this.height : 1;
    const clamped = touches.map((t) => ({
      x: clampCoord(Number(t.x) * sx, tw),
      y: clampCoord(Number(t.y) * sy, th),
      identifier: Math.max(0, Math.min(9, Math.trunc(Number(t.identifier) || 0))),
      pressure: Math.max(0, Math.min(1024, Math.trunc(Number(t.pressure) || 0))),
    }));
    await this.unary(`${EC}/sendTouch`, encodeTouchEvent(clamped, display), 5000);
  }

  touchDown(x, y, id = 0) { return this.sendTouch([{ x, y, identifier: id, pressure: 512 }]); }
  touchMove(x, y, id = 0) { return this.sendTouch([{ x, y, identifier: id, pressure: 512 }]); }
  touchUp(x, y, id = 0) { return this.sendTouch([{ x, y, identifier: id, pressure: 0 }]); }

  async tap(x, y) { await this.touchDown(x, y); await sleep(45); await this.touchUp(x, y); }

  async longPress(x, y, durationMs = 750) {
    const hold = Math.max(400, Math.min(2500, Math.trunc(Number(durationMs) || 750)));
    await this.touchDown(x, y);
    await sleep(hold);
    await this.touchUp(x, y);
  }

  async swipe(x1, y1, x2, y2, steps = 8) {
    const n = Math.max(2, Math.min(24, Math.trunc(Number(steps) || 8)));
    await this.touchDown(x1, y1);
    for (let i = 1; i <= n; i++) {
      await sleep(18);
      await this.touchMove(x1 + ((x2 - x1) * i) / n, y1 + ((y2 - y1) * i) / n);
    }
    // Brief hold at release point zeroes Android VelocityTracker so scrolling stops cleanly without fling coasting.
    await sleep(120);
    await this.touchUp(x2, y2);
  }

  async sendKey(opts = {}) { await this.unary(`${EC}/sendKey`, encodeKeyboardEvent(opts), 5000); }
  async setClipboard(text) { await this.unary(`${EC}/setClipboard`, encodeFieldString(1, String(text ?? "")), 5000); }
  async getClipboard() {
    const f = parseProtoFields(await this.unary(`${EC}/getClipboard`, Buffer.alloc(0), 5000)).find((x) => x.field === 1 && x.wireType === 2);
    return f ? f.value.toString("utf8") : "";
  }

  async typeText(text, { adbSerial } = {}) {
    const str = String(text ?? "");
    if (!str) return;
    const isShortAscii = /^[\x20-\x7e]+$/.test(str) && str.length <= 24;
    let serial = adbSerial || this.adbSerial || "";
    let lastErr = null;
    if (!serial && this.resolveAdbSerial) {
      try { serial = await this.resolveAdbSerial() || ""; } catch (err) { lastErr = err; }
    }
    // Prefer atomic clipboard paste when an ADB target is known: on Android 14 emulators with
    // hw.keyboard=no or closed keyboard lid, EmulatorController/sendKey({ text }) silently drops
    // characters (and always drops `\n`/`\t`), whereas setClipboard + KEYCODE_PASTE (279) is
    // lossless across short ASCII, multiline notes, long paragraphs, and Unicode.
    if (!serial && isShortAscii) return this.sendKey({ text: str });
    let clipboardReady = false;
    try {
      await this.setClipboard(str);
      clipboardReady = true;
      await sleep(60);
    } catch (err) {
      lastErr = err;
    }
    if (clipboardReady) {
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          await runAdb(["shell", "input", "keyevent", "279"], { adbBin: this.adbBin, serial, timeoutMs: 20_000 });
          return;
        } catch (err) {
          lastErr = err;
          await sleep(220 * (attempt + 1));
        }
      }
      try { await this.sendKey({ key: "Paste" }); return; } catch (err) { lastErr = err; }
    }
    if (isShortAscii) {
      try { await this.sendKey({ text: str }); return; } catch (err) { lastErr = err; }
    }
    throw lastErr || new Error("typeText failed");
  }

  async getVmState() {
    const f = parseProtoFields(await this.unary(`${EC}/getVmState`, Buffer.alloc(0), 4000)).find((x) => x.field === 1 && x.wireType === 0);
    const code = f ? f.value : 0;
    return { code, state: VM_STATE_NAMES[code] || "UNKNOWN" };
  }

  async setVmState(state) {
    const code = typeof state === "number" ? state : /^paus/i.test(String(state)) ? 3 : 1;
    await this.unary(`${EC}/setVmState`, encodeFieldVarint(1, code, true), 6000);
    return { code, state: VM_STATE_NAMES[code] || "UNKNOWN" };
  }

  async saveSnapshot(name) { return decodeSnapshotPackage(await this.unary(`${SS}/SaveSnapshot`, encodeFieldString(1, name), 25000)); }
  async loadSnapshot(name) { return decodeSnapshotPackage(await this.unary(`${SS}/LoadSnapshot`, encodeFieldString(1, name), 25000)); }
  async listSnapshots() { return decodeSnapshotList(await this.unary(`${SS}/ListSnapshots`, encodeFieldVarint(1, 0), 8000)); }
  close() { this._resetSession(); }
}
