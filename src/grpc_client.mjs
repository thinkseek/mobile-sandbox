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
  volumeup: "AudioVolumeUp", volumedown: "AudioVolumeDown", mute: "AudioVolumeMute",
  tab: "Tab", escape: "Escape", esc: "Escape", space: " ",
  up: "ArrowUp", down: "ArrowDown", left: "ArrowLeft", right: "ArrowRight",
};

export const BATTERY_CHARGER = Object.freeze({ NONE: 0, AC: 1, USB: 2, WIRELESS: 3 });
export const BATTERY_CHARGER_NAMES = Object.freeze(["NONE", "AC", "USB", "WIRELESS"]);
export const BATTERY_HEALTH = Object.freeze({ GOOD: 0, FAILED: 1, DEAD: 2, OVERVOLTAGE: 3, OVERHEATED: 4 });
export const BATTERY_HEALTH_NAMES = Object.freeze(["GOOD", "FAILED", "DEAD", "OVERVOLTAGE", "OVERHEATED"]);
export const BATTERY_STATUS = Object.freeze({ UNKNOWN: 0, CHARGING: 1, DISCHARGING: 2, NOT_CHARGING: 3, FULL: 4 });
export const BATTERY_STATUS_NAMES = Object.freeze(["UNKNOWN", "CHARGING", "DISCHARGING", "NOT_CHARGING", "FULL"]);
export const PHONE_OPS = Object.freeze({
  init: 0, InitCall: 0, accept: 1, AcceptCall: 1, reject: 2, RejectCallExplicit: 2,
  busy: 3, RejectCallBusy: 3, disconnect: 4, DisconnectCall: 4, hold: 5, PlaceCallOnHold: 5,
  unhold: 6, TakeCallOffHold: 6,
});
export const PHONE_RESPONSE_NAMES = Object.freeze(["OK", "BadOperation", "BadNumber", "InvalidAction", "ActionFailed", "RadioOff"]);
export const HYPERVISOR_NAMES = Object.freeze(["UNKNOWN", "NONE", "KVM", "HAXM", "HVF", "WHPX", "AEHD"]);
export const SENSOR_TYPES = Object.freeze({
  ACCELERATION: 0, GYROSCOPE: 1, MAGNETIC_FIELD: 2, ORIENTATION: 3, TEMPERATURE: 4,
  PROXIMITY: 5, LIGHT: 6, PRESSURE: 7, HUMIDITY: 8, MAGNETIC_FIELD_UNCALIBRATED: 9,
  GYROSCOPE_UNCALIBRATED: 10, HEART_RATE: 14, RGBC_LIGHT: 15, ACCELERATION_UNCALIBRATED: 17, HEADING: 18,
});
export const PHYSICAL_TYPES = Object.freeze({
  POSITION: 0, ROTATION: 1, MAGNETIC_FIELD: 2, TEMPERATURE: 3, PROXIMITY: 4,
  LIGHT: 5, PRESSURE: 6, HUMIDITY: 7, VELOCITY: 8, AMBIENT_MOTION: 9,
  HINGE_ANGLE0: 10, HINGE_ANGLE1: 11, HINGE_ANGLE2: 12, ROLLABLE0: 13, ROLLABLE1: 14,
  ROLLABLE2: 15, POSTURE: 16, HEART_RATE: 17, RGBC_LIGHT: 18, WRIST_TILT: 19,
});
export const BRIGHTNESS_TARGETS = Object.freeze({ LCD: 0, KEYBOARD: 1, BUTTON: 2 });
export const DISPLAY_MODES = Object.freeze({ PHONE: 0, FOLDABLE: 1, TABLET: 2, DESKTOP: 3 });
export const DISPLAY_MODE_NAMES = Object.freeze(["PHONE", "FOLDABLE", "TABLET", "DESKTOP"]);
export const POSTURE_VALUES = Object.freeze({
  UNKNOWN: 0, POSTURE_UNKNOWN: 0, CLOSED: 1, POSTURE_CLOSED: 1,
  HALF_OPENED: 2, POSTURE_HALF_OPENED: 2, OPENED: 3, POSTURE_OPENED: 3,
  FLIPPED: 4, POSTURE_FLIPPED: 4, TENT: 5, POSTURE_TENT: 5,
});

function resolveEnum(map, val, fallback = 0) {
  if (typeof val === "number" && Number.isInteger(val)) return val;
  const s = String(val ?? "").trim();
  if (!s) return fallback;
  if (Object.hasOwn(map, s)) return map[s];
  const up = s.toUpperCase();
  if (Object.hasOwn(map, up)) return map[up];
  const num = Number(s);
  return Number.isInteger(num) ? num : fallback;
}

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

export function encodeFieldBool(fieldNum, value, emitFalse = false) {
  const v = Boolean(value);
  return !v && !emitFalse ? Buffer.alloc(0) : encodeFieldVarint(fieldNum, v ? 1 : 0, emitFalse);
}

export function encodeFieldFloat(fieldNum, value, emitZero = false) {
  const num = Number(value) || 0;
  if (num === 0 && !emitZero) return Buffer.alloc(0);
  const b = Buffer.allocUnsafe(4);
  b.writeFloatLE(num, 0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 5), b]);
}

export function encodeFieldDouble(fieldNum, value, emitZero = false) {
  const num = Number(value) || 0;
  if (num === 0 && !emitZero) return Buffer.alloc(0);
  const b = Buffer.allocUnsafe(8);
  b.writeDoubleLE(num, 0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 1), b]);
}

export function encodePackedFloats(fieldNum, values = []) {
  const arr = Array.isArray(values) ? values.map((v) => Number(v) || 0) : [];
  if (!arr.length) return Buffer.alloc(0);
  const payload = Buffer.allocUnsafe(arr.length * 4);
  for (let i = 0; i < arr.length; i++) payload.writeFloatLE(arr[i], i * 4);
  return encodeFieldBytes(fieldNum, payload);
}

export function decodeFloat(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 4 ? buf.readFloatLE(0) : 0;
}

export function decodeDouble(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 8 ? buf.readDoubleLE(0) : 0;
}

export function decodePackedFloats(buf) {
  const out = [];
  if (!Buffer.isBuffer(buf)) return out;
  for (let off = 0; off + 4 <= buf.length; off += 4) out.push(Number(buf.readFloatLE(off).toFixed(6)));
  return out;
}

export function decodeMapEntry(buf) {
  let key = "", value = "";
  for (const sf of parseProtoFields(buf)) {
    if (sf.field === 1 && sf.wireType === 2) key = sf.value.toString("utf8");
    else if (sf.field === 2 && sf.wireType === 2) value = sf.value.toString("utf8");
  }
  return [key, value];
}

export function decodeBatteryState(buf) {
  let hasBattery = false, isPresent = false, charger = 0, chargeLevel = 0, health = 0, status = 0;
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 0) hasBattery = f.value !== 0;
    else if (f.field === 2 && f.wireType === 0) isPresent = f.value !== 0;
    else if (f.field === 3 && f.wireType === 0) charger = f.value;
    else if (f.field === 4 && f.wireType === 0) chargeLevel = f.value;
    else if (f.field === 5 && f.wireType === 0) health = f.value;
    else if (f.field === 6 && f.wireType === 0) status = f.value;
  }
  return {
    has_battery: hasBattery,
    is_present: isPresent,
    charger: BATTERY_CHARGER_NAMES[charger] || String(charger),
    charger_code: charger,
    charge_level: chargeLevel,
    health: BATTERY_HEALTH_NAMES[health] || String(health),
    health_code: health,
    status: BATTERY_STATUS_NAMES[status] || String(status),
    status_code: status,
  };
}

export function decodeGpsState(buf) {
  let passiveUpdate = false, latitude = 0, longitude = 0, speed = 0, bearing = 0, altitude = 0, satellites = 0;
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 0) passiveUpdate = f.value !== 0;
    else if (f.field === 2 && f.wireType === 1) latitude = decodeDouble(f.value);
    else if (f.field === 3 && f.wireType === 1) longitude = decodeDouble(f.value);
    else if (f.field === 4 && f.wireType === 1) speed = decodeDouble(f.value);
    else if (f.field === 5 && f.wireType === 1) bearing = decodeDouble(f.value);
    else if (f.field === 6 && f.wireType === 1) altitude = decodeDouble(f.value);
    else if (f.field === 7 && f.wireType === 0) satellites = f.value;
  }
  return { passive_update: passiveUpdate, latitude, longitude, speed, bearing, altitude, satellites };
}

export function decodeParameterMessage(buf, { signedStatus = true } = {}) {
  let target = 0, status = 0, values = [];
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 0) target = f.value;
    else if (f.field === 2 && f.wireType === 0) {
      status = signedStatus && f.bigint >= 0x8000000000000000n ? Number(BigInt.asIntN(32, f.bigint)) : f.value;
    } else if (f.field === 3 && f.wireType === 2) {
      for (const sf of parseProtoFields(f.value)) {
        if (sf.field === 1 && sf.wireType === 2) values.push(...decodePackedFloats(sf.value));
        else if (sf.field === 1 && sf.wireType === 5) values.push(Number(decodeFloat(sf.value).toFixed(6)));
      }
    }
  }
  return { target, status, values };
}

export function decodeEmulatorStatus(buf) {
  let version = "", uptime = 0, booted = false, heartbeat = 0;
  let vmConfig = { hypervisor: "UNKNOWN", cpu_cores: 0, ram_bytes: 0 };
  const guestConfig = {};
  const platformConfig = {};
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 2) version = f.value.toString("utf8");
    else if (f.field === 2 && f.wireType === 0) uptime = f.value;
    else if (f.field === 3 && f.wireType === 0) booted = f.value !== 0;
    else if (f.field === 4 && f.wireType === 2) {
      let hv = 0, cores = 0, ram = 0;
      for (const sf of parseProtoFields(f.value)) {
        if (sf.field === 1 && sf.wireType === 0) hv = sf.value;
        else if (sf.field === 2 && sf.wireType === 0) cores = sf.value;
        else if (sf.field === 3 && sf.wireType === 0) ram = sf.value;
      }
      vmConfig = { hypervisor: HYPERVISOR_NAMES[hv] || String(hv), cpu_cores: cores, ram_bytes: ram };
    } else if (f.field === 6 && f.wireType === 0) heartbeat = f.value;
    else if (f.field === 7 && f.wireType === 2) {
      const [k, v] = decodeMapEntry(f.value);
      if (k) guestConfig[k] = v;
    } else if (f.field === 8 && f.wireType === 2) {
      const [k, v] = decodeMapEntry(f.value);
      if (k) platformConfig[k] = v;
    }
  }
  return { version, uptime_ms: uptime, booted, heartbeat, vm_config: vmConfig, guest_config: guestConfig, platform_config: platformConfig };
}

export function decodeDisplayConfigurations(buf) {
  const displays = [];
  let userConfigurable = 0, maxDisplays = 0;
  for (const f of parseProtoFields(buf)) {
    if (f.field === 1 && f.wireType === 2) {
      let width = 0, height = 0, dpi = 0, flags = 0, display = 0;
      for (const sf of parseProtoFields(f.value)) {
        if (sf.field === 1 && sf.wireType === 0) width = sf.value;
        else if (sf.field === 2 && sf.wireType === 0) height = sf.value;
        else if (sf.field === 3 && sf.wireType === 0) dpi = sf.value;
        else if (sf.field === 4 && sf.wireType === 0) flags = sf.value;
        else if (sf.field === 5 && sf.wireType === 0) display = sf.value;
      }
      displays.push({ display, width, height, dpi, flags });
    } else if (f.field === 2 && f.wireType === 0) userConfigurable = f.value;
    else if (f.field === 3 && f.wireType === 0) maxDisplays = f.value;
  }
  return { displays, user_configurable: userConfigurable, max_displays: maxDisplays };
}

export function decodePhoneResponse(buf) {
  const f = parseProtoFields(buf).find((x) => x.field === 1 && x.wireType === 0);
  const code = f ? f.value : 0;
  return { code, status: PHONE_RESPONSE_NAMES[code] || String(code), ok: code === 0 };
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

  async unary(methodPath, payloadBuf = Buffer.alloc(0), timeoutMs = 8000, { resetOnError = true } = {}) {
    try { return await this._unaryOnce(methodPath, payloadBuf, timeoutMs); } catch (err) {
      const retryable = /HTTP2|ECONNRESET|EPIPE|GOAWAY|SESSION/i.test(`${err?.code || ""} ${err?.message || ""}`);
      if (resetOnError || retryable) this._resetSession();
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

  async doubleTap(x, y, intervalMs = 80) {
    const gap = Math.max(20, Math.min(400, Math.trunc(Number(intervalMs) || 80)));
    await this.tap(x, y);
    await sleep(gap);
    await this.tap(x, y);
  }

  async longPress(x, y, durationMs = 750) {
    const hold = Math.max(400, Math.min(2500, Math.trunc(Number(durationMs) || 750)));
    await this.touchDown(x, y);
    await sleep(hold);
    await this.touchUp(x, y);
  }

  async drag(x1, y1, x2, y2, { holdMs = 300, steps = 12 } = {}) {
    const hold = Math.max(100, Math.min(2000, Math.trunc(Number(holdMs) || 300)));
    const n = Math.max(2, Math.min(30, Math.trunc(Number(steps) || 12)));
    await this.touchDown(x1, y1, 0);
    await sleep(hold);
    for (let i = 1; i <= n; i++) {
      await sleep(16);
      await this.touchMove(x1 + ((x2 - x1) * i) / n, y1 + ((y2 - y1) * i) / n, 0);
    }
    await sleep(80);
    await this.touchUp(x2, y2, 0);
  }

  async pinch(cx, cy, startDist, endDist, { steps = 10, angleRad = 0 } = {}) {
    const n = Math.max(2, Math.min(24, Math.trunc(Number(steps) || 10)));
    const sDist = Math.max(10, Number(startDist) || 120);
    const eDist = Math.max(10, Number(endDist) || 260);
    const cos = Math.cos(Number(angleRad) || 0);
    const sin = Math.sin(Number(angleRad) || 0);
    const pair = (dist, pressure) => {
      const half = dist / 2;
      return [
        { x: cx - half * cos, y: cy - half * sin, identifier: 0, pressure },
        { x: cx + half * cos, y: cy + half * sin, identifier: 1, pressure },
      ];
    };
    await this.sendTouch(pair(sDist, 512));
    for (let i = 1; i <= n; i++) {
      await sleep(16);
      const d = sDist + ((eDist - sDist) * i) / n;
      await this.sendTouch(pair(d, 512));
    }
    await sleep(40);
    await this.sendTouch(pair(eDist, 0));
  }

  async sendMouse({ x = 0, y = 0, buttons = 0, display = 0 } = {}) {
    const payload = Buffer.concat([
      encodeFieldVarint(1, clampCoord(x, this.width)),
      encodeFieldVarint(2, clampCoord(y, this.height)),
      encodeFieldVarint(3, Math.trunc(Number(buttons) || 0)),
      encodeFieldVarint(4, Math.trunc(Number(display) || 0)),
    ]);
    await this.unary(`${EC}/sendMouse`, payload, 5000);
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
  async deleteSnapshot(name) { return decodeSnapshotPackage(await this.unary(`${SS}/DeleteSnapshot`, encodeFieldString(1, name), 15000)); }
  async listSnapshots() { return decodeSnapshotList(await this.unary(`${SS}/ListSnapshots`, encodeFieldVarint(1, 0), 8000)); }

  async getStatus(timeoutMs = 5000, opts = {}) {
    return decodeEmulatorStatus(await this.unary(`${EC}/getStatus`, Buffer.alloc(0), timeoutMs, opts));
  }

  async getBattery() {
    return decodeBatteryState(await this.unary(`${EC}/getBattery`, Buffer.alloc(0), 4000));
  }

  async setBattery({ hasBattery = true, isPresent = true, charger = "AC", chargeLevel = 100, health = "GOOD", status = "CHARGING" } = {}) {
    const rawLvl = chargeLevel === undefined || chargeLevel === null || chargeLevel === "" ? 100 : Number(chargeLevel);
    if (!Number.isFinite(rawLvl)) throw new Error(`invalid battery chargeLevel: ${chargeLevel}`);
    const lvl = Math.max(0, Math.min(100, Math.trunc(rawLvl)));
    const payload = Buffer.concat([
      encodeFieldBool(1, hasBattery),
      encodeFieldBool(2, isPresent),
      encodeFieldVarint(3, resolveEnum(BATTERY_CHARGER, charger, 0)),
      encodeFieldVarint(4, lvl),
      encodeFieldVarint(5, resolveEnum(BATTERY_HEALTH, health, 0)),
      encodeFieldVarint(6, resolveEnum(BATTERY_STATUS, status, 0)),
    ]);
    await this.unary(`${EC}/setBattery`, payload, 4000);
    return { ok: true, has_battery: Boolean(hasBattery), is_present: Boolean(isPresent), charge_level: lvl, charger: String(charger), health: String(health), status: String(status) };
  }

  async getGps() {
    return decodeGpsState(await this.unary(`${EC}/getGps`, Buffer.alloc(0), 4000));
  }

  async setGps({ latitude, longitude, altitude = 0, speed = 0, bearing = 0, satellites = 4, passiveUpdate = true } = {}) {
    const la = Number(latitude), lo = Number(longitude);
    if (!Number.isFinite(la) || la < -90 || la > 90 || !Number.isFinite(lo) || lo < -180 || lo > 180) {
      throw new Error("invalid GPS coordinates");
    }
    const payload = Buffer.concat([
      encodeFieldBool(1, passiveUpdate),
      encodeFieldDouble(2, la, true),
      encodeFieldDouble(3, lo, true),
      encodeFieldDouble(4, Number(speed) || 0),
      encodeFieldDouble(5, Number(bearing) || 0),
      encodeFieldDouble(6, Number(altitude) || 0),
      encodeFieldVarint(7, Math.max(0, Math.trunc(Number(satellites) || 4))),
    ]);
    await this.unary(`${EC}/setGps`, payload, 4000);
    return { ok: true, latitude: la, longitude: lo, altitude: Number(altitude) || 0, speed: Number(speed) || 0, bearing: Number(bearing) || 0, satellites: Math.max(0, Math.trunc(Number(satellites) || 4)) };
  }

  async sendFingerprint({ touchId = 1, isTouching = true } = {}) {
    const tid = Math.max(1, Math.trunc(Number(touchId) || 1));
    const payload = Buffer.concat([encodeFieldBool(1, isTouching), encodeFieldVarint(2, tid)]);
    await this.unary(`${EC}/sendFingerprint`, payload, 4000);
    return { ok: true, touch_id: tid, is_touching: Boolean(isTouching) };
  }

  async touchFingerprint(touchId = 1, holdMs = 120) {
    await this.sendFingerprint({ touchId, isTouching: true });
    await sleep(Math.max(20, Math.min(2000, Math.trunc(Number(holdMs) || 120))));
    await this.sendFingerprint({ touchId, isTouching: false });
    return { ok: true, touch_id: Math.max(1, Math.trunc(Number(touchId) || 1)) };
  }

  async sendPhone({ operation, number = "" } = {}) {
    const op = resolveEnum(PHONE_OPS, operation, -1);
    if (op < 0 || op > 6) throw new Error(`invalid phone operation: ${operation}`);
    const payload = Buffer.concat([encodeFieldVarint(1, op, true), encodeFieldString(2, String(number || ""))]);
    return decodePhoneResponse(await this.unary(`${EC}/sendPhone`, payload, 5000));
  }

  async sendSmsGrpc({ srcAddress, text } = {}) {
    const payload = Buffer.concat([encodeFieldString(1, String(srcAddress || "")), encodeFieldString(2, String(text || ""))]);
    return decodePhoneResponse(await this.unary(`${EC}/sendSms`, payload, 5000));
  }

  async setPhoneNumber(number) {
    return decodePhoneResponse(await this.unary(`${EC}/setPhoneNumber`, encodeFieldString(1, String(number || "")), 5000));
  }

  async getSensor(target) {
    const t = resolveEnum(SENSOR_TYPES, target, -1);
    if (t < 0) throw new Error(`invalid sensor target: ${target}`);
    return decodeParameterMessage(await this.unary(`${EC}/getSensor`, encodeFieldVarint(1, t, true), 4000));
  }

  async setSensor(target, values = []) {
    const t = resolveEnum(SENSOR_TYPES, target, -1);
    if (t < 0) throw new Error(`invalid sensor target: ${target}`);
    const payload = Buffer.concat([encodeFieldVarint(1, t, true), encodeFieldBytes(3, encodePackedFloats(1, values))]);
    await this.unary(`${EC}/setSensor`, payload, 4000);
    return { ok: true, target: t, values: Array.isArray(values) ? values.map(Number) : [] };
  }

  async getPhysicalModel(target) {
    const t = resolveEnum(PHYSICAL_TYPES, target, -1);
    if (t < 0) throw new Error(`invalid physical model target: ${target}`);
    return decodeParameterMessage(await this.unary(`${EC}/getPhysicalModel`, encodeFieldVarint(1, t, true), 4000));
  }

  async setPhysicalModel(target, values = [], interpolation = 0) {
    const t = resolveEnum(PHYSICAL_TYPES, target, -1);
    if (t < 0) throw new Error(`invalid physical model target: ${target}`);
    const payload = Buffer.concat([
      encodeFieldVarint(1, t, true),
      encodeFieldBytes(3, encodePackedFloats(1, values)),
      encodeFieldVarint(4, Math.trunc(Number(interpolation) || 0)),
    ]);
    await this.unary(`${EC}/setPhysicalModel`, payload, 4000);
    return { ok: true, target: t, values: Array.isArray(values) ? values.map(Number) : [], interpolation: Math.trunc(Number(interpolation) || 0) };
  }

  async getBrightness(target = "LCD") {
    const t = resolveEnum(BRIGHTNESS_TARGETS, target, 0);
    const fields = parseProtoFields(await this.unary(`${EC}/getBrightness`, encodeFieldVarint(1, t, true), 4000));
    const val = fields.find((f) => f.field === 2 && f.wireType === 0)?.value ?? 0;
    return { target: t, value: val };
  }

  async setBrightness(target = "LCD", value = 128) {
    const t = resolveEnum(BRIGHTNESS_TARGETS, target, 0);
    const rawVal = value === undefined || value === null || value === "" ? 128 : Number(value);
    if (!Number.isFinite(rawVal)) throw new Error(`invalid brightness value: ${value}`);
    const v = Math.max(0, Math.min(255, Math.trunc(rawVal)));
    const payload = Buffer.concat([encodeFieldVarint(1, t, true), encodeFieldVarint(2, v, true)]);
    await this.unary(`${EC}/setBrightness`, payload, 4000);
    return { ok: true, target: t, value: v };
  }

  async getDisplayConfigurations() {
    return decodeDisplayConfigurations(await this.unary(`${EC}/getDisplayConfigurations`, Buffer.alloc(0), 4000));
  }

  async getDisplayMode() {
    const f = parseProtoFields(await this.unary(`${EC}/getDisplayMode`, Buffer.alloc(0), 4000)).find((x) => x.field === 1 && x.wireType === 0);
    const code = f ? f.value : 0;
    return { code, mode: DISPLAY_MODE_NAMES[code] || String(code) };
  }

  async setDisplayMode(mode) {
    const code = resolveEnum(DISPLAY_MODES, mode, -1);
    if (code < 0 || code > 3) throw new Error(`invalid display mode: ${mode}`);
    await this.unary(`${EC}/setDisplayMode`, encodeFieldVarint(1, code, true), 4000);
    return { ok: true, code, mode: DISPLAY_MODE_NAMES[code] };
  }

  async setPosture(posture) {
    const code = resolveEnum(POSTURE_VALUES, posture, -1);
    if (code < 0 || code > 5) throw new Error(`invalid posture value: ${posture}`);
    // Posture.value uses field tag 3 in emulator_controller.proto.
    await this.unary(`${EC}/setPosture`, encodeFieldVarint(3, code, true), 4000);
    return { ok: true, code, posture: String(posture) };
  }

  close() { this._resetSession(); }
}
