// Unified Android Sandbox Driver.
// Detects host capabilities (KVM vs MTTCG, Binder/Redroid, Docker), manages SMS OTP injection/inbox,
// device persona settings (locale, timezone, GPS), and ABI/ARM-translation diagnostics.

import fs from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { findAdbBin, runAdb } from "./grpc_client.mjs";

const execFileAsync = promisify(execFile);
const PHONE_NUM_RE = /^\+?[0-9]{3,20}$/;
const LOCALE_RE = /^[a-z]{2,3}(?:[-_][A-Z]{2})?$/;
const TZ_RE = /^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)*$/;

async function which(cmd) {
  try {
    const { stdout } = await execFileAsync("which", [cmd], { timeout: 2000 });
    return stdout.trim() || null;
  } catch { return null; }
}

export async function probeAndroidHost() {
  const kvmReadable = (() => { try { fs.accessSync("/dev/kvm", fs.constants.R_OK | fs.constants.W_OK); return true; } catch { return false; } })();
  const hasBinder = fs.existsSync("/dev/binder") || fs.existsSync("/dev/binderfs");
  const hasAshmem = fs.existsSync("/dev/ashmem");
  const [dockerBin, adbBin] = await Promise.all([which("docker"), which(findAdbBin())]);
  const recommendedBackend = dockerBin && kvmReadable
    ? "docker-kvm"
    : kvmReadable
      ? "kvm-host"
      : dockerBin && hasBinder
        ? "redroid"
        : "kvm-host-tcg";
  return {
    os: process.platform,
    arch: process.arch,
    kvm: kvmReadable,
    binder: hasBinder,
    ashmem: hasAshmem,
    docker: Boolean(dockerBin),
    adb: adbBin || null,
    recommended_backend: recommendedBackend,
  };
}

export async function probeDeviceCapabilities({ adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const getProp = async (name) => {
    try { return (await execAdb(["shell", "getprop", name], { adbBin, serial, timeoutMs: 4000 })).stdout.trim(); }
    catch { return ""; }
  };
  const [release, sdk, abilist, bridge, model] = await Promise.all([
    getProp("ro.build.version.release"),
    getProp("ro.build.version.sdk"),
    getProp("ro.product.cpu.abilist"),
    getProp("ro.dalvik.vm.native.bridge"),
    getProp("ro.product.model"),
  ]);
  return {
    release,
    sdk: Number(sdk) || 0,
    model,
    abilist: abilist ? abilist.split(",").map((s) => s.trim()).filter(Boolean) : [],
    native_bridge: bridge || "none",
    arm64_capable: /\barm64-v8a\b/.test(abilist) || (bridge && bridge !== "0" && bridge !== "none"),
  };
}

/**
 * Injects a simulated SMS (e.g. OTP verification flow for authorized test apps)
 * using Android Emulator's console command `adb emu sms send`.
 */
export async function injectSms({ sender, message, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const cleanSender = String(sender || "").trim();
  const cleanMsg = String(message || "").trim();
  if (!PHONE_NUM_RE.test(cleanSender)) throw new Error("invalid sender phone number");
  if (!cleanMsg || cleanMsg.length > 500 || /[\r\n]/.test(cleanMsg)) throw new Error("invalid SMS message");
  await execAdb(["emu", "sms", "send", cleanSender, cleanMsg], { adbBin, serial, timeoutMs: 6000 });
  return { ok: true, sender: cleanSender, length: cleanMsg.length };
}

/**
 * Reads recent SMS inbox entries via Android ContentProvider so test harnesses
 * can verify OTP extraction without external carrier gateways.
 */
export async function readSmsInbox({ limit = 10, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const max = Math.max(1, Math.min(50, Math.trunc(Number(limit) || 10)));
  const { stdout } = await execAdb(
    ["shell", "content", "query", "--uri", "content://sms/inbox", "--projection", "address:body:date", "--sort", "'date DESC'"],
    { adbBin, serial, timeoutMs: 6000 },
  );
  if (/\[ERROR\]|Unsupported argument/i.test(String(stdout || ""))) {
    throw new Error(`SMS inbox query failed: ${String(stdout).trim().slice(0, 160)}`);
  }
  const rows = [];
  for (const line of String(stdout || "").split(/\r?\n/)) {
    if (!line.startsWith("Row:")) continue;
    const addr = line.match(/address=([^,]*),/)?.[1] || "";
    const date = Number(line.match(/date=(\d+)\s*$/)?.[1] || 0);
    const bodyMatch = line.match(/body=(.*),\s*date=\d+\s*$/);
    const body = bodyMatch ? bodyMatch[1] : "";
    rows.push({ address: addr, body, date_ms: date });
    if (rows.length >= max) break;
  }
  return rows;
}

/**
 * Applies realistic device persona attributes (timezone, locale, GPS fix).
 */
export async function applyPersona({ timezone = "", locale = "", lat = null, lon = null, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const applied = {};
  if (timezone) {
    if (!TZ_RE.test(timezone)) throw new Error("invalid timezone");
    await execAdb(["shell", "setprop", "persist.sys.timezone", timezone], { adbBin, serial, timeoutMs: 5000 });
    applied.timezone = timezone;
  }
  if (locale) {
    if (!LOCALE_RE.test(locale)) throw new Error("invalid locale");
    await execAdb(["shell", "setprop", "persist.sys.locale", locale.replace("_", "-")], { adbBin, serial, timeoutMs: 5000 });
    applied.locale = locale.replace("_", "-");
  }
  if (lat !== null && lon !== null) {
    const la = Number(lat), lo = Number(lon);
    if (!Number.isFinite(la) || la < -90 || la > 90 || !Number.isFinite(lo) || lo < -180 || lo > 180) {
      throw new Error("invalid GPS coordinates");
    }
    await execAdb(["emu", "geo", "fix", String(lo), String(la)], { adbBin, serial, timeoutMs: 5000 });
    applied.gps = { lat: la, lon: lo };
  }
  return { ok: true, applied };
}
