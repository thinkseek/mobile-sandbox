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
  // Under software emulation (TCG) the device is heavily loaded and eight
  // parallel `getprop <name>` calls can each exceed a short timeout, producing
  // false negatives. Pull the whole property dump in one round trip and parse it.
  const probeTimeoutMs = Math.max(2000, Number(process.env.MOBILE_SANDBOX_PROBE_TIMEOUT_MS) || 10000);
  const props = Object.create(null);
  const parsePropDump = (stdout) => {
    for (const line of String(stdout || "").split(/\r?\n/)) {
      const m = /^\[(.*?)\]: \[(.*)\]$/.exec(line.trim());
      if (m && !(m[1] in props)) props[m[1]] = m[2];
    }
  };
  try {
    const { stdout } = await execAdb(["shell", "getprop"], { adbBin, serial, timeoutMs: probeTimeoutMs });
    parsePropDump(stdout);
  } catch { /* fall through to per-property lookups */ }
  if (Object.keys(props).length === 0) {
    try {
      const { stdout } = await execAdb(["shell", "getprop"], { adbBin, serial, timeoutMs: probeTimeoutMs });
      parsePropDump(stdout);
    } catch { /* per-property fallback below */ }
  }
  const bulkLoaded = Object.keys(props).length > 0;
  const getProp = async (name) => {
    if (bulkLoaded) return String(props[name] ?? "").trim();
    try { return (await execAdb(["shell", "getprop", name], { adbBin, serial, timeoutMs: probeTimeoutMs })).stdout.trim(); }
    catch { return ""; }
  };
  const [release, sdk, abilist, abilist64, bridge, bridgeExec, ndkVersion, model, buildType] = await Promise.all([
    getProp("ro.build.version.release"),
    getProp("ro.build.version.sdk"),
    getProp("ro.product.cpu.abilist"),
    getProp("ro.product.cpu.abilist64"),
    getProp("ro.dalvik.vm.native.bridge"),
    getProp("ro.enable.native.bridge.exec"),
    getProp("ro.ndk_translation.version"),
    getProp("ro.product.model"),
    getProp("ro.build.type"),
  ]);
  let pkgText = "";
  try {
    const res = await execAdb(["shell", "pm", "list", "packages"], { adbBin, serial, timeoutMs: Math.min(probeTimeoutMs, 5000) });
    pkgText = String(res?.stdout || "");
  } catch { /* best effort for unit mocks and heavily loaded TCG boots */ }
  const pkgs = new Set();
  for (const line of pkgText.split(/\r?\n/)) {
    const m = /^package:([a-zA-Z0-9._]+)/.exec(line.trim());
    if (m) pkgs.add(m[1]);
  }
  const hasGms = pkgs.has("com.google.android.gms");
  const hasGsf = pkgs.has("com.google.android.gsf");
  const hasPlayStore = pkgs.has("com.android.vending");
  const gmsReady = hasGms && hasGsf;
  const playStoreReady = gmsReady && hasPlayStore;
  const parseAbiList = (raw) => String(raw || "").split(",").map((s) => s.trim()).filter(Boolean);
  const abis = parseAbiList(abilist);
  const abis64 = parseAbiList(abilist64);
  // "0"/"none"/empty all mean no bridge; preserve the raw value for compatibility (e.g. "0").
  const bridgeRaw = bridge.trim();
  const bridgeName = bridgeRaw && bridgeRaw.toLowerCase() !== "0" && bridgeRaw.toLowerCase() !== "none"
    ? bridgeRaw : "";
  const bridgeExecDisabled = bridgeExec.trim() === "0";
  const nativeBridgeActive = Boolean(bridgeName) && !bridgeExecDisabled;
  const arm64Listed = abis.includes("arm64-v8a") || abis64.includes("arm64-v8a");
  return {
    release,
    sdk: Number(sdk) || 0,
    model,
    build_type: buildType,
    abilist: abis,
    abilist64: abis64,
    // Legacy field: raw bridge prop, "none" only when the property is unset.
    native_bridge: bridgeRaw || "none",
    native_bridge_active: nativeBridgeActive,
    native_bridge_exec_enabled: bridgeExec.trim() === "" ? null : !bridgeExecDisabled,
    ndk_translation_version: ndkVersion || "",
    arm64_v8a_listed: arm64Listed,
    // An arm64 ABI entry is authoritative for package matching; an active bridge
    // alone (e.g. arm32-only translation) still counts as a translated runtime.
    arm64_capable: arm64Listed || nativeBridgeActive,
    has_gms: hasGms,
    has_gsf: hasGsf,
    has_play_store: hasPlayStore,
    gms_ready: gmsReady,
    play_store_ready: playStoreReady,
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
export async function readSmsInbox({ limit = 10, adbBin = findAdbBin(), serial = "", execAdb = runAdb, timeoutMs = 15_000 } = {}) {
  const max = Math.max(1, Math.min(50, Math.trunc(Number(limit) || 10)));
  const { stdout } = await execAdb(
    ["shell", "content", "query", "--uri", "content://sms/inbox", "--projection", "address:body:date", "--sort", "'date DESC'"],
    { adbBin, serial, timeoutMs },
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
 * Falls back to `su 0 setprop` when unrooted adbd shell lacks persist.sys.* write permission.
 */
export async function applyPersona({ timezone = "", locale = "", lat = null, lon = null, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const trySetProp = async (prop, val) => {
    try {
      await execAdb(["shell", "setprop", prop, val], { adbBin, serial, timeoutMs: 5000 });
      return true;
    } catch {
      try {
        await execAdb(["shell", "su", "0", "setprop", prop, val], { adbBin, serial, timeoutMs: 5000 });
        return true;
      } catch {
        return false;
      }
    }
  };
  const applied = {};
  const warnings = [];
  if (timezone) {
    if (!TZ_RE.test(timezone)) throw new Error("invalid timezone");
    // Disable carrier NITZ auto_time_zone so simulated SMS/network events do not revert the persona timezone.
    await execAdb(["shell", "settings", "put", "global", "auto_time_zone", "0"], { adbBin, serial, timeoutMs: 5000 }).catch(() => {});
    if (await trySetProp("persist.sys.timezone", timezone)) {
      applied.timezone = timezone;
    } else {
      // Unrooted Google Play Store (`user`) builds reject persist.sys.* writes; fall back to AlarmManager binder call.
      try {
        await execAdb(["shell", "service", "call", "alarm", "3", "s16", timezone], { adbBin, serial, timeoutMs: 5000 });
        applied.timezone = timezone;
      } catch {
        warnings.push(`timezone_not_applied:${timezone}`);
      }
    }
  }
  if (locale) {
    if (!LOCALE_RE.test(locale)) throw new Error("invalid locale");
    const norm = locale.replace("_", "-");
    if (await trySetProp("persist.sys.locale", norm)) {
      applied.locale = norm;
    } else {
      warnings.push(`locale_requires_root:${norm}`);
    }
  }
  if (lat !== null && lon !== null) {
    const la = Number(lat), lo = Number(lon);
    if (!Number.isFinite(la) || la < -90 || la > 90 || !Number.isFinite(lo) || lo < -180 || lo > 180) {
      throw new Error("invalid GPS coordinates");
    }
    await execAdb(["emu", "geo", "fix", String(lo), String(la)], { adbBin, serial, timeoutMs: 5000 });
    applied.gps = { lat: la, lon: lo };
  }
  return warnings.length ? { ok: true, applied, warnings } : { ok: true, applied };
}
