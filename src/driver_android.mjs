// Unified Android Sandbox Driver.
// Detects host capabilities (KVM vs MTTCG, Binder/Redroid, Docker), manages SMS OTP injection/inbox,
// device persona settings (locale, timezone, GPS), and ABI/ARM-translation diagnostics.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { findAdbBin, runAdb, sleep } from "./grpc_client.mjs";

const execFileAsync = promisify(execFile);
const PHONE_NUM_RE = /^\+?[0-9]{3,20}$/;
const LOCALE_RE = /^[a-z]{2,3}(?:[-_][A-Z]{2})?$/;
const TZ_RE = /^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)*$/;
const PKG_RE = /^[a-zA-Z0-9._]{1,128}$/;
const PERM_RE = /^[a-zA-Z0-9._]{3,128}$/;
const INTENT_ACTION_RE = /^[a-zA-Z0-9._]{3,128}$/;
const COMPONENT_RE = /^[a-zA-Z0-9._]{1,128}\/[a-zA-Z0-9._$]{1,128}$/;
const EXTRA_KEY_RE = /^[a-zA-Z0-9._-]{1,80}$/;
const SETTINGS_NS_RE = /^(system|secure|global)$/;
const SETTINGS_KEY_RE = /^[A-Za-z0-9._-]{1,80}$/;
const REMOTE_PATH_RE = /^\/(?:sdcard|data\/local\/tmp)\/[a-zA-Z0-9._/@ -]{1,240}$/;
const CONTENT_URI_RE = /^content:\/\/[a-zA-Z0-9._/-]+$/;
const CRASH_RE = /FATAL EXCEPTION|Fatal signal \d+|Build fingerprint:|\bANR in\b|\bam_crash\b|\bam_anr\b/i;
const ANR_RE = /\bANR in\b|\bam_anr\b/i;

export const posixSingleQuote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

export function isWithinDir(targetPath, rootPath) {
  const prefix = rootPath.endsWith(path.sep) ? rootPath : `${rootPath}${path.sep}`;
  return targetPath === rootPath || targetPath.startsWith(prefix);
}

export function validateRemotePath(raw) {
  const s = String(raw || "").trim();
  if (!s || s.includes("\0") || !REMOTE_PATH_RE.test(s)) return null;
  if (s.split("/").some((seg) => seg === "..")) return null;
  return s;
}

export function resolveJailedHostPath(raw, rootDir, { allowMissing = false } = {}) {
  const dirStr = typeof rootDir === "string" ? rootDir.trim() : "";
  if (!dirStr) {
    return { ok: false, status: 403, error: "files_path_forbidden", message: "files directory is not configured" };
  }
  const cleanRaw = String(raw || "").trim();
  if (!cleanRaw || cleanRaw.includes("\0")) {
    return { ok: false, status: 400, error: "invalid_file_path", message: "invalid host file path" };
  }
  const allowedRoot = path.resolve(dirStr);
  let rootReal;
  try {
    rootReal = fs.realpathSync(allowedRoot);
    if (!fs.statSync(rootReal).isDirectory()) {
      return { ok: false, status: 403, error: "files_path_forbidden", message: "files directory is not accessible" };
    }
  } catch {
    return { ok: false, status: 403, error: "files_path_forbidden", message: "files directory is not accessible" };
  }
  const candidate = path.isAbsolute(cleanRaw) ? path.resolve(cleanRaw) : path.resolve(rootReal, cleanRaw);
  if (candidate === rootReal || candidate === allowedRoot) {
    return { ok: false, status: 403, error: "files_path_forbidden", message: "path cannot be the configured root directory itself" };
  }
  if (!isWithinDir(candidate, rootReal) && !isWithinDir(candidate, allowedRoot)) {
    return { ok: false, status: 403, error: "files_path_forbidden", message: "path must stay inside configured directory" };
  }
  try {
    const resolved = fs.realpathSync(candidate);
    if (resolved === rootReal || !resolved.startsWith(`${rootReal}${path.sep}`)) {
      return { ok: false, status: 403, error: "files_path_forbidden", message: "symlink escapes configured directory" };
    }
    return { ok: true, path: resolved };
  } catch (err) {
    if (err?.code === "ENOENT") {
      try {
        const lst = fs.lstatSync(candidate);
        if (lst.isSymbolicLink()) {
          return { ok: false, status: 403, error: "files_path_forbidden", message: "dangling symlinks are forbidden inside configured directory" };
        }
      } catch {}
      let anc = path.dirname(candidate);
      while (anc && anc !== path.dirname(anc)) {
        try {
          const ancReal = fs.realpathSync(anc);
          if (!isWithinDir(ancReal, rootReal)) {
            return { ok: false, status: 403, error: "files_path_forbidden", message: "path escapes configured directory" };
          }
          break;
        } catch (ancErr) {
          if (ancErr?.code !== "ENOENT") return { ok: false, status: 403, error: "files_path_forbidden", message: "path not accessible" };
          try {
            if (fs.lstatSync(anc).isSymbolicLink()) {
              return { ok: false, status: 403, error: "files_path_forbidden", message: "dangling symlinks are forbidden inside configured directory" };
            }
          } catch {}
          anc = path.dirname(anc);
        }
      }
      if (allowMissing) return { ok: true, path: candidate };
      return { ok: false, status: 404, error: "file_not_found", message: "file does not exist inside configured directory" };
    }
    return { ok: false, status: 403, error: "files_path_forbidden", message: "path is not accessible" };
  }
}

export async function which(cmd) {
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
  for (let attempt = 0; attempt < 2 && Object.keys(props).length === 0; attempt += 1) {
    try {
      const { stdout } = await execAdb(["shell", "getprop"], { adbBin, serial, timeoutMs: probeTimeoutMs });
      parsePropDump(stdout);
    } catch { /* retry once, then fall through to per-property lookups */ }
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
export async function injectSms({ sender, message, grpc = null, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const cleanSender = String(sender || "").trim();
  const cleanMsg = String(message || "").trim();
  if (!PHONE_NUM_RE.test(cleanSender)) throw new Error("invalid sender phone number");
  if (!cleanMsg || cleanMsg.length > 500 || /[\r\n]/.test(cleanMsg)) throw new Error("invalid SMS message");
  if (grpc && typeof grpc.sendSmsGrpc === "function") {
    try {
      const r = await grpc.sendSmsGrpc({ srcAddress: cleanSender, text: cleanMsg });
      if (r?.ok) return { ok: true, sender: cleanSender, length: cleanMsg.length, transport: "grpc" };
    } catch { /* fall back to adb emu sms send */ }
  }
  await execAdb(["emu", "sms", "send", cleanSender, cleanMsg], { adbBin, serial, timeoutMs: 6000 });
  return { ok: true, sender: cleanSender, length: cleanMsg.length, transport: "adb" };
}

/**
 * Reads recent SMS inbox entries via Android ContentProvider so test harnesses
 * can verify OTP extraction without external carrier gateways.
 */
export async function readSmsInbox({ limit = 10, adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null, timeoutMs = 15_000 } = {}) {
  const max = Math.max(1, Math.min(50, Math.trunc(Number(limit) || 10)));
  const { stdout } = adbShell
    ? await adbShell.exec("content query --uri content://sms/inbox --projection address:body:date --sort 'date DESC'", { serial, timeoutMs })
    : await execAdb(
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
export async function applyPersona({ timezone = "", locale = "", lat = null, lon = null, grpc = null, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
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
    let viaGrpc = false;
    if (grpc && typeof grpc.setGps === "function") {
      try {
        await grpc.setGps({ latitude: la, longitude: lo });
        viaGrpc = true;
      } catch { /* fall back to adb emu geo fix */ }
    }
    if (!viaGrpc) {
      await execAdb(["emu", "geo", "fix", String(lo), String(la)], { adbBin, serial, timeoutMs: 5000 });
    }
    applied.gps = { lat: la, lon: lo, ...(viaGrpc ? { transport: "grpc" } : {}) };
  }
  return warnings.length ? { ok: true, applied, warnings } : { ok: true, applied };
}

export function parseResumedActivity(dumpsysOut) {
  const text = String(dumpsysOut || "");
  for (const re of [
    /topResumedActivity=ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)/,
    /mResumedActivity:\s*ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)/,
    /ResumedActivity:\s*ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)/,
    /^\s*ACTIVITY\s+([A-Za-z0-9._]+\/[A-Za-z0-9._$]+)/m,
  ]) {
    const m = text.match(re);
    if (m) return m[1];
  }
  return "";
}

export async function waitForAdbReady({ adbBin = findAdbBin(), serial = "", timeoutMs = 15_000, pollMs = 80, execAdb = runAdb } = {}) {
  const t0 = Date.now();
  const deadline = t0 + Math.max(500, Number(timeoutMs) || 15_000);
  let gap = Math.max(40, Math.min(2000, Number(pollMs) || 80));
  const maxGap = Math.max(gap, 250);
  let reconnected = false;
  let attempts = 0;
  while (Date.now() < deadline) {
    attempts += 1;
    try {
      await execAdb(["shell", "true"], { adbBin, serial, timeoutMs: 2500 });
      return { ok: true, attempts, reconnected, elapsed_ms: Date.now() - t0 };
    } catch {
      if (!reconnected && attempts >= 2) {
        reconnected = true;
        if (serial) {
          await execAdb(["reconnect"], { adbBin, serial, timeoutMs: 3000 }).catch(() =>
            execAdb(["reconnect", "offline"], { adbBin, serial: "", timeoutMs: 3000 }).catch(() => {}),
          );
        } else {
          await execAdb(["reconnect", "offline"], { adbBin, serial: "", timeoutMs: 3000 }).catch(() => {});
        }
      }
      await sleep(gap);
      gap = Math.min(maxGap, Math.round(gap * 1.5));
    }
  }
  return { ok: false, attempts, reconnected, elapsed_ms: Date.now() - t0 };
}

export async function listPackages({ scope = "third-party", adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null, timeoutMs = 8000 } = {}) {
  const flag = scope === "system" ? "-s" : scope === "all" ? "" : "-3";
  const { stdout } = adbShell
    ? await adbShell.exec(flag ? `pm list packages ${flag}` : "pm list packages", { serial, timeoutMs })
    : await execAdb(flag ? ["shell", "pm", "list", "packages", flag] : ["shell", "pm", "list", "packages"], { adbBin, serial, timeoutMs });
  const packages = String(stdout || "")
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/^package:/, ""))
    .filter((p) => PKG_RE.test(p))
    .sort();
  return { ok: true, scope: scope === "system" ? "system" : scope === "all" ? "all" : "third-party", count: packages.length, packages };
}

export async function openAndroidUrl(url, { adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null, timeoutMs = 15_000 } = {}) {
  const quoted = posixSingleQuote(url);
  if (adbShell) return adbShell.exec(`am start -a android.intent.action.VIEW -d ${quoted}`, { serial, timeoutMs });
  return execAdb(["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", quoted], { adbBin, serial, timeoutMs });
}

export async function clearFocusedText({ adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null, knownLength = -1, timeoutMs = 25_000 } = {}) {
  const runShell = async (cmd) => {
    const res = adbShell
      ? await adbShell.exec(cmd, { serial, timeoutMs })
      : await execAdb(["shell", cmd], { adbBin, serial, timeoutMs });
    if ((res?.exitCode ?? 0) !== 0) {
      throw new Error(`clearFocusedText shell command exited with code ${res.exitCode}`);
    }
    return res;
  };
  try {
    await runShell("input keycombination 113 29 && input keyevent 67");
    return;
  } catch {}
  if (Number.isInteger(knownLength) && knownLength >= 0 && knownLength <= 48) {
    try {
      const delCount = Math.max(1, knownLength + 4);
      const dels = Array(delCount).fill("67").join(" ");
      await runShell(`input keyevent 123 ${dels}`);
      return;
    } catch {}
  }
  throw Object.assign(new Error("clear_text_failed: unable to clear focused text field"), { code: "clear_text_failed" });
}

function assertPkg(pkg) {
  const clean = String(pkg || "").trim();
  if (!PKG_RE.test(clean)) throw Object.assign(new Error(`invalid package name: ${clean}`), { status: 400, code: "invalid_package" });
  return clean;
}

export async function forceStopApp(pkg, { adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const clean = assertPkg(pkg);
  await execAdb(["shell", "am", "force-stop", clean], { adbBin, serial, timeoutMs: 6000 });
  return { ok: true, package: clean, action: "force_stop" };
}

export async function clearAppData(pkg, { adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const clean = assertPkg(pkg);
  const { stdout } = await execAdb(["shell", "pm", "clear", clean], { adbBin, serial, timeoutMs: 10_000 });
  const ok = /success/i.test(String(stdout || ""));
  return { ok, package: clean, action: "clear_data", output: String(stdout || "").trim() };
}

export async function uninstallApp(pkg, { keepData = false, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const clean = assertPkg(pkg);
  const args = keepData ? ["uninstall", "-k", clean] : ["uninstall", clean];
  const { stdout } = await execAdb(args, { adbBin, serial, timeoutMs: 20_000 });
  const ok = /success/i.test(String(stdout || ""));
  return { ok, package: clean, action: "uninstall", output: String(stdout || "").trim() };
}

export async function grantPermissions(pkg, permissions = [], { revoke = false, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const clean = assertPkg(pkg);
  const list = Array.isArray(permissions) ? permissions.map((p) => String(p || "").trim()).filter(Boolean) : [];
  if (!list.length) throw Object.assign(new Error("permissions array must be non-empty"), { status: 400, code: "invalid_permissions" });
  const results = [];
  const verb = revoke ? "revoke" : "grant";
  for (const perm of list) {
    if (!PERM_RE.test(perm)) throw Object.assign(new Error(`invalid permission: ${perm}`), { status: 400, code: "invalid_permissions" });
    try {
      await execAdb(["shell", "pm", verb, clean, perm], { adbBin, serial, timeoutMs: 5000 });
      results.push({ permission: perm, ok: true });
    } catch (err) {
      results.push({ permission: perm, ok: false, error: String(err?.message || err).slice(0, 120) });
    }
  }
  return { ok: results.every((r) => r.ok), package: clean, action: revoke ? "revoke_permissions" : "grant_permissions", results };
}

export const revokePermissions = (pkg, permissions = [], opts = {}) => grantPermissions(pkg, permissions, { ...opts, revoke: true });

export async function startIntent({
  action = "", dataUri = "", packageName = "", component = "", category = "", extras = {},
  adbBin = findAdbBin(), serial = "", execAdb = runAdb,
} = {}) {
  const args = ["shell", "am", "start"];
  let hasTarget = false;
  if (action) {
    const a = String(action).trim();
    if (!INTENT_ACTION_RE.test(a)) throw Object.assign(new Error(`invalid intent action: ${a}`), { status: 400, code: "invalid_intent" });
    args.push("-a", a);
    hasTarget = true;
  }
  if (dataUri) {
    const u = String(dataUri).trim();
    if (!u || /[\s\x00-\x1f\x7f]/.test(u) || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(u)) {
      throw Object.assign(new Error(`invalid intent dataUri: ${u}`), { status: 400, code: "invalid_intent" });
    }
    args.push("-d", posixSingleQuote(u));
    hasTarget = true;
  }
  if (packageName) {
    args.push("-p", assertPkg(packageName));
    hasTarget = true;
  }
  if (component) {
    const c = String(component).trim();
    if (!COMPONENT_RE.test(c)) throw Object.assign(new Error(`invalid intent component: ${c}`), { status: 400, code: "invalid_intent" });
    args.push("-n", posixSingleQuote(c));
    hasTarget = true;
  }
  if (category) {
    const cat = String(category).trim();
    if (!INTENT_ACTION_RE.test(cat)) throw Object.assign(new Error(`invalid intent category: ${cat}`), { status: 400, code: "invalid_intent" });
    args.push("-c", cat);
  }
  if (extras && typeof extras === "object" && !Array.isArray(extras)) {
    for (const [k, v] of Object.entries(extras)) {
      if (!EXTRA_KEY_RE.test(k)) throw Object.assign(new Error(`invalid intent extra key: ${k}`), { status: 400, code: "invalid_intent" });
      if (typeof v === "boolean") args.push("--ez", k, v ? "true" : "false");
      else if (typeof v === "number" && Number.isInteger(v)) args.push("--ei", k, String(v));
      else if (typeof v === "number" && Number.isFinite(v)) args.push("--ef", k, String(v));
      else args.push("--es", k, posixSingleQuote(String(v ?? "")));
    }
  }
  if (!hasTarget) throw Object.assign(new Error("intent requires action, dataUri, packageName, or component"), { status: 400, code: "invalid_intent" });
  const { stdout, stderr } = await execAdb(args, { adbBin, serial, timeoutMs: 12_000 });
  const combined = `${stdout || ""}\n${stderr || ""}`;
  if (/Error type \d+|Activity class .* does not exist/i.test(combined)) {
    throw Object.assign(new Error(`intent failed: ${combined.trim().slice(0, 160)}`), { status: 400, code: "launch_failed" });
  }
  return { ok: true, output: String(stdout || "").trim() };
}

export async function setNetworkState({ airplane, wifi, mobileData, adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const cmds = [];
  const applied = {};
  if (typeof airplane === "boolean") {
    cmds.push(`cmd connectivity airplane-mode ${airplane ? "enable" : "disable"}`);
    applied.airplane = airplane;
  }
  if (typeof wifi === "boolean") {
    cmds.push(`svc wifi ${wifi ? "enable" : "disable"}`);
    applied.wifi = wifi;
  }
  if (typeof mobileData === "boolean") {
    cmds.push(`svc data ${mobileData ? "enable" : "disable"}`);
    applied.mobile_data = mobileData;
  }
  if (!cmds.length) throw Object.assign(new Error("specify at least one of airplane, wifi, or mobileData"), { status: 400, code: "invalid_network" });
  await execAdb(["shell", cmds.join(" && ")], { adbBin, serial, timeoutMs: 8000 });
  return { ok: true, applied };
}

const ORIENTATION_MODES = Object.freeze({
  portrait: 0, landscape: 1, reverse_portrait: 2, reverse_landscape: 3,
});

export async function setOrientation(mode, { adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "auto") {
    await execAdb(["shell", "settings put system accelerometer_rotation 1"], { adbBin, serial, timeoutMs: 5000 });
    return { ok: true, orientation: "auto" };
  }
  if (!Object.hasOwn(ORIENTATION_MODES, m)) {
    throw Object.assign(new Error(`invalid orientation mode: ${mode}`), { status: 400, code: "invalid_orientation" });
  }
  const rot = ORIENTATION_MODES[m];
  await execAdb(["shell", `settings put system accelerometer_rotation 0 && settings put system user_rotation ${rot}`], { adbBin, serial, timeoutMs: 5000 });
  return { ok: true, orientation: m, user_rotation: rot };
}

export async function setAnimationScales(scale = 0, { adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const s = Number(scale);
  if (!Number.isFinite(s) || s < 0 || s > 5) {
    throw Object.assign(new Error("animation scale must be in [0, 5]"), { status: 400, code: "invalid_animation_scale" });
  }
  const cmd = `settings put global window_animation_scale ${s} && settings put global transition_animation_scale ${s} && settings put global animator_duration_scale ${s}`;
  await execAdb(["shell", cmd], { adbBin, serial, timeoutMs: 6000 });
  return { ok: true, scale: s };
}

export async function suppressImmersiveConfirmation({ adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const cmd = "settings put secure immersive_mode_confirmations confirmed";
  if (adbShell) await adbShell.exec(cmd, { serial, timeoutMs: 5000 });
  else await execAdb(["shell", cmd], { adbBin, serial, timeoutMs: 6000 });
  return { ok: true, immersive_mode_confirmations: "confirmed" };
}

export async function getForegroundActivity({ adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const cmd = "dumpsys activity activities | grep -E 'topResumedActivity=|mResumedActivity:|ResumedActivity:' | head -n 4";
  const res = adbShell
    ? await adbShell.exec(cmd, { serial, timeoutMs: 6000 })
    : await execAdb(["shell", cmd], { adbBin, serial, timeoutMs: 8000 });
  const activity = parseResumedActivity(res.stdout);
  return { package: activity ? activity.split("/")[0] : "", activity, raw: String(res.stdout || "").trim() };
}

export function parseNotifications(dumpsysOut, limit = 20) {
  const max = Math.max(1, Math.min(100, Math.trunc(Number(limit) || 20)));
  const blocks = String(dumpsysOut || "").split(/NotificationRecord\(/);
  const out = [];
  for (let i = 1; i < blocks.length && out.length < max; i++) {
    const b = blocks[i];
    const pkg = b.match(/pkg=([a-zA-Z0-9._]+)/)?.[1] || "";
    const key = b.match(/key=([^\s)]+)/)?.[1] || "";
    const title = b.match(/android\.title=(?:String|CharSequence|SpannableString)?\s*\(([^)]*)\)/)?.[1]
      || b.match(/android\.title=([^\r\n]+)/)?.[1]?.trim() || "";
    const text = b.match(/android\.text=(?:String|CharSequence|SpannableString)?\s*\(([^)]*)\)/)?.[1]
      || b.match(/android\.text=([^\r\n]+)/)?.[1]?.trim() || "";
    const ongoing = /ONGOING_EVENT|isOngoing=true/i.test(b);
    if (pkg || title || text) out.push({ key, package: pkg, title, text, ongoing });
  }
  return out;
}

export async function listNotifications({ limit = 20, adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const { stdout } = adbShell
    ? await adbShell.exec("dumpsys notification --noredact", { serial, timeoutMs: 10_000 })
    : await execAdb(["shell", "dumpsys", "notification", "--noredact"], { adbBin, serial, timeoutMs: 10_000 });
  const notifications = parseNotifications(stdout, limit);
  return { ok: true, count: notifications.length, notifications };
}

export async function clearNotifications({ adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  try {
    await execAdb(["shell", "service", "call", "notification", "1"], { adbBin, serial, timeoutMs: 6000 });
    return { ok: true, method: "notification_service" };
  } catch {
    await execAdb(["shell", "cmd", "statusbar", "expand-notifications"], { adbBin, serial, timeoutMs: 5000 }).catch(() => {});
    return { ok: false, error: "clear_notifications_unavailable" };
  }
}

const LOGCAT_BANNER_RE = /^\s*-{5,}\s*beginning of\b/i;

export async function readLogcat({ lines = 100, filter = "", priority = "", adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const n = Math.max(1, Math.min(2000, Math.trunc(Number(lines) || 100)));
  const args = ["logcat", "-d", "-v", "time", "-t", String(n)];
  const prio = String(priority || "").trim().toUpperCase();
  if (/^[VDIWEFS]$/.test(prio)) args.push(`'*:${prio}'`);
  const cleanFilter = String(filter || "").trim();
  if (cleanFilter && /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(cleanFilter)) args.push(`${cleanFilter}:${prio || "V"}`, "'*:S'");
  const cmd = args.join(" ");
  const res = adbShell
    ? await adbShell.exec(cmd, { serial, timeoutMs: 6000 })
    : await execAdb(["shell", ...args], { adbBin, serial, timeoutMs: 8000 });
  const text = String(res.stdout || "");
  const entries = text
    ? text.split(/\r?\n/).filter((l) => l.trim().length > 0 && !LOGCAT_BANNER_RE.test(l)).slice(-n)
    : [];
  return { ok: true, lines: entries };
}

export async function clearLogcat({ adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  if (adbShell) await adbShell.exec("logcat -c", { serial, timeoutMs: 4000 });
  else await execAdb(["logcat", "-c"], { adbBin, serial, timeoutMs: 5000 });
  return { ok: true };
}

export function detectCrashesInLog(logText) {
  const lines = String(logText || "").split(/\r?\n/);
  const events = [];
  let fatalCount = 0;
  let anrCount = 0;
  for (const line of lines) {
    if (!CRASH_RE.test(line)) continue;
    const isAnr = ANR_RE.test(line);
    if (isAnr) anrCount += 1;
    else fatalCount += 1;
    if (events.length < 20) events.push({ kind: isAnr ? "anr" : "crash", line: line.slice(0, 240) });
  }
  return { crash_detected: fatalCount > 0, anr_detected: anrCount > 0, fatal_count: fatalCount, anr_count: anrCount, events };
}

export async function scanCrashAndAnr({ lines = 250, adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const n = Math.max(20, Math.min(2000, Math.trunc(Number(lines) || 250)));
  const cmd = `logcat -d -b main,system,crash,events -v time -t ${n}`;
  const res = adbShell
    ? await adbShell.exec(cmd, { serial, timeoutMs: 6000 })
    : await execAdb(["shell", "logcat", "-d", "-b", "main,system,crash,events", "-v", "time", "-t", String(n)], { adbBin, serial, timeoutMs: 8000 });
  return detectCrashesInLog(res.stdout);
}

export async function pushFile({ localPath, remotePath, filesDir = "", adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const remote = validateRemotePath(remotePath);
  if (!remote) throw Object.assign(new Error("remotePath must stay inside /sdcard/ or /data/local/tmp/"), { status: 400, code: "invalid_remote_path" });
  const check = resolveJailedHostPath(localPath, filesDir, { allowMissing: false });
  if (!check.ok) throw Object.assign(new Error(check.message), { status: check.status, code: check.error });
  await execAdb(["push", check.path, remote], { adbBin, serial, timeoutMs: 30_000 });
  return { ok: true, local_path: check.path, remote_path: remote };
}

export async function pullFile({ remotePath, localPath, filesDir = "", adbBin = findAdbBin(), serial = "", execAdb = runAdb } = {}) {
  const remote = validateRemotePath(remotePath);
  if (!remote) throw Object.assign(new Error("remotePath must stay inside /sdcard/ or /data/local/tmp/"), { status: 400, code: "invalid_remote_path" });
  const check = resolveJailedHostPath(localPath, filesDir, { allowMissing: true });
  if (!check.ok) throw Object.assign(new Error(check.message), { status: check.status, code: check.error });
  fs.mkdirSync(path.dirname(check.path), { recursive: true });
  await execAdb(["pull", remote, check.path], { adbBin, serial, timeoutMs: 30_000 });
  return { ok: true, remote_path: remote, local_path: check.path };
}

export async function statRemoteFile({ remotePath, sha256 = false, readTextMaxBytes = 0, adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const remote = validateRemotePath(remotePath);
  if (!remote) throw Object.assign(new Error("remotePath must stay inside /sdcard/ or /data/local/tmp/"), { status: 400, code: "invalid_remote_path" });
  const qr = posixSingleQuote(remote);
  const parts = [`if [ -e ${qr} ]; then echo "EXISTS=1"; wc -c < ${qr} 2>/dev/null | tr -d ' \\r'; else echo "EXISTS=0"; fi`];
  if (sha256) parts.push(`if [ -f ${qr} ]; then sha256sum ${qr} 2>/dev/null | awk '{print "SHA256="$1}'; fi`);
  const maxBytes = Math.max(0, Math.min(16_384, Math.trunc(Number(readTextMaxBytes) || 0)));
  if (maxBytes > 0) parts.push(`if [ -f ${qr} ]; then echo "__MS_CONTENT__"; head -c ${maxBytes} ${qr} 2>/dev/null; fi`);
  const cmd = parts.join("; ");
  const { stdout } = adbShell
    ? await adbShell.exec(cmd, { serial, timeoutMs: 8000 })
    : await execAdb(["shell", cmd], { adbBin, serial, timeoutMs: 8000 });
  const text = String(stdout || "");
  const [metaPart, contentPart] = text.split("__MS_CONTENT__\n");
  const lines = metaPart.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const exists = lines.includes("EXISTS=1");
  const sizeLine = lines.find((l) => /^\d+$/.test(l));
  const shaLine = lines.find((l) => l.startsWith("SHA256="));
  return {
    ok: true,
    remote_path: remote,
    exists,
    size_bytes: exists && sizeLine ? Number(sizeLine) : 0,
    ...(sha256 ? { sha256: shaLine ? shaLine.slice(7).trim() : "" } : {}),
    ...(maxBytes > 0 ? { text: exists && contentPart !== undefined ? contentPart : "" } : {}),
  };
}

export async function queryContentProvider({ uri, projection = [], where = "", limit = 50, adbBin = findAdbBin(), serial = "", execAdb = runAdb, adbShell = null } = {}) {
  const cleanUri = String(uri || "").trim();
  if (!CONTENT_URI_RE.test(cleanUri)) throw Object.assign(new Error(`invalid content URI: ${cleanUri}`), { status: 400, code: "invalid_uri" });
  const cmdParts = ["content", "query", "--uri", cleanUri];
  const proj = Array.isArray(projection) ? projection.map((p) => String(p || "").trim()).filter((p) => /^[A-Za-z0-9_]+$/.test(p)) : [];
  if (proj.length) cmdParts.push("--projection", proj.join(":"));
  if (where) cmdParts.push("--where", posixSingleQuote(String(where)));
  const { stdout } = adbShell
    ? await adbShell.exec(cmdParts.join(" "), { serial, timeoutMs: 12_000 })
    : await execAdb(["shell", ...cmdParts], { adbBin, serial, timeoutMs: 12_000 });
  if (/\[ERROR\]|Unsupported argument/i.test(String(stdout || ""))) {
    throw new Error(`content query failed: ${String(stdout).trim().slice(0, 160)}`);
  }
  const max = Math.max(1, Math.min(200, Math.trunc(Number(limit) || 50)));
  const rows = [];
  for (const line of String(stdout || "").split(/\r?\n/)) {
    if (!line.startsWith("Row:")) continue;
    rows.push(line.replace(/^Row:\s*\d+\s*/, "").trim());
    if (rows.length >= max) break;
  }
  return { ok: true, uri: cleanUri, count: rows.length, rows, raw: rows.join("\n") };
}

/**
 * Collects resumed activity, timezone, locale, settings keys, and optional crash scan
 * in a SINGLE round-trip shell command (cutting evidence latency 3-6x on RL loops).
 */
export async function captureBatchedAndroidState({
  adbBin = findAdbBin(),
  serial = "",
  execAdb = runAdb,
  adbShell = null,
  settingsKeys = [],
  checkCrash = false,
  timeoutMs = 12_000,
} = {}) {
  const t0 = Date.now();
  const validSettings = [];
  for (const entry of settingsKeys || []) {
    const ns = String(entry?.namespace ?? entry?.ns ?? "").trim();
    const key = String(entry?.key || "").trim();
    if (SETTINGS_NS_RE.test(ns) && SETTINGS_KEY_RE.test(key)) validSettings.push({ ns, key, expected: entry.expected });
  }
  const nonce = crypto.randomBytes(4).toString("hex");
  const sectionOrder = ["ACT", "TZ", "LOC", ...validSettings.map((_, i) => `S${i}`), ...(checkCrash ? ["LOG", "LOGRC"] : [])];
  const parts = [
    `echo '@@ACT_${nonce}@@'; dumpsys activity activities 2>/dev/null | grep -E 'topResumedActivity=|mResumedActivity:|ResumedActivity:' | head -n 4`,
    `echo '@@TZ_${nonce}@@'; getprop persist.sys.timezone`,
    `echo '@@LOC_${nonce}@@'; getprop persist.sys.locale`,
  ];
  for (let i = 0; i < validSettings.length; i += 1) {
    const { ns, key } = validSettings[i];
    parts.push(`echo '@@S${i}_${nonce}@@'; settings get ${ns} ${key}`);
  }
  if (checkCrash) {
    parts.push(`echo '@@LOG_${nonce}@@'; logcat -d -b main,system,crash,events -v time -t 200 2>/dev/null; __ms_log_rc=$?; echo '@@LOGRC_${nonce}@@'; echo "$__ms_log_rc"`);
  }
  const cmd = parts.join("; ");
  const res = adbShell
    ? await adbShell.exec(cmd, { serial, timeoutMs })
    : await execAdb(["shell", cmd], { adbBin, serial, timeoutMs });
  const text = String(res?.stdout || "");
  const noncedMarker = text.includes(`@@ACT_${nonce}@@`);
  const markerRe = noncedMarker
    ? new RegExp(`^@@([A-Z0-9]+)_${nonce}@@$`)
    : /^@@([A-Z0-9]+)@@$/;
  const sections = Object.create(null);
  let cur = "";
  let nextIdx = 0;
  for (const line of text.split(/\r?\n/)) {
    const m = markerRe.exec(line.trim());
    if (m && nextIdx < sectionOrder.length && m[1] === sectionOrder[nextIdx]) {
      cur = m[1];
      sections[cur] = [];
      nextIdx += 1;
      continue;
    }
    if (cur) sections[cur].push(line);
  }
  const resumedActivity = parseResumedActivity((sections.ACT || []).join("\n"));
  const resumedPackage = resumedActivity ? resumedActivity.split("/")[0] : "";
  const timezone = (sections.TZ || []).join("\n").trim();
  const locale = (sections.LOC || []).join("\n").trim();
  const settings = {};
  for (let i = 0; i < validSettings.length; i += 1) {
    const { ns, key } = validSettings[i];
    if (Object.hasOwn(sections, `S${i}`)) settings[`${ns}:${key}`] = sections[`S${i}`].join("\n").trim();
  }
  let crashScan = null;
  if (checkCrash && Object.hasOwn(sections, "LOG")) {
    if (Object.hasOwn(sections, "LOGRC")) {
      crashScan = sections.LOGRC.join("").trim() === "0" ? detectCrashesInLog(sections.LOG.join("\n")) : null;
    } else if (sections.LOG.some((l) => l.trim().length > 0)) {
      crashScan = detectCrashesInLog(sections.LOG.join("\n"));
    }
  }
  return {
    resumed_activity: resumedActivity,
    resumed_package: resumedPackage,
    timezone,
    locale,
    settings,
    crash_scan: crashScan,
    batched: Object.keys(sections).length > 0,
    latency_ms: Date.now() - t0,
  };
}
