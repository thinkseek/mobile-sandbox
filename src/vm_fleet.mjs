// Zero-dependency Node 22 High-Performance Unified 5-Platform VM & Simulator Fleet Manager.
// Covers: Android (15/16.1 KVM), iOS (27.2 x86Sim), macOS (27.3.1 M1 x86Sim),
// Windows (11 24H2 LTSC KVM), and Linux (Debian 12/13 x86_64 KVM + ARM64 aarch64).
//
// Performance architecture:
// - Batched single-fork systemd polling + Stale-While-Revalidate status cache w/ synchronous lease overlay (<1ms warm)
// - Pooled persistent HTTP/2 EmulatorGrpcClient + PersistentAdbShell for Android pool slots (7-45ms vs 477ms adb)
// - Direct HTTP/1.1 Keep-Alive x86Sim Hub REST + Streamable MCP for iOS & macOS (32-55ms vs 440-1370ms SSH)
// - Persistent VNC RFB incremental dirty-rect RAM framebuffer (<0.2ms unchanged) + PersistentQmpClient (0.34ms)
//   + PersistentSshShell (2.5ms Linux / ~5-50ms Win11 vs 1218ms cold PowerShell)
// - Action-epoch invalidated Live Frame Cache & parallel multi-platform execBatch().

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { EmulatorGrpcClient, findAdbBin } from "./grpc_client.mjs";
import {
  MobileSandboxCpuSampleAction,
  MobileSandboxLeaseAccessDecision,
  MobileSandboxLeaseClaimStatus,
  MobileSandboxLeaseReleaseDecision,
  MobileSandboxSlotUsageClass,
  MobileSandboxStatusCacheDecision,
  mobile_sandbox_classify_slot_usage,
  mobile_sandbox_decide_lease_access,
  mobile_sandbox_decide_lease_claim,
  mobile_sandbox_decide_lease_release,
  mobile_sandbox_decide_status_cache,
  mobile_sandbox_sample_cpu_pct_tenths,
} from "./generated/cairn_verified.ts";
import { PersistentAdbShell } from "./adb_shell.mjs";
import { UiHierarchyDaemon, fastHierarchyEnabled, resolveHierarchyDumper } from "./fast_hierarchy.mjs";
import {
  listPackages,
  openAndroidUrl,
  parseResumedActivity,
  readLogcat,
  resolveJailedHostPath,
  scanCrashAndAnr,
  validateRemotePath,
  waitForAdbReady,
} from "./driver_android.mjs";
import { dumpAndroidHierarchy, formatElementTable, parseUiHierarchy } from "./hybrid_perception.mjs";
import { launchAndroidPackage } from "./vision_agent.mjs";
import {
  PersistentQmpClient,
  PersistentSshShell,
  PersistentVncClient,
  qmpMouse,
  qmpScreenshotPng,
  qmpSendKey,
  sshExec,
} from "./driver_desktop.mjs";
import { createX86SimDriver, shellQuote } from "./driver_x86sim.mjs";
import {
  PLATFORM_CAPABILITIES,
  computeFrameHash,
  computeUiDiff,
  getPlatformCapabilities,
  normalizeAppsResult,
  normalizeClipboardResult,
  normalizeForegroundResult,
  normalizeLogsResult,
  normalizeNetworkResult,
  normalizeProcessesResult,
  normalizeSnapshotElements,
  probeImageDimensions,
  rankTargetCandidates,
  renderCrossPlatformSom,
  resolveNorm1000Coords,
  resolveSlotViewport,
} from "./vm_contract.mjs";
import { captureVerifyBaseline, verifySlotWithCairn } from "./vm_verifier.mjs";

const execFileAsync = promisify(execFile);

export { PLATFORM_CAPABILITIES, getPlatformCapabilities };
export const VM_PLATFORMS = Object.freeze(["android", "ios", "macos", "windows", "linux"]);
export const VM_CONTROL_ACTIONS = Object.freeze([
  "capabilities", "baseline", "screenshot", "snapshot", "foreground",
  "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
  "type", "key", "hotkey", "button", "launch", "clipboard", "location",
  "logs", "processes", "apps", "network",
  "checkpoint", "verify", "record", "file_push", "file_pull", "exec", "batch",
]);
const READ_ONLY_ACTIONS = new Set(["capabilities", "baseline", "snapshot", "foreground", "logs", "processes", "apps", "network", "verify", "file_pull"]);
const INTERACTIVE_WRITE_ACTIONS = new Set(["tap", "click", "double_click", "right_click", "swipe", "scroll", "drag", "type", "key", "hotkey", "button", "launch"]);
const CHECKPOINT_NAME_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const MAX_FILE_TRANSFER_BYTES = 8 * 1024 * 1024;

export function findElementByTarget(elements, target) {
  if (!Array.isArray(elements) || !elements.length) return null;
  const raw = String(target || "").trim();
  if (!raw) return null;
  const low = raw.toLowerCase();
  const centerOf = (el) => {
    if (Number.isFinite(Number(el?.cx)) && Number.isFinite(Number(el?.cy))) {
      return { cx: Math.round(Number(el.cx)), cy: Math.round(Number(el.cy)) };
    }
    if (Array.isArray(el?.center) && el.center.length >= 2) {
      return { cx: Math.round(Number(el.center[0])), cy: Math.round(Number(el.center[1])) };
    }
    if (Array.isArray(el?.bounds) && el.bounds.length >= 4) {
      return {
        cx: Math.round((Number(el.bounds[0]) + Number(el.bounds[2])) / 2),
        cy: Math.round((Number(el.bounds[1]) + Number(el.bounds[3])) / 2),
      };
    }
    if (Number.isFinite(Number(el?.x)) && Number.isFinite(Number(el?.y)) && Number(el?.w) > 0 && Number(el?.h) > 0) {
      return { cx: Math.round(Number(el.x) + Number(el.w) / 2), cy: Math.round(Number(el.y) + Number(el.h) / 2) };
    }
    return null;
  };
  const norm = (el) => {
    const pt = centerOf(el);
    if (!pt) return null;
    return {
      ref: el.ref || (el.id !== undefined ? `@e${el.id}` : ""),
      role: el.role || "",
      name: String(el.name || el.text || el.desc || el.automation_id || "").trim(),
      ...pt,
    };
  };
  // 1. Exact ref / id match (@e3, @o5, @w1, #3, 3)
  const numM = /^(?:@?[eow]?|#)(\d+)$/i.exec(raw);
  for (const el of elements) {
    const ref = String(el?.ref || "").toLowerCase();
    if (ref && (ref === low || ref === `@${low}`)) return norm(el);
    if (numM && el?.id !== undefined && String(el.id) === numM[1]) return norm(el);
  }
  // 2. Exact label match (case-insensitive)
  for (const el of elements) {
    for (const f of [el?.name, el?.text, el?.desc, el?.automation_id, el?.res_id]) {
      if (f && String(f).trim().toLowerCase() === low) {
        const hit = norm(el);
        if (hit) return hit;
      }
    }
  }
  // 3. Substring label match (case-insensitive)
  for (const el of elements) {
    const hay = [el?.name, el?.text, el?.desc, el?.automation_id, el?.res_id].filter(Boolean).join(" ").toLowerCase();
    if (hay.includes(low)) {
      const hit = norm(el);
      if (hit) return hit;
    }
  }
  return null;
}

export function findFfmpegBin() {
  for (const c of [process.env.MOBILE_SANDBOX_FFMPEG_BIN, process.env.PA_FFMPEG_BIN, "/opt/tiger/ss_bin/ffmpeg", "/usr/bin/ffmpeg", "/usr/local/bin/ffmpeg"].filter(Boolean)) {
    try { if (fs.existsSync(c)) return c; } catch {}
  }
  return null;
}
const ANDROID_BUTTON_MAP = Object.freeze({
  home: "GoHome",
  back: "GoBack",
  recents: "AppSwitch",
  overview: "AppSwitch",
  power: "Power",
  lock: "Power",
  volup: "AudioVolumeUp",
  voldown: "AudioVolumeDown",
  enter: "Enter",
  menu: "Menu",
});
const SLOT_ID_RE = /^[a-z0-9][a-z0-9_-]{1,40}$/;

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

async function runCmd(cmd, args, { timeoutMs = 4000, execFileImpl = execFileAsync } = {}) {
  try {
    const { stdout } = await execFileImpl(cmd, args, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 });
    return { ok: true, stdout: String(stdout || "").trim() };
  } catch (err) {
    return { ok: false, stdout: String(err?.stdout || "").trim(), error: String(err?.message || err) };
  }
}

export function parseSystemdBatch(stdout, unitNames = []) {
  const out = new Map();
  const blocks = String(stdout || "").trim().split(/\n\s*\n/);
  for (let i = 0; i < blocks.length; i++) {
    const kv = {};
    for (const line of blocks[i].split("\n")) {
      const eq = line.indexOf("=");
      if (eq > 0) kv[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
    }
    const id = kv.Id || unitNames[i];
    if (!id) continue;
    const pid = Number(kv.MainPID);
    out.set(id, { state: kv.ActiveState || "unknown", pid: Number.isInteger(pid) && pid > 0 ? pid : null });
  }
  return out;
}

export function parseEstablishedCounts(ssOutput, { ignorePids = [process.pid] } = {}) {
  const counts = new Map();
  const peerSelf = new Set();
  const lines = String(ssOutput || "").split("\n");
  const loopRe = /^(?:127\.0\.0\.1|\[::1\]|::ffff:127\.0\.0\.1):(\d+)$/;
  const pidRes = (ignorePids || []).filter((p) => Number.isInteger(p) && p > 0).map((p) => `pid=${p},`);
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const [, , localAddr, peerAddr, proc] = parts;
    const isIgnoredClient = proc.includes("qemu-system") || pidRes.some((tag) => proc.includes(tag));
    if (isIgnoredClient) {
      const m = loopRe.exec(peerAddr);
      if (m) peerSelf.add(`${m[1]}|${localAddr}`);
    }
  }
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const [, , localAddr, peerAddr] = parts;
    const m = loopRe.exec(localAddr);
    if (!m) continue;
    if (peerSelf.has(`${m[1]}|${peerAddr}`)) continue;
    const p = Number(m[1]);
    counts.set(p, (counts.get(p) || 0) + 1);
  }
  return counts;
}

export function collectTreePids(psOutput, rootPid) {
  const pids = new Set();
  if (!rootPid || rootPid <= 0) return { pids, rows: [] };
  const rows = [];
  for (const line of String(psOutput || "").split("\n")) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 4) continue;
    const pid = Number(parts[0]), ppid = Number(parts[1]), cpu = Number(parts[2]), rss = Number(parts[3]);
    if (Number.isInteger(pid) && Number.isInteger(ppid) && Number.isFinite(cpu) && Number.isFinite(rss)) {
      rows.push({ pid, ppid, cpu, rss });
    }
  }
  pids.add(rootPid);
  let changed = true;
  while (changed) {
    changed = false;
    for (const r of rows) {
      if (pids.has(r.ppid) && !pids.has(r.pid)) {
        pids.add(r.pid);
        changed = true;
      }
    }
  }
  return { pids, rows };
}

export function readProcJiffies(pid) {
  if (!pid || pid <= 0 || process.platform !== "linux") return null;
  try {
    const raw = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const closeIdx = raw.lastIndexOf(")");
    if (closeIdx < 0) return null;
    const fields = raw.slice(closeIdx + 2).trim().split(/\s+/);
    // After ') ', index 11 = utime, index 12 = stime (in USER_HZ clock ticks, typically 100/sec)
    const utime = Number(fields[11]);
    const stime = Number(fields[12]);
    if (!Number.isFinite(utime) || !Number.isFinite(stime)) return null;
    return utime + stime;
  } catch {
    return null;
  }
}

const MIN_CPU_SAMPLE_WINDOW_MS = 200;

export function sampleInstantCpuPct(key, pids, prevSamples, nowMs = Date.now(), { readTicks = readProcJiffies, clockTicksPerSec = 100, minWindowMs = MIN_CPU_SAMPLE_WINDOW_MS } = {}) {
  if (!pids || pids.size === 0 || !prevSamples) return null;
  let totalTicks = 0;
  let foundAny = false;
  for (const pid of pids) {
    const t = readTicks(pid);
    if (t !== null && Number.isFinite(t)) {
      totalTicks += t;
      foundAny = true;
    }
  }
  if (!foundAny) return null;
  const prev = prevSamples.get(key);
  const curTicks = Math.trunc(totalTicks);
  const curTsMs = Math.trunc(nowMs);
  const res = mobile_sandbox_sample_cpu_pct_tenths({
    has_prev: Boolean(prev),
    prev_ticks: BigInt(prev ? Math.trunc(prev.ticks) : 0),
    prev_ts_ms: BigInt(prev ? Math.trunc(prev.tsMs) : 0),
    prev_pct_tenths: prev && prev.lastPct !== null ? Math.round(prev.lastPct * 10) : 0,
    cur_ticks: BigInt(curTicks),
    cur_ts_ms: BigInt(curTsMs),
    clk_tck: BigInt(Math.trunc(clockTicksPerSec || 100)),
    min_window_ms: BigInt(Math.trunc(minWindowMs || MIN_CPU_SAMPLE_WINDOW_MS)),
  });
  if (
    res.action === MobileSandboxCpuSampleAction.InitBaseline ||
    res.action === MobileSandboxCpuSampleAction.ResetRollback
  ) {
    prevSamples.set(key, { ticks: curTicks, tsMs: curTsMs, lastPct: null });
    return null;
  }
  if (res.action === MobileSandboxCpuSampleAction.KeepPrevious) {
    return prev?.lastPct ?? null;
  }
  const rounded = res.pct_tenths / 10;
  prevSamples.set(key, { ticks: curTicks, tsMs: curTsMs, lastPct: rounded });
  return rounded;
}

export function sumProcTreeStats(psOutput, rootPid) {
  if (!rootPid || rootPid <= 0) return { cpu_pct: 0, ram_mib: 0 };
  const { pids, rows } = collectTreePids(psOutput, rootPid);
  let cpu = 0, rssKb = 0;
  for (const r of rows) {
    if (pids.has(r.pid)) {
      cpu += r.cpu;
      rssKb += r.rss;
    }
  }
  return { cpu_pct: Math.round(cpu * 10) / 10, ram_mib: Math.round(rssKb / 1024) };
}

export function defaultVmToolsDir() {
  if (process.env.MOBILE_SANDBOX_VM_TOOLS_DIR) return process.env.MOBILE_SANDBOX_VM_TOOLS_DIR;
  if (fs.existsSync("/data01/vm-tools")) return "/data01/vm-tools";
  return path.join(os.homedir(), ".mobile-sandbox");
}

export function defaultFleetCatalog({ vmToolsDir = defaultVmToolsDir(), fleetConfigPath = "" } = {}) {
  const cfgFile = String(fleetConfigPath || process.env.MOBILE_SANDBOX_FLEET_CONFIG || "").trim();
  const autoFile = path.join(vmToolsDir, "fleet.json");
  let external = null;
  const resolvedCfgFile = cfgFile || (fs.existsSync(autoFile) ? autoFile : "");
  if (resolvedCfgFile && fs.existsSync(resolvedCfgFile)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(resolvedCfgFile, "utf8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) external = parsed;
    } catch (err) {
      if (cfgFile) throw Object.assign(new Error(`invalid fleet config ${cfgFile}: ${err.message}`), { status: 500, code: "invalid_fleet_config" });
    }
  }
  const effectiveDir = String(external?.vmToolsDir || vmToolsDir);
  const keyPath = String(external?.keyPath || path.join(effectiveDir, "keys/vm_ed25519"));
  const defaultUser = (() => { try { return os.userInfo().username || "user"; } catch { return "user"; } })();
  const hostName = String(external?.hostName || process.env.MOBILE_SANDBOX_HOST_NAME || os.hostname() || "localhost");
  const sshUser = String(external?.sshUser || process.env.MOBILE_SANDBOX_SSH_USER || defaultUser);
  const winSshUser = String(external?.winSshUser || process.env.MOBILE_SANDBOX_WIN_SSH_USER || "Administrator");
  const base = {
    hostName,
    sshUser,
    winSshUser,
    vmToolsDir: effectiveDir,
    keyPath,
    leasesFile: String(external?.leasesFile || path.join(effectiveDir, "state/leases.json")),
    adbBin: String(external?.adbBin || process.env.MOBILE_SANDBOX_ADB || findAdbBin() || "/data01/android-dev/sdk/platform-tools/adb"),
    mobileSandboxUrl: String(external?.mobileSandboxUrl || process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796"),
    iosHost: {
      sshPort: 22213,
      hubUrl: process.env.MOBILE_SANDBOX_IOS_HUB_URL || "http://127.0.0.1:7380",
      hubToken: process.env.MOBILE_SANDBOX_IOS_HUB_TOKEN || "",
      hubTokenPath: path.join(effectiveDir, "keys/x86sim-ios-hub.txt"),
      pool: "ios",
      slots: ["ios-1", "ios-2", "ios-3", "ios-4"],
      ...(external?.iosHost || {}),
    },
    macosHost: {
      sshPort: 22214,
      hubUrl: process.env.MOBILE_SANDBOX_MACOS_HUB_URL || "http://127.0.0.1:7381",
      hubToken: process.env.MOBILE_SANDBOX_MACOS_HUB_TOKEN || "",
      hubTokenPath: path.join(effectiveDir, "keys/x86sim-macos-hub.txt"),
      env: { X86SIM_RETAIL_GPU: "1" },
      slots: ["macos-1", "macos-2"],
      ...(external?.macosHost || {}),
    },
    androidProd: Array.isArray(external?.androidProd) ? external.androidProd : [
      { slot: "android-u1", id: "u1", unit: "android-managed-u1.service", label: "MANAGED", os: "Android 15 Play", adbPort: 5564, grpcPort: 8554 },
      { slot: "android-u2", id: "u2", unit: "android-managed-u2.service", label: "MANAGED", os: "Android 15 Play", adbPort: 5566, grpcPort: 8556 },
    ],
    androidPoolSlots: Array.isArray(external?.androidPoolSlots) ? external.androidPoolSlots : [1, 2, 3, 4],
    win11VmIds: Array.isArray(external?.win11VmIds) ? external.win11VmIds : [21, 22],
    linuxVms: Array.isArray(external?.linuxVms) ? external.linuxVms : [
      { vmid: 11, slot: "linux-11", os: "Debian 12 XFCE+KVM", role: "" },
      { vmid: 13, slot: "linux-13", os: "Debian 13 iOS-Hub", role: "HOSTS_4x_IOS27" },
      { vmid: 14, slot: "linux-14", os: "Debian 13 macOS-Hub", role: "HOSTS_2x_MACOS27" },
    ],
    arm64Remote: Array.isArray(external?.arm64Remote) ? external.arm64Remote : [
      { slot: "arm64-1", host: "remote-arm64", unit: "remote-arm64:arm64-vm@1", endpoint: "remote-arm64:127.0.0.1:22301" },
      { slot: "arm64-2", host: "remote-arm64", unit: "remote-arm64:arm64-vm@2", endpoint: "remote-arm64:127.0.0.1:22302" },
    ],
    ...(resolvedCfgFile && external ? { configFile: resolvedCfgFile } : {}),
  };
  return base;
}

export function loadLeases(leasesFile, { nowMs = Date.now(), strict = false } = {}) {
  try {
    if (!fs.existsSync(leasesFile)) return {};
    const raw = JSON.parse(fs.readFileSync(leasesFile, "utf8"));
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      if (strict) throw Object.assign(new Error("corrupt VM leases file"), { status: 500, code: "corrupt_leases_file" });
      return {};
    }
    const out = {};
    for (const [k, v] of Object.entries(raw)) {
      if (v && Number.isFinite(Number(v.expires_at_ms)) && Number(v.expires_at_ms) > nowMs) out[k] = v;
    }
    return out;
  } catch (err) {
    if (err?.code === "ENOENT") return {};
    if (strict) throw err;
    return {};
  }
}

function withLeaseLock(leasesFile, fn) {
  const dir = path.dirname(leasesFile);
  fs.mkdirSync(dir, { recursive: true });
  const lockPath = `${leasesFile}.lock`;
  let fd = null;
  const deadline = Date.now() + 3000;
  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeSync(fd, `${process.pid}\n`);
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs > 15_000) fs.unlinkSync(lockPath);
      } catch {}
      if (Date.now() > deadline) throw new Error("timed out acquiring VM fleet lease lock");
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
  }
  try {
    const data = loadLeases(leasesFile, { strict: true });
    const result = fn(data);
    const tmp = `${leasesFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmp, leasesFile);
    return result;
  } finally {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(lockPath); } catch {}
  }
}

export function checkVmLeaseAccess(slot, owner = "", { leasesFile, nowMs = Date.now() } = {}) {
  const cleanSlot = String(slot || "").trim();
  if (!cleanSlot) return null;
  const targetFile = leasesFile || defaultFleetCatalog().leasesFile;
  const leases = loadLeases(targetFile, { nowMs, strict: true });
  const cur = leases[cleanSlot];
  const cleanOwner = String(owner || "").trim();
  if (
    mobile_sandbox_decide_lease_access(Boolean(cur), Boolean(cleanOwner), Boolean(cur && cur.by === cleanOwner))
    === MobileSandboxLeaseAccessDecision.AllowAccess
  ) {
    return null;
  }
  return {
    status: 409,
    body: {
      ok: false,
      error: "slot_claimed",
      slot: cleanSlot,
      owner: cur.by,
      purpose: cur.purpose,
      expires_at_ms: cur.expires_at_ms,
    },
  };
}

export function claimSlot(slot, { by, purpose = "testing", ttlMin = 120, force = false, leasesFile, knownSlots = null } = {}) {
  const cleanSlot = String(slot || "").trim();
  const cleanBy = String(by || "").trim();
  if (!SLOT_ID_RE.test(cleanSlot)) throw Object.assign(new Error(`invalid slot id: ${slot}`), { status: 400, code: "invalid_slot" });
  if (knownSlots && !knownSlots.has(cleanSlot)) throw Object.assign(new Error(`unknown slot: ${cleanSlot}`), { status: 404, code: "slot_not_found" });
  if (!cleanBy || cleanBy.length > 64) throw Object.assign(new Error("claim requires --by <owner>"), { status: 400, code: "invalid_owner" });
  const targetFile = leasesFile || defaultFleetCatalog().leasesFile;
  const rawTtl = ttlMin === undefined || ttlMin === null || ttlMin === "" ? 120 : Number(ttlMin);
  if (!Number.isFinite(rawTtl) || rawTtl <= 0) {
    throw Object.assign(new Error("ttl_min must be a positive number (1..1440)"), { status: 400, code: "invalid_ttl" });
  }
  const ttlInt = Math.min(2_147_483_647, Math.max(1, Math.trunc(rawTtl)));
  return withLeaseLock(targetFile, (data) => {
    const cur = data[cleanSlot];
    const decision = mobile_sandbox_decide_lease_claim(Boolean(cur), Boolean(cur && cur.by === cleanBy), Boolean(force), ttlInt);
    if (decision.status === MobileSandboxLeaseClaimStatus.RejectInvalidTtl) {
      throw Object.assign(new Error("ttl_min must be a positive number (1..1440)"), { status: 400, code: "invalid_ttl" });
    }
    if (decision.status === MobileSandboxLeaseClaimStatus.RejectClaimed) {
      return { ok: false, status: 409, error: "slot_claimed", slot: cleanSlot, lease: cur };
    }
    const ttl = decision.clamped_ttl_min;
    const nowMs = Date.now();
    const lease = {
      slot: cleanSlot,
      by: cleanBy,
      purpose: String(purpose || "testing").slice(0, 160),
      since: nowIso(),
      expires_at_ms: nowMs + ttl * 60_000,
    };
    data[cleanSlot] = lease;
    return { ok: true, status: 200, slot: cleanSlot, lease };
  });
}

export function releaseSlot(slot, { by = "", force = false, leasesFile } = {}) {
  const cleanSlot = String(slot || "").trim();
  const cleanBy = String(by || "").trim();
  if (!SLOT_ID_RE.test(cleanSlot)) throw Object.assign(new Error(`invalid slot id: ${slot}`), { status: 400, code: "invalid_slot" });
  const targetFile = leasesFile || defaultFleetCatalog().leasesFile;
  return withLeaseLock(targetFile, (data) => {
    const cur = data[cleanSlot];
    const relDecision = mobile_sandbox_decide_lease_release(
      Boolean(cur),
      Boolean(cleanBy),
      Boolean(cur && cur.by === cleanBy),
      Boolean(force),
    );
    if (relDecision === MobileSandboxLeaseReleaseDecision.RejectOwnerRequired) {
      return { ok: false, status: 409, error: "lease_owner_required", slot: cleanSlot, owner: cur?.by || "" };
    }
    if (relDecision === MobileSandboxLeaseReleaseDecision.AlreadyFree) {
      return { ok: true, status: 200, slot: cleanSlot, released: false, already_free: true };
    }
    if (relDecision === MobileSandboxLeaseReleaseDecision.RejectOwnerMismatch) {
      return { ok: false, status: 409, error: "lease_owner_mismatch", slot: cleanSlot, owner: cur.by };
    }
    delete data[cleanSlot];
    return { ok: true, status: 200, slot: cleanSlot, released: true };
  });
}

function overlayLeases(report, leasesFile) {
  const leases = loadLeases(leasesFile);
  return {
    ...report,
    slots: (report.slots || []).map((s) => {
      const lease = leases[s.slot] || null;
      const usage = lease
        ? `IN_USE(${lease.by}: ${lease.purpose})`
        : s.lease
          ? (s.active_conns > 0 ? `ACTIVE(${s.active_conns} conn)` : s._baseUsage || "IDLE")
          : s.usage;
      return { ...s, lease, usage };
    }),
  };
}

export function createVmFleetManager(opts = {}) {
  const cfg = { ...defaultFleetCatalog(opts), ...opts };
  const execFileImpl = opts.execFileImpl || execFileAsync;
  const fetchImpl = opts.fetchImpl || fetch;
  const useFastPools = opts.useFastPools !== undefined ? Boolean(opts.useFastPools) : !opts.execFileImpl;
  const statusCacheTtlMs = Math.max(0, Number(opts.statusCacheTtlMs || 0));
  const statusMaxStaleMs = opts.statusMaxStaleMs !== undefined
    ? Math.max(statusCacheTtlMs, Number(opts.statusMaxStaleMs || 0))
    : Math.max(30_000, statusCacheTtlMs * 2);
  const frameCacheMs = Math.max(0, Number(opts.frameCacheMs || 0));
  const backgroundRefreshMs = Math.max(0, Number(opts.backgroundRefreshMs || 0));
  const jailHostPaths = opts.jailHostPaths !== false;
  const filesDir = opts.filesDir || process.env.MOBILE_SANDBOX_FILES_DIR || path.join(cfg.vmToolsDir, "files");
  const artifactsDir = opts.artifactsDir || process.env.MOBILE_SANDBOX_ARTIFACTS_DIR || path.join(cfg.vmToolsDir, "artifacts");
  const directPortCooldownMs = Math.max(500, Number(opts.directPortCooldownMs || 15_000));
  const agentToken = (() => {
    if (opts.agentToken !== undefined) return String(opts.agentToken || "").trim();
    if (process.env.MOBILE_SANDBOX_AGENT_TOKEN) return String(process.env.MOBILE_SANDBOX_AGENT_TOKEN).trim();
    try {
      const p = path.join(cfg.vmToolsDir, "keys/vm-agent-token.txt");
      if (fs.existsSync(p)) return fs.readFileSync(p, "utf8").trim();
    } catch {}
    return "";
  })();
  const knownSlots = new Set([
    ...(cfg.androidProd || []).map((p) => p.slot),
    ...(cfg.androidPoolSlots || []).map((i) => `android-a${i}`),
    ...(cfg.iosHost?.slots || []),
    ...(cfg.macosHost?.slots || []),
    ...(cfg.win11VmIds || []).map((id) => `win11-${id}`),
    ...(cfg.linuxVms || []).map((v) => v.slot),
    ...(cfg.arm64Remote || []).map((r) => r.slot),
  ]);
  const lastViewportBySlot = new Map();
  const slotBaselines = new Map();
  const checkpointLocks = new Set();
  const procCpuSamples = new Map();
  const isDirectPortCooling = (map, slot) => {
    const st = map.get(slot);
    return Boolean(st && st.ok === false && Date.now() < st.retryAfter);
  };
  const markDirectPortFail = (map, slot) => {
    map.set(slot, { ok: false, retryAfter: Date.now() + directPortCooldownMs });
  };
  const markDirectPortOk = (map, slot) => {
    map.set(slot, { ok: true, retryAfter: 0 });
  };
  const agentHeaders = (withJson = false) => ({
    ...(withJson ? { "Content-Type": "application/json" } : {}),
    ...(agentToken ? { "X-Agent-Token": agentToken } : {}),
  });

  const iosDriver = opts.iosDriver || createX86SimDriver({
    sshPort: cfg.iosHost.sshPort,
    sshKeyPath: cfg.keyPath,
    hubUrl: cfg.iosHost.hubUrl,
    hubToken: cfg.iosHost.hubToken,
    hubTokenPath: cfg.iosHost.hubTokenPath,
    execFileImpl,
    fetchImpl,
  });
  const macosDriver = opts.macosDriver || createX86SimDriver({
    sshPort: cfg.macosHost.sshPort,
    sshKeyPath: cfg.keyPath,
    hubUrl: cfg.macosHost.hubUrl,
    hubToken: cfg.macosHost.hubToken,
    hubTokenPath: cfg.macosHost.hubTokenPath,
    env: cfg.macosHost.env,
    execFileImpl,
    fetchImpl,
  });

  // Persistent connection pools (zero per-call handshake / process fork overhead).
  const androidGrpcPool = new Map();
  const androidShellPool = new Map();
  const androidUiDaemonPool = new Map();
  const qmpPool = new Map();
  const vncPool = new Map();
  const sshShellPool = new Map();
  const winDirectPortState = new Map();
  const macDirectPortState = new Map();
  const linuxDirectPortState = new Map();
  const activeRecorders = new Map();
  const lastSnapshotElements = new Map();
  const frameEpochs = new Map();
  const frameCache = new Map();

  let cachedStatus = null;
  let cachedStatusAt = 0;
  let inflightStatus = null;
  let refreshTimer = null;
  let closed = false;

  const bumpEpoch = (slot) => {
    frameEpochs.set(slot, (frameEpochs.get(slot) || 0) + 1);
    for (const k of frameCache.keys()) {
      if (k.startsWith(`${slot}|`)) frameCache.delete(k);
    }
  };

  const getAndroidGrpc = (slot, target) => {
    let client = androidGrpcPool.get(slot);
    if (!client) {
      client = new EmulatorGrpcClient({
        grpcUrl: `http://127.0.0.1:${target.grpcPort}`,
        width: 540,
        height: 960,
        adbBin: cfg.adbBin,
        adbSerial: target.serial,
      });
      androidGrpcPool.set(slot, client);
    }
    return client;
  };

  const getAndroidShell = (slot, target) => {
    let sh = androidShellPool.get(slot);
    if (!sh) {
      sh = new PersistentAdbShell({ adbBin: cfg.adbBin, serial: target.serial, idleTimeoutMs: 60_000 });
      androidShellPool.set(slot, sh);
    }
    return sh;
  };

  const getAndroidUiDaemon = (slot) => {
    if (!useFastPools || !fastHierarchyEnabled()) return null;
    let d = androidUiDaemonPool.get(slot);
    if (!d) {
      d = new UiHierarchyDaemon({ idleTimeoutMs: 60_000 });
      androidUiDaemonPool.set(slot, d);
    }
    return d;
  };

  const getQmpClient = (slot, sockPath) => {
    let q = qmpPool.get(slot);
    if (!q) {
      q = new PersistentQmpClient(sockPath);
      qmpPool.set(slot, q);
    }
    return q;
  };

  const getVncClient = (slot, vncPort) => {
    let v = vncPool.get(slot);
    if (!v) {
      v = new PersistentVncClient({ host: "127.0.0.1", port: vncPort });
      vncPool.set(slot, v);
    }
    return v;
  };

  const getSshShell = (slot, target) => {
    let sh = sshShellPool.get(slot);
    if (!sh) {
      sh = new PersistentSshShell({
        host: "127.0.0.1",
        port: target.sshPort,
        user: target.sshUser,
        keyPath: cfg.keyPath,
        isWindows: target.platform === "windows",
      });
      sshShellPool.set(slot, sh);
    }
    return sh;
  };

  const qemuUnitOrPid = (unitInfo, instDir) => {
    if (unitInfo && unitInfo.state === "active" && unitInfo.pid) return unitInfo;
    try {
      const pid = Number(fs.readFileSync(path.join(instDir, "qemu.pid"), "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        process.kill(pid, 0);
        return { state: "running*", pid };
      }
    } catch {}
    return unitInfo || { state: "unknown", pid: null };
  };

  const computeFleetStatus = async () => {
    // Collect all local systemd unit names to query in ONE single batched fork.
    const units = [
      ...cfg.androidProd.map((p) => p.unit),
      ...cfg.androidPoolSlots.map((idx) => `vm-android@${idx}.service`),
      ...cfg.win11VmIds.map((vmid) => `vm-pool@${vmid}.service`),
      ...cfg.linuxVms.map((lv) => `vm-pool@${lv.vmid}.service`),
    ];
    // Capture socket connections before any SSH probes so self-probes are never counted.
    const ssRes = await runCmd("ss", ["-Htnp", "state", "established"], { execFileImpl });
    const [sysRes, psRes, adbRes, msHealth, iosList, iosPool, macList] = await Promise.all([
      units.length ? runCmd("systemctl", ["--user", "show", ...units, "-p", "Id", "-p", "ActiveState", "-p", "MainPID"], { execFileImpl }) : Promise.resolve({ ok: false, stdout: "" }),
      runCmd("ps", ["-eo", "pid=,ppid=,pcpu=,rss="], { execFileImpl }),
      fs.existsSync(cfg.adbBin) ? runCmd(cfg.adbBin, ["devices"], { execFileImpl }) : Promise.resolve({ ok: false, stdout: "" }),
      fetchImpl(`${cfg.mobileSandboxUrl}/health`, { signal: AbortSignal.timeout(2000) }).then((r) => r.json()).catch(() => null),
      iosDriver.listDevices().catch(() => ({ phones: [] })),
      iosDriver.poolStatus(cfg.iosHost.pool).catch(() => ({ members: [] })),
      macosDriver.listDevices().catch(() => ({ phones: [] })),
    ]);

    const unitMap = parseSystemdBatch(sysRes.stdout, units);
    const unitOf = (u) => unitMap.get(u) || { state: "unknown", pid: null };
    const estab = parseEstablishedCounts(ssRes.stdout);
    const psOut = psRes.stdout;
    const useProcInstantCpu = !opts.execFileImpl && process.platform === "linux";
    const localPidEntries = [];
    if (useProcInstantCpu) {
      const addEntry = (key, pid) => {
        if (!pid || pid <= 0) return;
        const { pids } = collectTreePids(psOut, pid);
        const psSt = sumProcTreeStats(psOut, pid);
        localPidEntries.push({ key, pid, pids, psCpu: psSt.cpu_pct });
      };
      for (const p of cfg.androidProd) addEntry(p.slot, unitOf(p.unit).pid);
      for (const idx of cfg.androidPoolSlots) addEntry(`android-a${idx}`, unitOf(`vm-android@${idx}.service`).pid);
      for (const vmid of cfg.win11VmIds) {
        const inst = path.join(cfg.vmToolsDir, `instances/vm-${vmid}`);
        if (fs.existsSync(inst)) addEntry(`win11-${vmid}`, qemuUnitOrPid(unitOf(`vm-pool@${vmid}.service`), inst).pid);
      }
      for (const lv of cfg.linuxVms) {
        const inst = path.join(cfg.vmToolsDir, `instances/vm-${lv.vmid}`);
        if (fs.existsSync(inst)) addEntry(lv.slot, qemuUnitOrPid(unitOf(`vm-pool@${lv.vmid}.service`), inst).pid);
      }
    }
    const instantCpuBySlot = new Map();
    if (useProcInstantCpu && localPidEntries.length > 0) {
      const needColdDelta = localPidEntries.some((e) => !procCpuSamples.has(e.key) && e.psCpu >= 100);
      const t0 = Date.now();
      for (const e of localPidEntries) {
        const pct = sampleInstantCpuPct(e.key, e.pids, procCpuSamples, t0);
        if (pct !== null) instantCpuBySlot.set(e.key, pct);
      }
      if (needColdDelta) {
        await new Promise((r) => setTimeout(r, 120));
        const t1 = Date.now();
        for (const e of localPidEntries) {
          if (!instantCpuBySlot.has(e.key)) {
            const pct = sampleInstantCpuPct(e.key, e.pids, procCpuSamples, t1);
            if (pct !== null) instantCpuBySlot.set(e.key, pct);
          }
        }
      }
    }
    const procTreeStatsFor = (slotName, pid) => {
      const st = sumProcTreeStats(psOut, pid);
      if (instantCpuBySlot.has(slotName)) return { ...st, cpu_pct: instantCpuBySlot.get(slotName) };
      return st;
    };
    const leases = loadLeases(cfg.leasesFile);
    const adbOnline = new Set(
      adbRes.stdout.split("\n").slice(1).map((l) => l.trim().split(/\s+/)).filter((p) => p[1] === "device").map((p) => p[0]),
    );
    const msSlots = new Map((msHealth?.slots || []).map((s) => [s.phone_id, s]));
    const iosMap = new Map((iosList.phones || []).map((p) => [p.name, p]));
    const iosPoolMap = new Map((iosPool.members || []).map((m) => [m.phone, m]));
    const macMap = new Map((macList.phones || []).map((p) => [p.name, p]));

    const slots = [];
    const pushSlot = ({ slot, host, platform, os: osName, unit, state, cpu_pct, ram_mib, ports = [], endpoint, extra = "" }) => {
      const active_conns = ports.reduce((acc, p) => acc + (estab.get(p) || 0), 0);
      const lease = leases[slot] || null;
      const isOnline = ["active", "running", "running*", "ready"].includes(state);
      const cpuTenths = Math.floor(Math.max(0, Math.min(2_000_000, Number(cpu_pct || 0))) * 10);
      const usageClass = mobile_sandbox_classify_slot_usage(isOnline, Boolean(lease), Boolean(extra), active_conns, cpuTenths);
      let baseUsage = state.toUpperCase();
      if (active_conns > 0) baseUsage = `ACTIVE(${active_conns} conn)`;
      else if (extra) baseUsage = extra;
      else if (isOnline && cpuTenths >= 1200) baseUsage = `BUSY(${Math.round(cpu_pct)}% CPU)`;
      else if (isOnline) baseUsage = "IDLE";
      const usage = usageClass === MobileSandboxSlotUsageClass.Leased
        ? `IN_USE(${lease.by}: ${lease.purpose})`
        : usageClass === MobileSandboxSlotUsageClass.ActiveConn
          ? `ACTIVE(${active_conns} conn)`
          : usageClass === MobileSandboxSlotUsageClass.ExtraLabel
            ? extra
            : usageClass === MobileSandboxSlotUsageClass.BusyCpu
              ? `BUSY(${Math.round(cpu_pct)}% CPU)`
              : usageClass === MobileSandboxSlotUsageClass.Idle
                ? "IDLE"
                : state.toUpperCase();
      slots.push({ slot, host, platform, os: osName, unit, state, cpu_pct, ram_mib, active_conns, lease, usage, endpoint, _baseUsage: baseUsage });
    };

    const hostLabel = cfg.hostName || os.hostname();
    for (const p of cfg.androidProd) {
      const u = unitOf(p.unit);
      const st = procTreeStatsFor(p.slot, u.pid);
      const vmState = msSlots.get(p.id)?.vm_state || (adbOnline.has(`emulator-${p.adbPort}`) ? "ONLINE" : "");
      const tag = String(p.label || "MANAGED");
      pushSlot({
        slot: p.slot, host: hostLabel, platform: "android", os: p.os, unit: p.unit, state: u.state,
        ...st, endpoint: `adb:${p.adbPort} grpc:${p.grpcPort}`, extra: vmState ? `${tag}(${vmState})` : tag,
      });
    }

    for (const idx of cfg.androidPoolSlots) {
      const adbP = 5568 + 2 * idx, grpcP = 8568 + 2 * idx;
      const unit = `vm-android@${idx}.service`;
      const u = unitOf(unit);
      const avdDir = path.join(cfg.vmToolsDir, `android-avd/pool_android16_${idx}.avd`);
      if (u.state === "inactive" && !fs.existsSync(avdDir)) continue;
      const st = procTreeStatsFor(`android-a${idx}`, u.pid);
      const extra = adbOnline.has(`emulator-${adbP}`) ? "" : (u.state === "active" ? "BOOTING" : "");
      pushSlot({
        slot: `android-a${idx}`, host: hostLabel, platform: "android", os: "Android 16.1 (36.1)", unit, state: u.state,
        ...st, ports: [grpcP], endpoint: `adb:${adbP} grpc:${grpcP}`, extra,
      });
    }

    for (const name of cfg.iosHost.slots) {
      const dev = iosMap.get(name) || {};
      const pl = iosPoolMap.get(name) || {};
      const extra = pl.holder ? `POOL_TAKEN(${pl.holder})` : "";
      pushSlot({
        slot: name, host: `${hostLabel}(vm-13)`, platform: "ios",
        os: `${dev.os || "iOS 27.2"} ${dev.model || "iPhone 17 Pro"}`,
        unit: "vm-13:x86sim-pool", state: dev.state || "offline",
        cpu_pct: Math.round(Number(dev.cpu_pct || 0) * 10) / 10,
        ram_mib: Math.round(Number(dev.memory_mb || 0)),
        endpoint: `hub:7380 phone=${name}`, extra,
      });
    }

    for (const name of cfg.macosHost.slots) {
      const dev = macMap.get(name) || {};
      pushSlot({
        slot: name, host: `${hostLabel}(vm-14)`, platform: "macos",
        os: `${dev.os || "macOS 27.3.1"} M1`,
        unit: "vm-14:x86sim-macos", state: dev.state || "offline",
        cpu_pct: Math.round(Number(dev.cpu_pct || 0) * 10) / 10,
        ram_mib: Math.round(Number(dev.memory_mb || 0)),
        endpoint: `hub:7381 phone=${name}`,
      });
    }

    for (const vmid of cfg.win11VmIds) {
      const inst = path.join(cfg.vmToolsDir, `instances/vm-${vmid}`);
      if (!fs.existsSync(inst)) continue;
      const unit = `vm-pool@${vmid}.service`;
      const u = qemuUnitOrPid(unitOf(unit), inst);
      const st = procTreeStatsFor(`win11-${vmid}`, u.pid);
      const sshP = 22200 + vmid, rdpP = 33900 + vmid, vncP = 5900 + vmid;
      pushSlot({
        slot: `win11-${vmid}`, host: hostLabel, platform: "windows", os: "Win11 24H2 LTSC", unit, state: u.state,
        ...st, ports: [sshP, rdpP, vncP], endpoint: `ssh:${sshP} rdp:${rdpP} vnc:${vncP}`,
      });
    }

    for (const lv of cfg.linuxVms) {
      const inst = path.join(cfg.vmToolsDir, `instances/vm-${lv.vmid}`);
      if (!fs.existsSync(inst)) continue;
      const unit = `vm-pool@${lv.vmid}.service`;
      const u = qemuUnitOrPid(unitOf(unit), inst);
      const st = procTreeStatsFor(lv.slot, u.pid);
      const sshP = 22200 + lv.vmid, rdpP = 33900 + lv.vmid, vncP = 5900 + lv.vmid;
      pushSlot({
        slot: lv.slot, host: hostLabel, platform: "linux", os: lv.os, unit, state: u.state,
        ...st, ports: [sshP, rdpP, vncP], endpoint: `ssh:${sshP} rdp:${rdpP} vnc:${vncP}`, extra: lv.role,
      });
    }

    for (const arm of cfg.arm64Remote) {
      pushSlot({
        slot: arm.slot, host: arm.host, platform: "linux", os: "Debian 12 aarch64", unit: arm.unit,
        state: "remote", cpu_pct: 0, ram_mib: 0, endpoint: arm.endpoint, extra: "REMOTE_MANAGED",
      });
    }

    const summary = {};
    for (const p of VM_PLATFORMS) summary[p] = slots.filter((s) => s.platform === p).length;
    const report = {
      ok: true,
      timestamp: nowIso(),
      leases_file: cfg.leasesFile,
      platforms: VM_PLATFORMS,
      summary,
      total: slots.length,
      slots,
      cached: false,
      transports: {
        ios: iosList.transport || "none",
        macos: macList.transport || "none",
      },
    };
    cachedStatus = report;
    cachedStatusAt = Date.now();
    return report;
  };

  const refreshStatus = () => {
    if (!inflightStatus) {
      inflightStatus = computeFleetStatus().finally(() => { inflightStatus = null; });
    }
    return inflightStatus;
  };

  const sanitizeReport = (r, isCached) => ({
    ...r,
    cached: isCached,
    slots: r.slots.map(({ _baseUsage, ...rest }) => rest),
  });

  let lastStatusReadAt = Date.now();
  const getFleetStatus = async ({ fresh = false } = {}) => {
    const now = Date.now();
    lastStatusReadAt = now;
    const ageMs = cachedStatus ? Math.trunc(now - cachedStatusAt) : -1;
    const cacheDecision = mobile_sandbox_decide_status_cache(
      Boolean(cachedStatus),
      BigInt(ageMs),
      Boolean(fresh),
      BigInt(Math.trunc(statusCacheTtlMs)),
      BigInt(Math.trunc(statusMaxStaleMs)),
    );
    if (cacheDecision !== MobileSandboxStatusCacheDecision.SyncRefresh) {
      if (cacheDecision === MobileSandboxStatusCacheDecision.StaleWhileRevalidate && !closed) {
        refreshStatus().catch(() => {});
      }
      return sanitizeReport(overlayLeases(cachedStatus, cfg.leasesFile), true);
    }
    return sanitizeReport(await refreshStatus(), false);
  };

  if (backgroundRefreshMs > 0) {
    refreshStatus().catch(() => {});
    const activeWindowMs = Math.max(15_000, backgroundRefreshMs * 6);
    refreshTimer = setInterval(() => {
      if (!closed && Date.now() - lastStatusReadAt < activeWindowMs) refreshStatus().catch(() => {});
    }, backgroundRefreshMs);
    refreshTimer.unref?.();
  }

  const resolveSlotTarget = (slot) => {
    const s = String(slot || "").trim();
    if (!SLOT_ID_RE.test(s)) throw Object.assign(new Error(`invalid slot: ${slot}`), { status: 400, code: "invalid_slot" });
    if (s.startsWith("ios-")) return { platform: "ios", phone: s, driver: iosDriver };
    const macM = /^macos-(\d+)$/.exec(s);
    if (macM) {
      return {
        platform: "macos",
        phone: s,
        driver: macosDriver,
        agentPort: 17780 + Number(macM[1]),
        hostSshPort: cfg.macosHost.sshPort,
      };
    }
    if (s.startsWith("macos-")) return { platform: "macos", phone: s, driver: macosDriver, agentPort: 0, hostSshPort: cfg.macosHost.sshPort };
    const winM = /^win11-(\d+)$/.exec(s);
    if (winM) {
      const id = Number(winM[1]);
      return {
        platform: "windows",
        vmid: id,
        sshPort: 22200 + id,
        vncPort: 5900 + id,
        sshUser: cfg.winSshUser || "Administrator",
        qmpSock: path.join(cfg.vmToolsDir, `instances/vm-${id}/qmp.sock`),
      };
    }
    const linM = /^linux-(\d+)$/.exec(s);
    if (linM) {
      const id = Number(linM[1]);
      const lv = (cfg.linuxVms || []).find((x) => x.vmid === id);
      return {
        platform: "linux",
        vmid: id,
        sshPort: 22200 + id,
        vncPort: 5900 + id,
        sshUser: cfg.sshUser || "tiger",
        isHostVm: Boolean(lv?.role),
        role: lv?.role || "",
        qmpSock: path.join(cfg.vmToolsDir, `instances/vm-${id}/qmp.sock`),
      };
    }
    const armR = (cfg.arm64Remote || []).find((r) => r.slot === s);
    if (armR) {
      throw Object.assign(
        new Error(`slot ${s} is managed remotely on ${armR.host} (${armR.endpoint}); direct local gateway actions are unsupported`),
        { status: 501, code: "remote_slot_not_directly_controlled", host: armR.host, endpoint: armR.endpoint },
      );
    }
    const andPoolM = /^android-a(\d+)$/.exec(s);
    if (andPoolM) {
      const idx = Number(andPoolM[1]);
      return { platform: "android", serial: `emulator-${5568 + 2 * idx}`, grpcPort: 8568 + 2 * idx };
    }
    const andProd = cfg.androidProd.find((p) => p.slot === s);
    if (andProd) return { platform: "android", serial: `emulator-${andProd.adbPort}`, grpcPort: andProd.grpcPort };
    throw Object.assign(new Error(`unknown slot: ${slot}`), { status: 404, code: "slot_not_found" });
  };

  const captureSlotFrame = async (slot, { format = "png", width = 0, height = 0, fresh = false, settle = false, source = "auto", som = false } = {}) => {
    const t = resolveSlotTarget(slot);
    const fmt = (format === "jpeg" || format === "rgb888") ? format : "png";
    const w = width > 0 ? Math.min(2560, Math.trunc(Number(width))) : 0;
    const h = height > 0 ? Math.min(1600, Math.trunc(Number(height))) : 0;
    const epoch = frameEpochs.get(slot) || 0;
    const cacheKey = `${slot}|${fmt}|${w}x${h}`;

    let frame = null;
    if (!fresh && frameCacheMs > 0) {
      const hit = frameCache.get(cacheKey);
      if (hit && hit.epoch === epoch && Date.now() - hit.at <= frameCacheMs) {
        frame = { ...hit.frame, cached: true };
      }
    }

    if (!frame) {
      if (t.platform === "ios" || t.platform === "macos") {
        const xFmt = fmt === "jpeg" ? "jpeg" : "png";
        const buf = await t.driver.screenshot(t.phone, { format: xFmt, settle: Boolean(settle) });
        frame = {
          buffer: buf,
          format: xFmt,
          contentType: xFmt === "jpeg" ? "image/jpeg" : "image/png",
          cached: false,
          transport: t.driver.hubFastPath ? "x86sim-hub-mcp" : "x86sim-cli",
        };
      } else if (t.platform === "windows" || t.platform === "linux") {
        const dFmt = fmt === "rgb888" ? "rgb888" : "png";
        let captured = null;
        if (useFastPools && source !== "qmp" && t.vncPort) {
          try {
            const vnc = getVncClient(slot, t.vncPort);
            captured = await vnc.capture({ format: dFmt, width: w, height: h, waitDirtyMs: fresh ? 15 : 0 });
            captured.transport = "vnc-rfb";
          } catch {}
        }
        if (!captured) {
          if (useFastPools) {
            const qmp = getQmpClient(slot, t.qmpSock);
            captured = await qmp.capture({ format: dFmt, width: w, height: h });
            captured.transport = "qmp-persistent";
          } else {
            const sockDir = path.dirname(t.qmpSock);
            const png = await qmpScreenshotPng(t.qmpSock, { ...(fs.existsSync(sockDir) ? { tmpDir: sockDir } : {}), width: w, height: h });
            captured = { buffer: png, format: "png", cached: false, transport: "qmp" };
          }
        }
        frame = {
          buffer: captured.buffer,
          width: captured.width || 0,
          height: captured.height || 0,
          format: dFmt,
          contentType: dFmt === "rgb888" ? "application/octet-stream" : "image/png",
          cached: Boolean(captured.cached),
          transport: captured.transport,
        };
      } else if (t.platform === "android") {
        if (useFastPools && t.grpcPort) {
          try {
            const grpc = getAndroidGrpc(slot, t);
            const gw = w || 540, gh = h || 960;
            const fmtCode = fmt === "rgb888" ? 2 : 0;
            const buf = await grpc.getScreenshot({ width: gw, height: gh, format: fmtCode });
            frame = {
              buffer: buf,
              width: gw,
              height: gh,
              format: fmtCode === 2 ? "rgb888" : "png",
              contentType: fmtCode === 2 ? "application/octet-stream" : "image/png",
              cached: false,
              transport: "android-grpc",
            };
          } catch {}
        }
        if (!frame) {
          const { stdout } = await execFileImpl(cfg.adbBin, ["-s", t.serial, "exec-out", "screencap", "-p"], {
            encoding: "buffer", timeout: 15_000, maxBuffer: 16 * 1024 * 1024,
          });
          if (!Buffer.isBuffer(stdout) || stdout.length < 32) throw new Error("empty Android screencap");
          frame = { buffer: stdout, format: "png", contentType: "image/png", cached: false, transport: "adb-screencap" };
        }
      } else {
        throw Object.assign(new Error(`screenshot unsupported for ${slot}`), { status: 400, code: "unsupported_platform" });
      }
      if (!frame.width || !frame.height) {
        const dims = probeImageDimensions(frame.buffer, frame.format);
        if (dims.width && dims.height) {
          frame.width = dims.width;
          frame.height = dims.height;
        }
      }
      frame.frame_hash = computeFrameHash(frame.buffer);
      frame.viewport = resolveSlotViewport(t.platform, {
        lastViewport: lastViewportBySlot.get(slot),
        pixelWidth: frame.width || 0,
        pixelHeight: frame.height || 0,
      });
      if (frameCacheMs > 0 && (frameEpochs.get(slot) || 0) === epoch) {
        frameCache.set(cacheKey, { at: Date.now(), epoch, frame });
      }
    }

    if (som && frame.format === "png") {
      let els = lastSnapshotElements.get(slot);
      if (!Array.isArray(els) || !els.length) {
        const snap = await execSlotAction(slot, { action: "snapshot", max: 60 }).catch(() => null);
        els = Array.isArray(snap?.elements) ? snap.elements : [];
      }
      const annotated = renderCrossPlatformSom(frame.buffer, els, frame.viewport);
      return { ...frame, buffer: annotated, som: true, som_count: els.length, frame_hash: computeFrameHash(annotated) };
    }
    return frame;
  };

  const captureSlotScreenshot = async (slot, opts = {}) => (await captureSlotFrame(slot, opts)).buffer;

  const winDesktopCall = async (slot, target, method, route, body = null, { timeoutMs = 12_000 } = {}) => {
    const directPort = 17700 + Number(target.vmid || 0);
    if (directPort > 17700 && !isDirectPortCooling(winDirectPortState, slot)) {
      try {
        const res = await fetchImpl(`http://127.0.0.1:${directPort}${route}`, {
          method,
          headers: agentHeaders(body !== null),
          ...(body !== null ? { body: JSON.stringify(body) } : {}),
          signal: AbortSignal.timeout(timeoutMs),
        });
        markDirectPortOk(winDirectPortState, slot);
        const parsed = await res.json();
        return {
          ...parsed,
          ...(res.status >= 400 && parsed?.status === undefined ? { status: res.status } : {}),
          transport: "win-agent-http",
        };
      } catch (err) {
        const code = err?.cause?.code || err?.code || "";
        if (code === "ECONNREFUSED" || code === "ECONNRESET" || /fetch failed/i.test(String(err?.message || ""))) {
          markDirectPortFail(winDirectPortState, slot);
        }
      }
    }
    const bodyB64 = body !== null ? Buffer.from(JSON.stringify(body), "utf8").toString("base64") : "";
    const tokHdr = agentToken ? `$req.Headers.Add("X-Agent-Token", ${JSON.stringify(agentToken)})` : "";
    const ps = [
      `$req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:17777${route}")`,
      `$req.Method = "${method}"`,
      `$req.Timeout = ${Math.max(2000, timeoutMs)}`,
      tokHdr,
      bodyB64
        ? `$req.ContentType = "application/json; charset=utf-8"; $b = [Convert]::FromBase64String("${bodyB64}"); $req.ContentLength = $b.Length; $s = $req.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close()`
        : "",
      `try { $resp = $req.GetResponse() } catch [System.Net.WebException] { if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw } }`,
      `$ms = New-Object System.IO.MemoryStream; $resp.GetResponseStream().CopyTo($ms); $resp.Close()`,
      `[Console]::Out.WriteLine("__WINAGENT_B64__" + [Convert]::ToBase64String($ms.ToArray()))`,
    ].filter(Boolean).join("; ");
    const out = useFastPools
      ? await getSshShell(slot, target).exec(ps, { timeoutMs: timeoutMs + 5000 })
      : await sshExec({ host: "127.0.0.1", port: target.sshPort, user: target.sshUser, keyPath: cfg.keyPath, command: `powershell -NoProfile -Command ${shellQuote(ps)}`, timeoutMs: timeoutMs + 5000, execFileImpl });
    const m = /__WINAGENT_B64__([A-Za-z0-9+/=]+)/.exec(String(out.stdout || ""));
    if (!m) {
      throw new Error(`Windows Session-1 Desktop Agent unreachable on ${slot}: ${(out.stderr || out.stdout || "").trim().slice(0, 200)}`);
    }
    const parsed = JSON.parse(Buffer.from(m[1], "base64").toString("utf8") || "{}");
    return { ...parsed, transport: "win-agent-ssh" };
  };

  const linuxDesktopCall = async (slot, target, method, route, body = null, { timeoutMs = 12_000 } = {}) => {
    if (!useFastPools && !opts.linuxDesktopPreferAgent) return null;
    const directPort = target?.vmid ? 17700 + Number(target.vmid) : 0;
    if (directPort <= 17700 || isDirectPortCooling(linuxDirectPortState, slot)) return null;
    try {
      const res = await fetchImpl(`http://127.0.0.1:${directPort}${route}`, {
        method,
        headers: agentHeaders(body !== null),
        ...(body !== null ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(timeoutMs),
      });
      markDirectPortOk(linuxDirectPortState, slot);
      const parsed = await res.json();
      return {
        ...parsed,
        ...(res.status >= 400 && parsed?.status === undefined ? { status: res.status } : {}),
        transport: "linux-agent-http",
      };
    } catch (err) {
      const code = err?.cause?.code || err?.code || "";
      if (code === "ECONNREFUSED" || code === "ECONNRESET" || /fetch failed/i.test(String(err?.message || ""))) {
        markDirectPortFail(linuxDirectPortState, slot);
      }
      return null;
    }
  };

  const linuxUiCall = async (slot, target, argv, { timeoutMs = 12_000 } = {}) => {
    const argStr = argv.map(shellQuote).join(" ");
    const cmd = `for bin in "$HOME/.local/bin/vm-linux-ui.py" /usr/local/bin/vm-linux-ui.py; do [ -x "$bin" ] && exec "$bin" ${argStr}; done; echo '{"ok":false,"error":"vm_linux_ui_not_found"}'`;
    const out = useFastPools
      ? await getSshShell(slot, target).exec(cmd, { timeoutMs })
      : await sshExec({ host: "127.0.0.1", port: target.sshPort, user: target.sshUser, keyPath: cfg.keyPath, command: cmd, timeoutMs, execFileImpl });
    const txt = String(out.stdout || "").trim();
    const jsonStart = txt.indexOf("{");
    if (jsonStart < 0) throw new Error(`Linux UI helper failed on ${slot}: ${(out.stderr || txt).slice(0, 200)}`);
    const parsed = JSON.parse(txt.slice(jsonStart));
    return { ...parsed, transport: "linux-ui-ssh" };
  };

  const macosDesktopCall = async (slot, target, method, route, body = null, { timeoutMs = 10_000 } = {}) => {
    const port = Number(target.agentPort || 0);
    if (!port) throw new Error(`no macOS agent port configured for ${slot}`);
    if (!isDirectPortCooling(macDirectPortState, slot)) {
      try {
        const res = await fetchImpl(`http://127.0.0.1:${port}${route}`, {
          method,
          headers: agentHeaders(body !== null),
          ...(body !== null ? { body: JSON.stringify(body) } : {}),
          signal: AbortSignal.timeout(timeoutMs),
        });
        markDirectPortOk(macDirectPortState, slot);
        const parsed = await res.json();
        return {
          ...parsed,
          ...(res.status >= 400 && parsed?.status === undefined ? { status: res.status } : {}),
          transport: "macos-agent-http",
        };
      } catch (err) {
        const code = err?.cause?.code || err?.code || "";
        if (code === "ECONNREFUSED" || code === "ECONNRESET" || /fetch failed/i.test(String(err?.message || ""))) {
          markDirectPortFail(macDirectPortState, slot);
        }
      }
    }
    if (!useFastPools && !opts.macosAgentPreferSsh) throw new Error("macos agent unavailable in non-pool mode");
    const hostTarget = { sshPort: target.hostSshPort || cfg.macosHost.sshPort, sshUser: "tiger", platform: "linux" };
    const urlStr = `http://127.0.0.1:${port}${route}`;
    const tokFlag = agentToken ? `-H ${shellQuote(`X-Agent-Token: ${agentToken}`)} ` : "";
    const cmd = body !== null
      ? `printf '%s' ${shellQuote(Buffer.from(JSON.stringify(body), "utf8").toString("base64"))} | base64 -d | curl -sS --max-time ${Math.max(3, Math.ceil(timeoutMs / 1000))} -X ${method} ${tokFlag}-H 'Content-Type: application/json' --data-binary @- ${shellQuote(urlStr)}`
      : `curl -sS --max-time ${Math.max(3, Math.ceil(timeoutMs / 1000))} -X ${method} ${tokFlag}${shellQuote(urlStr)}`;
    const out = useFastPools
      ? await getSshShell("macos-host", hostTarget).exec(cmd, { timeoutMs: timeoutMs + 3000 })
      : await sshExec({ host: "127.0.0.1", port: hostTarget.sshPort, user: "tiger", keyPath: cfg.keyPath, command: cmd, timeoutMs: timeoutMs + 3000, execFileImpl });
    const txt = String(out.stdout || "").trim();
    const jStart = txt.indexOf("{");
    if (jStart < 0) throw new Error(`macOS Desktop Agent unreachable on ${slot}:${port}`);
    const parsed = JSON.parse(txt.slice(jStart));
    return { ...parsed, transport: "macos-agent-ssh" };
  };

  const stopRecorder = async (slot) => {
    const rec = activeRecorders.get(slot);
    if (!rec) return { ok: true, slot, recording: false, already_stopped: true };
    rec.stopped = true;
    if (rec.timer) { clearInterval(rec.timer); rec.timer = null; }
    if (rec.maxTimer) { clearTimeout(rec.maxTimer); rec.maxTimer = null; }
    activeRecorders.delete(slot);
    try { rec.proc.stdin.end(); } catch {}
    await new Promise((resolve) => {
      let done = false;
      const fin = () => { if (!done) { done = true; clearTimeout(killT); resolve(); } };
      const killT = setTimeout(() => { try { rec.proc.kill("SIGKILL"); } catch {} fin(); }, 5000);
      rec.proc.once("close", fin);
      rec.proc.once("error", fin);
      if (rec.proc.exitCode !== null) fin();
    });
    let bytes = 0;
    try { bytes = fs.statSync(rec.outPath).size; } catch {}
    return {
      ok: bytes > 0,
      slot,
      recording: false,
      path: rec.outPath,
      frames: rec.frames,
      fps: rec.fps,
      duration_ms: Date.now() - rec.startedAt,
      bytes,
    };
  };

  const handleRecord = async (slot, { subaction = "status", out = "", fps = 5, max_secs = 30 } = {}) => {
    const sub = String(subaction || "status").toLowerCase();
    if (sub === "status") {
      const rec = activeRecorders.get(slot);
      if (!rec) return { ok: true, slot, recording: false };
      return { ok: true, slot, recording: true, path: rec.outPath, frames: rec.frames, fps: rec.fps, elapsed_ms: Date.now() - rec.startedAt };
    }
    if (sub === "stop") return await stopRecorder(slot);
    if (sub !== "start") throw Object.assign(new Error(`invalid record subaction: ${subaction}`), { status: 400, code: "invalid_action" });
    const cleanFps = Math.max(1, Math.min(15, Math.trunc(Number(fps) || 5)));
    const maxSec = Math.max(2, Math.min(120, Math.trunc(Number(max_secs) || 30)));
    fs.mkdirSync(artifactsDir, { recursive: true });
    let outPath;
    if (out) {
      if (jailHostPaths) {
        const j = resolveJailedHostPath(String(out), artifactsDir, { allowMissing: true });
        if (!j.ok) throw Object.assign(new Error(j.message || "record output escapes artifacts dir"), { status: j.status || 403, code: j.error || "forbidden_path" });
        outPath = j.path;
      } else {
        outPath = path.resolve(String(out));
      }
    } else {
      outPath = path.join(artifactsDir, `rec-${slot}-${Date.now()}.mp4`);
    }
    if (!outPath.endsWith(".mp4")) throw Object.assign(new Error("record output must end with .mp4"), { status: 400, code: "invalid_path" });
    const ffmpegBin = opts.ffmpegBin || findFfmpegBin();
    if (!ffmpegBin) throw Object.assign(new Error("ffmpeg binary not found on host"), { status: 503, code: "ffmpeg_unavailable" });
    if (activeRecorders.has(slot)) await stopRecorder(slot);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    const firstFrame = await captureSlotFrame(slot, { format: "png", fresh: true, settle: false });
    const proc = (opts.spawnImpl || spawn)(ffmpegBin, [
      "-y", "-loglevel", "error",
      "-f", "image2pipe", "-vcodec", "png", "-r", String(cleanFps), "-i", "pipe:0",
      "-vf", "scale=trunc(iw/2)*2:trunc(ih/2)*2",
      "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
      outPath,
    ], { stdio: ["pipe", "ignore", "pipe"] });
    proc.stdin.on("error", () => {});
    const rec = {
      slot, proc, outPath, fps: cleanFps, frames: 0, startedAt: Date.now(), stopped: false, busy: false, timer: null, maxTimer: null,
    };
    const pushFrame = async (buf) => {
      if (rec.stopped || proc.exitCode !== null || proc.stdin.destroyed) return;
      try {
        proc.stdin.write(buf);
        rec.frames += 1;
      } catch {}
    };
    await pushFrame(firstFrame.buffer);
    rec.timer = setInterval(async () => {
      if (rec.stopped || rec.busy || closed) return;
      rec.busy = true;
      try {
        const f = await captureSlotFrame(slot, { format: "png", fresh: true, settle: false });
        await pushFrame(f.buffer);
      } catch {} finally {
        rec.busy = false;
      }
    }, Math.max(50, Math.round(1000 / cleanFps)));
    rec.timer.unref?.();
    rec.maxTimer = setTimeout(() => { stopRecorder(slot).catch(() => {}); }, maxSec * 1000);
    rec.maxTimer.unref?.();
    activeRecorders.set(slot, rec);
    return { ok: true, slot, recording: true, path: outPath, fps: cleanFps, max_secs: maxSec };
  };

  const atomicCopyFile = async (src, dst) => {
    const tmp = `${dst}.${process.pid}.${Date.now()}.tmp`;
    try {
      await fs.promises.copyFile(src, tmp, fs.constants.COPYFILE_FICLONE);
    } catch {
      await fs.promises.copyFile(src, tmp);
    }
    await fs.promises.rename(tmp, dst);
  };

  const waitForDesktopReady = async (slot, target, { timeoutMs = 60_000 } = {}) => {
    const start = Date.now();
    const deadline = start + Math.max(2000, Math.min(120_000, Number(timeoutMs) || 60_000));
    const directPort = 17700 + Number(target.vmid || 0);
    while (Date.now() < deadline) {
      try {
        const res = await fetchImpl(`http://127.0.0.1:${directPort}/health`, {
          headers: agentHeaders(false),
          signal: AbortSignal.timeout(2000),
        });
        if (res.ok) {
          const j = await res.json().catch(() => null);
          if (j?.ok) {
            if (target.platform === "windows") markDirectPortOk(winDirectPortState, slot);
            else markDirectPortOk(linuxDirectPortState, slot);
            return { ready: true, ready_ms: Date.now() - start, health: j };
          }
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 800));
    }
    return { ready: false, ready_ms: Date.now() - start };
  };

  const handleDesktopCheckpoint = async (slot, target, { subaction = "list", name = "", wait_ready = true, ready_timeout_ms = 60_000 } = {}) => {
    const act = String(subaction || "list").toLowerCase();
    const instDir = path.join(cfg.vmToolsDir, `instances/vm-${target.vmid}`);
    const cpRoot = path.join(instDir, "checkpoints");
    if (act === "list") {
      if (!fs.existsSync(cpRoot)) return { ok: true, slot, platform: target.platform, checkpoints: [] };
      const names = fs.readdirSync(cpRoot).filter((d) => fs.statSync(path.join(cpRoot, d)).isDirectory()).sort();
      const checkpoints = names.map((n) => {
        const dir = path.join(cpRoot, n);
        let meta = {};
        try { meta = JSON.parse(fs.readFileSync(path.join(dir, "meta.json"), "utf8")); } catch {}
        let bytes = 0;
        try { bytes = fs.statSync(path.join(dir, "disk.qcow2")).size; } catch {}
        return { name: n, bytes, qmp_frozen: Boolean(meta.qmp_frozen), created_at: meta.created_at || null };
      });
      return { ok: true, slot, platform: target.platform, count: checkpoints.length, checkpoints };
    }
    const cleanName = String(name || "").trim();
    if (!CHECKPOINT_NAME_RE.test(cleanName)) throw Object.assign(new Error(`invalid checkpoint name: ${name}`), { status: 400, code: "invalid_checkpoint_name" });
    if (checkpointLocks.has(slot)) {
      throw Object.assign(new Error(`checkpoint operation already in progress for ${slot}`), { status: 409, code: "checkpoint_busy", slot });
    }
    checkpointLocks.add(slot);
    try {
      const cpDir = path.join(cpRoot, cleanName);
      if (act === "delete") {
        const existed = fs.existsSync(cpDir);
        if (existed) fs.rmSync(cpDir, { recursive: true, force: true });
        return { ok: true, slot, platform: target.platform, action: "delete", name: cleanName, deleted: existed };
      }
      if (act === "save") {
        // Flush guest buffers, freeze vCPUs via QMP `stop` (prevents qcow2 L1/L2 tearing),
        // atomically copy disk+vars, and always resume via QMP `cont`.
        const flushCmd = target.platform === "windows" ? "Write-VolumeCache -DriveLetter C -ErrorAction SilentlyContinue" : "sync";
        await execSlotAction(slot, { action: "exec", command: flushCmd }).catch(() => {});
        fs.mkdirSync(cpDir, { recursive: true });
        const srcDisk = path.join(instDir, "disk.qcow2");
        const srcVars = path.join(instDir, "vars.fd");
        let qmpFrozen = false;
        let qmpClient = null;
        if (fs.existsSync(target.qmpSock)) {
          try {
            qmpClient = useFastPools ? getQmpClient(slot, target.qmpSock) : new PersistentQmpClient(target.qmpSock);
            await qmpClient.stop({ timeoutMs: 5000 });
            qmpFrozen = true;
          } catch {}
        }
        try {
          await atomicCopyFile(srcDisk, path.join(cpDir, "disk.qcow2"));
          if (fs.existsSync(srcVars)) await atomicCopyFile(srcVars, path.join(cpDir, "vars.fd"));
        } finally {
          if (qmpFrozen && qmpClient) {
            await qmpClient.cont({ timeoutMs: 5000 }).catch(() => {});
            if (!useFastPools) qmpClient.close();
          }
        }
        const bytes = fs.statSync(path.join(cpDir, "disk.qcow2")).size;
        fs.writeFileSync(path.join(cpDir, "meta.json"), `${JSON.stringify({ slot, platform: target.platform, name: cleanName, bytes, qmp_frozen: qmpFrozen, created_at: nowIso() }, null, 2)}\n`);
        return { ok: true, slot, platform: target.platform, action: "save", name: cleanName, bytes, qmp_frozen: qmpFrozen };
      }
      if (act === "restore") {
        const cpDisk = path.join(cpDir, "disk.qcow2");
        if (!fs.existsSync(cpDisk)) throw Object.assign(new Error(`checkpoint not found: ${cleanName}`), { status: 404, code: "checkpoint_not_found" });
        const unit = `vm-pool@${target.vmid}.service`;
        qmpPool.get(slot)?.close(); qmpPool.delete(slot);
        vncPool.get(slot)?.close(); vncPool.delete(slot);
        sshShellPool.get(slot)?.close(); sshShellPool.delete(slot);
        winDirectPortState.delete(slot);
        linuxDirectPortState.delete(slot);
        lastSnapshotElements.delete(slot);
        slotBaselines.delete(slot);
        const stopRes = await runCmd("systemctl", ["--user", "stop", unit], { timeoutMs: 45_000, execFileImpl });
        if (!stopRes.ok) {
          throw Object.assign(new Error(`failed to stop ${unit} before restore: ${stopRes.stderr || stopRes.stdout}`), { status: 500, code: "checkpoint_stop_failed" });
        }
        await atomicCopyFile(cpDisk, path.join(instDir, "disk.qcow2"));
        if (fs.existsSync(path.join(cpDir, "vars.fd"))) {
          await atomicCopyFile(path.join(cpDir, "vars.fd"), path.join(instDir, "vars.fd"));
        }
        const startRes = await runCmd("systemctl", ["--user", "start", unit], { timeoutMs: 30_000, execFileImpl });
        if (!startRes.ok) {
          throw Object.assign(new Error(`failed to start ${unit} after restore: ${startRes.stderr || startRes.stdout}`), { status: 500, code: "checkpoint_start_failed" });
        }
        const shouldWait = wait_ready !== false && !opts.execFileImpl;
        const readiness = shouldWait
          ? await waitForDesktopReady(slot, target, { timeoutMs: ready_timeout_ms })
          : { ready: true, ready_ms: 0, skipped: true };
        return {
          ok: readiness.ready,
          slot,
          platform: target.platform,
          action: "restore",
          name: cleanName,
          unit,
          ready: readiness.ready,
          ready_ms: readiness.ready_ms,
        };
      }
      throw Object.assign(new Error(`invalid checkpoint subaction: ${subaction}`), { status: 400, code: "invalid_action" });
    } finally {
      checkpointLocks.delete(slot);
    }
  };

  const handleVerify = async (slot, target, payload = {}) => {
    const baseline = payload?.baseline || slotBaselines.get(slot) || null;
    return await verifySlotWithCairn(slot, target, payload, { execSlotAction, captureSlotFrame, baseline });
  };

  const resolveTransferLocalPath = (rawPath, { allowMissing = false } = {}) => {
    if (!jailHostPaths) return path.resolve(String(rawPath));
    fs.mkdirSync(filesDir, { recursive: true });
    const j = resolveJailedHostPath(String(rawPath), filesDir, { allowMissing });
    if (!j.ok) {
      throw Object.assign(new Error(j.message || `local_path must reside inside ${filesDir}`), { status: j.status || 403, code: j.error || "forbidden_path" });
    }
    return j.path;
  };

  const handleFileTransfer = async (slot, target, action, payload = {}) => {
    const remotePath = String(payload.remote_path || "").trim();
    if (!remotePath || remotePath.includes("\0")) {
      throw Object.assign(new Error("file transfer requires valid remote_path"), { status: 400, code: "invalid_path" });
    }
    if (target.platform === "android") {
      try { validateRemotePath(remotePath); } catch (err) {
        throw Object.assign(new Error(err?.message || "invalid android remote_path"), { status: 400, code: "invalid_path" });
      }
    }
    if (action === "file_push") {
      let buf;
      let resolvedLocal = "";
      if (payload.local_path) {
        resolvedLocal = resolveTransferLocalPath(payload.local_path, { allowMissing: false });
        buf = fs.readFileSync(resolvedLocal);
      } else if (payload.content_base64 !== undefined) {
        buf = Buffer.from(String(payload.content_base64), "base64");
      } else {
        throw Object.assign(new Error("file_push requires local_path or content_base64"), { status: 400, code: "invalid_payload" });
      }
      if (buf.length > MAX_FILE_TRANSFER_BYTES) {
        throw Object.assign(new Error(`file_push exceeds ${MAX_FILE_TRANSFER_BYTES} byte limit`), { status: 413, code: "file_too_large" });
      }
      const b64 = buf.toString("base64");
      if (target.platform === "windows") {
        return await winDesktopCall(slot, target, "POST", "/file/push", { remote_path: remotePath, content_base64: b64 }, { timeoutMs: 25_000 });
      }
      if (target.platform === "macos") {
        return await macosDesktopCall(slot, target, "POST", "/file/push", { remote_path: remotePath, content_base64: b64 }, { timeoutMs: 25_000 });
      }
      if (target.platform === "linux") {
        const direct = await linuxDesktopCall(slot, target, "POST", "/file/push", { remote_path: remotePath, content_base64: b64 }, { timeoutMs: 25_000 });
        if (direct) return direct;
        const dir = path.posix.dirname(remotePath);
        const cmd = buf.length === 0
          ? `mkdir -p ${shellQuote(dir)} && : > ${shellQuote(remotePath)}`
          : `mkdir -p ${shellQuote(dir)} && printf '%s' ${shellQuote(b64)} | base64 -d > ${shellQuote(remotePath)}`;
        const r = await execSlotAction(slot, { action: "exec", command: cmd });
        return { ok: r.ok !== false, platform: "linux", remote_path: remotePath, bytes: buf.length, transport: r.transport };
      }
      if (target.platform === "android") {
        if (resolvedLocal) {
          await execFileImpl(cfg.adbBin, ["-s", target.serial, "push", resolvedLocal, remotePath], { timeout: 25_000 });
          return { ok: true, platform: "android", serial: target.serial, remote_path: remotePath, bytes: buf.length, transport: "adb-push" };
        }
        const dir = path.posix.dirname(remotePath);
        const cmd = buf.length === 0
          ? `mkdir -p ${shellQuote(dir)} && : > ${shellQuote(remotePath)}`
          : `mkdir -p ${shellQuote(dir)} && printf '%s' ${shellQuote(b64)} | base64 -d > ${shellQuote(remotePath)}`;
        const r = await execSlotAction(slot, { action: "exec", command: cmd });
        return { ok: r.ok !== false, platform: "android", serial: target.serial, remote_path: remotePath, bytes: buf.length, transport: r.transport };
      }
      return { ok: false, status: 501, platform: target.platform, error: "file_push_unsupported_on_ios_without_app_container" };
    }
    // file_pull
    let res;
    if (target.platform === "windows") {
      res = await winDesktopCall(slot, target, "POST", "/file/pull", { remote_path: remotePath }, { timeoutMs: 25_000 });
    } else if (target.platform === "macos") {
      res = await macosDesktopCall(slot, target, "POST", "/file/pull", { remote_path: remotePath }, { timeoutMs: 25_000 });
    } else if (target.platform === "linux" || target.platform === "android") {
      if (target.platform === "linux") {
        const direct = await linuxDesktopCall(slot, target, "POST", "/file/pull", { remote_path: remotePath }, { timeoutMs: 25_000 });
        if (direct) {
          res = direct;
        }
      }
      if (!res) {
        const qPath = shellQuote(remotePath);
        const cmd = `if [ ! -f ${qPath} ]; then echo "__MS_NOT_FOUND__"; else sz=$(wc -c < ${qPath} 2>/dev/null || echo 0); if [ "$sz" -gt ${MAX_FILE_TRANSFER_BYTES} ]; then echo "__MS_TOO_LARGE__:$sz"; elif [ "$sz" -eq 0 ]; then echo "__MS_EMPTY__"; else base64 -w0 ${qPath} 2>/dev/null || base64 ${qPath} | tr -d '\\r\\n'; fi; fi`;
        const r = await execSlotAction(slot, { action: "exec", command: cmd });
        const stdoutStr = String(r.stdout || "");
        if (stdoutStr.includes("__MS_NOT_FOUND__")) {
          return { ok: false, status: 404, platform: target.platform, remote_path: remotePath, error: "file_not_found" };
        }
        if (stdoutStr.includes("__MS_TOO_LARGE__:")) {
          throw Object.assign(new Error(`file_pull exceeds ${MAX_FILE_TRANSFER_BYTES} byte limit`), { status: 413, code: "file_too_large" });
        }
        if (stdoutStr.trim() === "__MS_EMPTY__") {
          res = { ok: true, platform: target.platform, remote_path: remotePath, bytes: 0, content_base64: "", transport: r.transport };
        } else {
          const b64 = stdoutStr.replace(/\s+/g, "");
          if (!r.ok || !b64) {
            return { ok: false, status: 404, platform: target.platform, remote_path: remotePath, error: "file_not_found" };
          }
          const raw = Buffer.from(b64, "base64");
          if (raw.length > MAX_FILE_TRANSFER_BYTES) {
            throw Object.assign(new Error(`file_pull exceeds ${MAX_FILE_TRANSFER_BYTES} byte limit`), { status: 413, code: "file_too_large" });
          }
          res = { ok: true, platform: target.platform, remote_path: remotePath, bytes: raw.length, content_base64: b64, transport: r.transport };
        }
      }
    } else {
      return { ok: false, status: 501, platform: target.platform, error: "file_pull_unsupported_on_ios_without_app_container" };
    }
    if (res?.ok && payload.local_path && res.content_base64) {
      const outP = resolveTransferLocalPath(payload.local_path, { allowMissing: true });
      fs.mkdirSync(path.dirname(outP), { recursive: true });
      fs.writeFileSync(outP, Buffer.from(res.content_base64, "base64"));
      return { ...res, local_path: outP };
    }
    return res;
  };

  const getCapabilities = (slot = "") => {
    if (!slot) return { ok: true, platforms: PLATFORM_CAPABILITIES };
    const t = resolveSlotTarget(slot);
    const cap = getPlatformCapabilities(t.platform);
    return {
      ok: true,
      slot,
      ...cap,
      viewport: resolveSlotViewport(t.platform, { lastViewport: lastViewportBySlot.get(slot) }),
      is_host_vm: Boolean(t.isHostVm),
      ...(t.role ? { role: t.role } : {}),
    };
  };

  const execSlotActionCore = async (slot, t, payload = {}) => {
    const {
      action, target, x: rawX, y: rawY, x2, y2, width, height, text, key, keys, command,
      button = "left", after = "none", steps, direction, amount, dy,
      app, url, bundle_id, bundleId, args, lines, filter, lat, lon,
      subaction, mode, scope, max, compact, diff, ocr,
    } = payload || {};
    let x = rawX;
    let y = rawY;
    let matchedTarget = null;
    const pkgName = payload?.package || bundle_id || bundleId || app || "";

    if (action === "capabilities") return getCapabilities(slot);
    if (action === "baseline") {
      const b = await captureVerifyBaseline(slot, t, { execSlotAction, captureSlotFrame, payload });
      slotBaselines.set(slot, b);
      return b;
    }
    if (action === "verify") return await handleVerify(slot, t, payload);
    if (action === "record") return await handleRecord(slot, { subaction: subaction || mode || "status", out: payload?.out, fps: payload?.fps, max_secs: payload?.max_secs });
    if (action === "file_push" || action === "file_pull") return await handleFileTransfer(slot, t, action, payload);
    if (action === "batch" && t.platform !== "ios" && t.platform !== "macos") {
      if (!Array.isArray(steps) || !steps.length || steps.length > 32) {
        throw Object.assign(new Error("batch action requires steps array (1..32)"), { status: 400, code: "invalid_batch" });
      }
      const stepResults = [];
      for (const st of steps) {
        try {
          const r = await execSlotAction(slot, st);
          const stepOk = r?.ok !== false && r?.verdict !== "fail";
          stepResults.push({ ok: stepOk, action: st?.action || "", result: r });
          if (!stepOk) break;
        } catch (err) {
          stepResults.push({ ok: false, action: st?.action || "", error: String(err?.message || err) });
          break;
        }
      }
      const allOk = stepResults.length === steps.length && stepResults.every((r) => r.ok);
      return { ok: allOk, slot, platform: t.platform, count: stepResults.length, steps: stepResults };
    }

    const isX86TargetNotFound = (errMsg) => {
      const lower = String(errMsg || "").toLowerCase();
      return lower.includes("nothing on screen matches")
        || lower.includes("no element matches")
        || lower.includes("target not found");
    };
    const throwTargetNotFound = async (curEls, hint = "") => {
      let els = Array.isArray(curEls) ? curEls : [];
      if (!els.length) {
        const snap = await execSlotAction(slot, { action: "snapshot", max: 80 }).catch(() => null);
        if (Array.isArray(snap?.elements)) {
          lastSnapshotElements.set(slot, snap.elements);
          els = snap.elements;
        }
      }
      const candidates = rankTargetCandidates(els, target, 5);
      const fg = await execSlotActionCore(slot, t, { action: "foreground" })
        .then((f) => normalizeForegroundResult(f, t.platform, resolveSlotViewport(t.platform, { lastViewport: lastViewportBySlot.get(slot) })))
        .catch(() => null);
      throw Object.assign(new Error(`target not found on ${slot}: ${target}`), {
        status: 404,
        code: "target_not_found",
        candidates,
        element_count: els.length,
        ...(hint ? { hint } : {}),
        ...(fg?.ok ? { foreground: { app: fg.app, title: fg.title, bundle_id: fg.bundle_id } } : {}),
      });
    };

    // Unified cross-platform semantic target resolution (`@eN`, `@oN`, `@wN`, or text label) for tap/click/double_click/right_click
    if (
      ["tap", "click", "double_click", "right_click"].includes(action)
      && target
      && !(t.platform === "ios" && action === "tap")
      && (!Number.isFinite(Number(x)) || !Number.isFinite(Number(y)))
    ) {
      let found = findElementByTarget(lastSnapshotElements.get(slot), target);
      if (!found) {
        const snap = await execSlotAction(slot, { action: "snapshot", max: 80 }).catch(() => null);
        if (Array.isArray(snap?.elements)) lastSnapshotElements.set(slot, snap.elements);
        found = findElementByTarget(lastSnapshotElements.get(slot), target);
      }
      if (!found) {
        if (t.platform === "ios" && action === "click") {
          const r = await t.driver.tap(t.phone, target, { after });
          if (r?.ok !== false || !isX86TargetNotFound(r?.error)) return r;
          await throwTargetNotFound(lastSnapshotElements.get(slot) || [], r.error);
        }
        await throwTargetNotFound(lastSnapshotElements.get(slot) || []);
      }
      x = found.cx;
      y = found.cy;
      matchedTarget = found;
    }

    const withMatched = (r) => (matchedTarget && r && typeof r === "object" ? { ...r, matched: matchedTarget } : r);

    if (t.platform === "ios" || t.platform === "macos") {
      const vp = lastViewportBySlot.get(slot);
      const pW = width || (t.platform === "macos" ? 1280 : (vp?.width || 402));
      const pH = height || (t.platform === "macos" ? 800 : (vp?.height || 874));
      if (action === "checkpoint") {
        const cpSub = subaction || mode || "list";
        if (cpSub === "restore") {
          lastSnapshotElements.delete(slot);
          macDirectPortState.delete(slot);
        }
        return await t.driver.saved(t.phone, { action: cpSub, name: payload?.name || "", newPhone: payload?.new_phone || t.phone, replace: payload?.replace !== false });
      }
      if (action === "snapshot") {
        if (t.platform === "macos") {
          // Run local OCR snapshot + fast cached native CGWindowList (/windows ~10-20ms) in parallel,
          // skipping slow 750ms sim_processes & 600ms lsappinfo forks on the hot snapshot path.
          const [snap, winRes] = await Promise.all([
            t.driver.snapshot(t.phone, { compact: compact !== false, diff: Boolean(diff), ocr: Boolean(ocr), maxElements: Number(max) || 80, includeProcesses: false }),
            macosDesktopCall(slot, t, "GET", "/windows").catch(() => null),
          ]);
          const windows = Array.isArray(winRes?.windows) ? winRes.windows : [];
          const frontWin = windows.find((w) => Number(w.layer) === 0 && w.owner) || windows[0] || null;
          const fg = frontWin
            ? { ok: true, platform: "macos", app: frontWin.owner, pid: frontWin.pid, title: frontWin.name || frontWin.owner, method: "cgwindowlist" }
            : await macosDesktopCall(slot, t, "GET", "/foreground").catch(() => null);
          const winEls = windows.map((w, i) => ({
            ref: `@w${i + 1}`,
            role: "window",
            name: w.name ? `${w.owner}: ${w.name}` : w.owner,
            owner: w.owner,
            pid: w.pid,
            x: w.x, y: w.y, w: w.w, h: w.h, cx: w.cx, cy: w.cy,
          }));
          const taggedWindows = windows.map((w, i) => ({ ref: `@w${i + 1}`, ...w }));
          const ocrEls = Array.isArray(snap?.elements) ? snap.elements : [];
          const combined = [...ocrEls, ...winEls];
          if (combined.length) lastSnapshotElements.set(slot, combined);
          const winSnapLines = winEls.map((w) => `${w.ref} [window] "${w.name}" (${w.cx},${w.cy})`);
          const mergedSnapshot = [String(snap?.snapshot || "").trim(), ...winSnapLines].filter(Boolean).join("\n");
          return {
            ...snap,
            count: combined.length,
            elements: combined,
            snapshot: mergedSnapshot,
            ...(fg?.ok ? { foreground: fg } : {}),
            ...(taggedWindows.length ? { windows: taggedWindows, window_count: taggedWindows.length } : {}),
          };
        }
        const snap = await t.driver.snapshot(t.phone, { compact: compact !== false, diff: Boolean(diff), ocr: Boolean(ocr), maxElements: Number(max) || 80 });
        if (snap?.viewport?.width && snap?.viewport?.height) lastViewportBySlot.set(slot, snap.viewport);
        if (Array.isArray(snap?.elements)) lastSnapshotElements.set(slot, snap.elements);
        return snap;
      }
      if (action === "foreground") {
        if (t.platform === "ios") {
          const [snap, procs] = await Promise.all([
            t.driver.snapshot(t.phone, { compact: true }).catch(() => null),
            t.driver.processes(t.phone).catch(() => ({ processes: [] })),
          ]);
          if (snap?.viewport?.width && snap?.viewport?.height) lastViewportBySlot.set(slot, snap.viewport);
          const firstLine = String(snap?.snapshot || "").split(/\r?\n/).find((l) => l.trim()) || "";
          return {
            ok: true,
            platform: "ios",
            phone: t.phone,
            ...(snap?.front_bundle_id ? { bundle_id: snap.front_bundle_id, app: snap.front_bundle_id } : {}),
            ...(snap?.viewport ? { viewport: snap.viewport } : {}),
            header: firstLine,
            process_count: (procs.processes || []).length,
            transport: snap?.transport || "hub-mcp",
          };
        }
        try {
          const fg = await macosDesktopCall(slot, t, "GET", "/foreground");
          if (fg?.ok) return fg;
        } catch {}
        const procs = await t.driver.processes(t.phone);
        const apps = (procs.processes || [])
          .filter((p) => /\.app\/|Finder|Dock|Safari|Terminal|TextEdit|System Settings|oge-native/i.test(`${p.name || ""} ${p.path || ""}`))
          .slice(0, 20);
        return { ok: true, platform: "macos", phone: t.phone, apps, limitation: "foreground_window_inferred_from_processes_on_retail_macos", transport: procs.transport };
      }
      if (action === "tap") {
        if (t.platform === "ios" && target) {
          const r = await t.driver.tap(t.phone, target, { after });
          if (r?.ok === false && isX86TargetNotFound(r?.error)) {
            await throwTargetNotFound(lastSnapshotElements.get(slot) || [], r.error);
          }
          return r;
        }
        if (Number.isFinite(Number(x)) && Number.isFinite(Number(y))) {
          return withMatched(t.platform === "ios"
            ? await t.driver.tap(t.phone, `${Math.round(Number(x))},${Math.round(Number(y))}`, { after })
            : await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "click", button }));
        }
        throw Object.assign(new Error("tap requires target or x,y"), { status: 400, code: "invalid_action" });
      }
      if (action === "click") return withMatched(await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "click", button }));
      if (action === "double_click") return withMatched(await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "double-click", button }));
      if (action === "right_click") return withMatched(await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "right-click", button: "right" }));
      if (action === "drag") return await t.driver.pointer(t.phone, { x, y, x2, y2, width: pW, height: pH, action: "drag", button, steps });
      if (action === "swipe") return await t.driver.swipe(t.phone, { direction, x1: payload?.x1 ?? x, y1: payload?.y1 ?? y, x2, y2, after });
      if (action === "scroll") return await t.driver.scroll(t.phone, { direction: direction || "down", amount: amount || 3, x, y, width: pW, height: pH, after });
      if (action === "type") {
        const str = String(text ?? "");
        // On macOS, if text has non-ASCII/Chinese characters, preserve previous clipboard around pbcopy + cmd+v
        if (t.platform === "macos" && /[^\x20-\x7e\n\t\r]/.test(str)) {
          try {
            const prevClip = await macosDesktopCall(slot, t, "GET", "/clipboard").catch(() => null);
            const setR = await macosDesktopCall(slot, t, "POST", "/clipboard", { text: str });
            if (setR?.ok) {
              await t.driver.hotkey(t.phone, "cmd+v");
              if (prevClip?.ok && typeof prevClip.text === "string") {
                await new Promise((r) => setTimeout(r, 40));
                await macosDesktopCall(slot, t, "POST", "/clipboard", { text: prevClip.text }).catch(() => {});
              }
              return { ok: true, phone: t.phone, method: "macos-agent-paste", length: str.length, clipboard_restored: Boolean(prevClip?.ok), transport: setR.transport };
            }
          } catch {}
        }
        return await t.driver.type(t.phone, str);
      }
      if (action === "key") return await t.driver.key(t.phone, key);
      if (action === "hotkey") return await t.driver.hotkey(t.phone, keys || key);
      if (action === "button") return await t.driver.button(t.phone, payload?.name || key || "home", { ms: payload?.ms });
      if (action === "launch") {
        if (t.platform === "macos") {
          try {
            const r = await macosDesktopCall(slot, t, "POST", "/launch", { app: app || "", bundle_id: bundle_id || bundleId || payload?.package || "", url: url || "" });
            if (r?.ok) return r;
          } catch {}
        }
        return await t.driver.launch(t.phone, { bundleId: pkgName, url, args, after });
      }
      if (action === "clipboard") {
        const cAct = subaction || mode || payload?.operation || (text !== undefined ? "set" : "get");
        if (t.platform === "macos") {
          try {
            return cAct === "set"
              ? await macosDesktopCall(slot, t, "POST", "/clipboard", { text: String(text ?? "") })
              : await macosDesktopCall(slot, t, "GET", "/clipboard");
          } catch {}
        }
        return await t.driver.clipboard(t.phone, { action: cAct, text });
      }
      if (action === "location") return await t.driver.location(t.phone, { action: subaction || "set", lat, lon });
      if (action === "logs") {
        const reqLines = Math.max(1, Math.min(200, Math.trunc(Number(lines ?? payload?.limit) || 50)));
        const hasFilter = Boolean(String(filter || "").trim());
        if (t.platform === "macos") {
          try {
            const macLines = hasFilter ? 100 : Math.min(100, Math.trunc(Number(lines ?? payload?.limit) || 25));
            return await macosDesktopCall(slot, t, "GET", `/logs?lines=${Math.max(1, macLines)}`);
          } catch {}
        }
        let targetBundle = pkgName;
        if (!targetBundle) {
          const snap = await t.driver.snapshot(t.phone, { compact: true, includeProcesses: false }).catch(() => null);
          targetBundle = String(snap?.front_bundle_id || "").trim();
        }
        return await t.driver.logs(t.phone, { bundleId: targetBundle || "com.apple.Preferences", lines: hasFilter ? 200 : reqLines, filter });
      }
      if (action === "processes") {
        if (t.platform === "macos") {
          try {
            const p = await macosDesktopCall(slot, t, "GET", "/processes");
            if (p?.ok) return p;
          } catch {}
        }
        return await t.driver.processes(t.phone);
      }
      if (action === "apps") {
        if (t.platform === "macos") {
          try { return await macosDesktopCall(slot, t, "GET", "/apps"); } catch {}
        }
        return await t.driver.apps(t.phone);
      }
      if (action === "network") {
        if (t.platform === "macos") {
          try { return await macosDesktopCall(slot, t, "GET", "/network"); } catch {}
        }
        const reqLines = Math.max(1, Math.min(200, Math.trunc(Number(lines ?? payload?.limit) || 50)));
        const hasFilter = Boolean(String(filter || "").trim());
        return await t.driver.network(t.phone, { lines: hasFilter ? 200 : reqLines, filter });
      }
      if (action === "exec" && t.platform === "macos") {
        const r = await macosDesktopCall(slot, t, "POST", "/exec", { command: String(command || "") });
        const exitCode = Number(r?.exitCode ?? r?.exit_code ?? (r?.ok ? 0 : 1));
        return { ...r, exitCode, stderr: String(r?.stderr ?? "") };
      }
      if (action === "batch") return await t.driver.batch(t.phone, steps, { after });
      throw Object.assign(new Error(`unsupported x86sim action: ${action}`), { status: 400, code: "invalid_action" });
    }

    if (t.platform === "windows") {
      if (action === "checkpoint") return await handleDesktopCheckpoint(slot, t, { subaction: subaction || mode || "list", name: payload?.name, wait_ready: payload?.wait_ready, ready_timeout_ms: payload?.ready_timeout_ms });
      if (action === "exec") {
        return useFastPools
          ? await getSshShell(slot, t).exec(command)
          : await sshExec({ host: "127.0.0.1", port: t.sshPort, user: t.sshUser, keyPath: cfg.keyPath, command, execFileImpl });
      }
      if (action === "snapshot") {
        const snap = await winDesktopCall(slot, t, "GET", `/snapshot?max=${Math.max(5, Math.min(200, Math.trunc(Number(max) || 80)))}`);
        if (Array.isArray(snap?.elements)) lastSnapshotElements.set(slot, snap.elements);
        return snap;
      }
      if (action === "foreground") return await winDesktopCall(slot, t, "GET", "/foreground");
      if (action === "logs") {
        const ln = String(filter || "").trim() ? 100 : Math.max(1, Math.min(100, Math.trunc(Number(lines ?? payload?.limit) || 20)));
        return await winDesktopCall(slot, t, "GET", `/logs?lines=${ln}`);
      }
      if (action === "apps") {
        const direct = await winDesktopCall(slot, t, "GET", "/apps").catch(() => null);
        if (direct?.ok && Array.isArray(direct.apps)) return direct;
        return await winDesktopCall(slot, t, "GET", "/processes");
      }
      if (action === "processes") return await winDesktopCall(slot, t, "GET", "/processes");
      if (action === "clipboard") {
        const cAct = subaction || mode || payload?.operation || (text !== undefined ? "set" : "get");
        return cAct === "set"
          ? await winDesktopCall(slot, t, "POST", "/clipboard", { text: String(text ?? "") })
          : await winDesktopCall(slot, t, "GET", "/clipboard");
      }
      if (action === "launch") return await winDesktopCall(slot, t, "POST", "/launch", { app: app || payload?.package || "", url: url || "", args: Array.isArray(args) ? args.join(" ") : (args || "") });
      if (action === "tap" || action === "click") {
        if (!useFastPools && !opts.winDesktopPreferAgent) {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return withMatched(await qmpMouse(t.qmpSock, mOpts));
        }
        try {
          return withMatched(await winDesktopCall(slot, t, "POST", "/input", { action: "click", x, y, button }));
        } catch {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return withMatched(useFastPools ? await getQmpClient(slot, t.qmpSock).mouse(mOpts) : await qmpMouse(t.qmpSock, mOpts));
        }
      }
      if (action === "double_click") return withMatched(await winDesktopCall(slot, t, "POST", "/input", { action: "double_click", x, y, button }));
      if (action === "right_click") return withMatched(await winDesktopCall(slot, t, "POST", "/input", { action: "right_click", x, y, button: "right" }));
      if (action === "drag" || (action === "swipe" && Number.isFinite(Number(x2)) && Number.isFinite(Number(y2)))) {
        return await winDesktopCall(slot, t, "POST", "/input", { action: "drag", x: payload?.x1 ?? x, y: payload?.y1 ?? y, x2, y2, button, steps: steps || 10 });
      }
      if (action === "scroll" || action === "swipe") {
        return await winDesktopCall(slot, t, "POST", "/input", { action: "scroll", x: x ?? 960, y: y ?? 540, direction: direction || "down", amount: amount || 3, dy });
      }
      if (action === "type") return await winDesktopCall(slot, t, "POST", "/input", { action: "type", text: String(text ?? "") });
      if (action === "key") {
        if (!useFastPools && !opts.winDesktopPreferAgent) return await qmpSendKey(t.qmpSock, key);
        try {
          return await winDesktopCall(slot, t, "POST", "/input", { action: "key", key: String(key || "") });
        } catch {
          return useFastPools ? await getQmpClient(slot, t.qmpSock).sendKey(key) : await qmpSendKey(t.qmpSock, key);
        }
      }
      if (action === "hotkey") return await winDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: keys || key });
      if (action === "button") {
        const b = String(payload?.name || key || "home").toLowerCase();
        if (b === "home") return await winDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: "win+d" });
        if (b === "back") return await winDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: "alt+left" });
        return await winDesktopCall(slot, t, "POST", "/input", { action: "key", key: "win" });
      }
      if (action === "network") {
        const direct = await winDesktopCall(slot, t, "GET", "/network").catch(() => null);
        if (direct?.ok && Array.isArray(direct.connections)) return direct;
        const r = await execSlotAction(slot, { action: "exec", command: "(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 25 LocalAddress,LocalPort,RemoteAddress,RemotePort) | ConvertTo-Json -Compress" });
        return { ok: true, platform: "windows", connections: r.stdout.trim(), transport: r.transport };
      }
      throw Object.assign(new Error(`unsupported windows VM action: ${action}`), { status: 400, code: "invalid_action" });
    }

    if (t.platform === "linux") {
      if (action === "checkpoint") return await handleDesktopCheckpoint(slot, t, { subaction: subaction || mode || "list", name: payload?.name, wait_ready: payload?.wait_ready, ready_timeout_ms: payload?.ready_timeout_ms });
      if (action === "exec") {
        const direct = await linuxDesktopCall(slot, t, "POST", "/exec", { command: String(command || "") }, { timeoutMs: 25_000 });
        if (direct) return direct;
        return useFastPools
          ? await getSshShell(slot, t).exec(command)
          : await sshExec({ host: "127.0.0.1", port: t.sshPort, user: t.sshUser, keyPath: cfg.keyPath, command, execFileImpl });
      }
      if (action === "snapshot") {
        const mx = Math.max(5, Math.min(200, Math.trunc(Number(max) || 80)));
        const snap = (await linuxDesktopCall(slot, t, "GET", `/snapshot?max=${mx}`))
          || (await linuxUiCall(slot, t, ["snapshot", "--max", String(mx)]));
        if (Array.isArray(snap?.elements)) lastSnapshotElements.set(slot, snap.elements);
        return snap;
      }
      if (action === "foreground") {
        return (await linuxDesktopCall(slot, t, "GET", "/foreground")) || (await linuxUiCall(slot, t, ["foreground"]));
      }
      if (action === "logs") {
        const ln = String(filter || "").trim() ? 100 : Math.max(1, Math.min(100, Math.trunc(Number(lines ?? payload?.limit) || 25)));
        return (await linuxDesktopCall(slot, t, "GET", `/logs?lines=${ln}`)) || (await linuxUiCall(slot, t, ["logs", "--lines", String(ln)]));
      }
      if (action === "apps") {
        const direct = await linuxDesktopCall(slot, t, "GET", "/apps");
        if (direct?.ok && Array.isArray(direct.apps)) return direct;
        return (await linuxDesktopCall(slot, t, "GET", "/processes")) || (await linuxUiCall(slot, t, ["apps"]));
      }
      if (action === "processes") {
        return (await linuxDesktopCall(slot, t, "GET", "/processes")) || (await linuxUiCall(slot, t, ["processes"]));
      }
      if (action === "clipboard") {
        const cAct = subaction || mode || payload?.operation || (text !== undefined ? "set" : "get");
        if (cAct === "set") {
          const direct = await linuxDesktopCall(slot, t, "POST", "/clipboard", { text: String(text ?? "") });
          if (direct) return direct;
          const b64 = Buffer.from(String(text ?? ""), "utf8").toString("base64");
          return await linuxUiCall(slot, t, ["clipboard-set", "--text-b64", b64]);
        }
        return (await linuxDesktopCall(slot, t, "GET", "/clipboard")) || (await linuxUiCall(slot, t, ["clipboard-get"]));
      }
      if (action === "launch") {
        const direct = await linuxDesktopCall(slot, t, "POST", "/launch", {
          app: app || payload?.package || "",
          url: url || "",
          args: Array.isArray(args) ? args.map(String) : [],
        });
        if (direct) return direct;
        const lArgs = ["launch"];
        if (url) lArgs.push("--url", String(url));
        else if (app || payload?.package) lArgs.push("--app", String(app || payload?.package));
        if (Array.isArray(args)) lArgs.push(...args.map(String));
        return await linuxUiCall(slot, t, lArgs);
      }
      if (action === "tap" || action === "click") {
        if (!useFastPools && !opts.linuxDesktopPreferAgent) {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return withMatched(await qmpMouse(t.qmpSock, mOpts));
        }
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "click", x: Math.round(Number(x)), y: Math.round(Number(y)), button: String(button || "left"), count: 1 });
        if (direct) return withMatched(direct);
        try {
          return withMatched(await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", String(button || "left"), "--count", "1"]));
        } catch {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return withMatched(await getQmpClient(slot, t.qmpSock).mouse(mOpts));
        }
      }
      if (action === "double_click") {
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "double_click", x: Math.round(Number(x)), y: Math.round(Number(y)), button: String(button || "left"), count: 2 });
        if (direct) return withMatched(direct);
        return withMatched(await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", String(button || "left"), "--count", "2"]));
      }
      if (action === "right_click") {
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "right_click", x: Math.round(Number(x)), y: Math.round(Number(y)), button: "right", count: 1 });
        if (direct) return withMatched(direct);
        return withMatched(await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", "right", "--count", "1"]));
      }
      if (action === "drag" || (action === "swipe" && Number.isFinite(Number(x2)) && Number.isFinite(Number(y2)))) {
        const dx1 = Math.round(Number(payload?.x1 ?? x)), dy1 = Math.round(Number(payload?.y1 ?? y));
        const dx2 = Math.round(Number(x2)), dy2 = Math.round(Number(y2));
        const st = Math.max(2, Math.min(30, Math.trunc(Number(steps) || 10)));
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "drag", x: dx1, y: dy1, x2: dx2, y2: dy2, button: String(button || "left"), steps: st });
        if (direct) return direct;
        return await linuxUiCall(slot, t, ["drag", "--x", String(dx1), "--y", String(dy1), "--x2", String(dx2), "--y2", String(dy2), "--steps", String(st)]);
      }
      if (action === "scroll" || action === "swipe") {
        const sx = x !== undefined ? Math.round(Number(x)) : -1;
        const sy = y !== undefined ? Math.round(Number(y)) : -1;
        const sdir = String(direction || "down");
        const samt = Math.max(1, Math.min(30, Math.trunc(Number(amount) || 3)));
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "scroll", x: sx, y: sy, direction: sdir, amount: samt });
        if (direct) return direct;
        return await linuxUiCall(slot, t, ["scroll", "--x", String(sx), "--y", String(sy), "--direction", sdir, "--amount", String(samt)]);
      }
      if (action === "type") {
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "type", text: String(text ?? "") });
        if (direct) return direct;
        const b64 = Buffer.from(String(text ?? ""), "utf8").toString("base64");
        return await linuxUiCall(slot, t, ["type", "--text-b64", b64]);
      }
      if (action === "key") {
        if (!useFastPools && !opts.linuxDesktopPreferAgent) return await qmpSendKey(t.qmpSock, key);
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "key", key: String(key || "") });
        if (direct) return direct;
        try {
          return await linuxUiCall(slot, t, ["key", "--key", String(key || "")]);
        } catch {
          return await getQmpClient(slot, t.qmpSock).sendKey(key);
        }
      }
      if (action === "hotkey") {
        const combo = Array.isArray(keys) ? keys.join("+") : String(keys || key || "");
        const direct = await linuxDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: combo });
        if (direct) return direct;
        return await linuxUiCall(slot, t, ["hotkey", "--keys", combo]);
      }
      if (action === "button") {
        const b = String(payload?.name || key || "home").toLowerCase();
        if (b === "home") return (await linuxDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: "ctrl+alt+d" })) || (await linuxUiCall(slot, t, ["hotkey", "--keys", "ctrl+alt+d"]));
        if (b === "back") return (await linuxDesktopCall(slot, t, "POST", "/input", { action: "hotkey", keys: "alt+left" })) || (await linuxUiCall(slot, t, ["hotkey", "--keys", "alt+left"]));
        return (await linuxDesktopCall(slot, t, "POST", "/input", { action: "key", key: "super" })) || (await linuxUiCall(slot, t, ["key", "--key", "super"]));
      }
      if (action === "network") {
        const direct = await linuxDesktopCall(slot, t, "GET", "/network");
        if (direct?.ok && Array.isArray(direct.connections)) return direct;
        const r = await execSlotAction(slot, { action: "exec", command: "ss -Htan | head -n 40" });
        return { ok: true, platform: "linux", connections: r.stdout.trim(), transport: r.transport };
      }
      throw Object.assign(new Error(`unsupported linux VM action: ${action}`), { status: 400, code: "invalid_action" });
    }

    if (t.platform === "android") {
      const adbShell = useFastPools ? getAndroidShell(slot, t) : null;
      const runShell = async (cmd, timeoutMs = 20_000) => {
        if (adbShell) {
          const r = await adbShell.exec(String(cmd || ""), { serial: t.serial, timeoutMs });
          return { ok: r.exitCode === 0, exitCode: r.exitCode, serial: t.serial, stdout: String(r.stdout || ""), stderr: String(r.stderr || ""), transport: "persistent-adb" };
        }
        const { stdout, stderr } = await execFileImpl(cfg.adbBin, ["-s", t.serial, "shell", String(cmd || "")], { timeout: timeoutMs });
        return { ok: true, serial: t.serial, stdout: String(stdout || ""), stderr: String(stderr || ""), transport: "adb" };
      };
      if (action === "checkpoint" && useFastPools && t.grpcPort) {
        const act = String(subaction || mode || "list").toLowerCase();
        const grpc = getAndroidGrpc(slot, t);
        if (act === "list") return { ok: true, platform: "android", serial: t.serial, checkpoints: await grpc.listSnapshots(), transport: "android-grpc" };
        const cleanName = String(payload?.name || "").trim();
        if (!CHECKPOINT_NAME_RE.test(cleanName)) throw Object.assign(new Error(`invalid checkpoint name: ${payload?.name}`), { status: 400, code: "invalid_checkpoint_name" });
        if (act === "save") return { ok: true, platform: "android", serial: t.serial, action: "save", name: cleanName, ...(await grpc.saveSnapshot(cleanName)), transport: "android-grpc" };
        if (act === "restore") {
          await androidUiDaemonPool.get(slot)?.stop?.().catch?.(() => {});
          await androidShellPool.get(slot)?.stop?.().catch?.(() => {});
          lastSnapshotElements.delete(slot);
          const loaded = await grpc.loadSnapshot(cleanName);
          if (opts.verifySnapshotAdb !== false && !opts.execFileImpl) {
            await waitForAdbReady({ serial: t.serial, adbBin: cfg.adbBin, timeoutMs: 15_000 }).catch(() => {});
          }
          return { ok: true, platform: "android", serial: t.serial, action: "restore", name: cleanName, ...loaded, transport: "android-grpc" };
        }
        if (act === "delete") return { ok: true, platform: "android", serial: t.serial, action: "delete", name: cleanName, ...(await grpc.deleteSnapshot(cleanName)), transport: "android-grpc" };
        throw Object.assign(new Error(`invalid checkpoint subaction: ${subaction}`), { status: 400, code: "invalid_action" });
      }
      if (action === "exec") return await runShell(command);
      if (action === "snapshot") {
        const daemon = getAndroidUiDaemon(slot);
        let xml = "";
        let transport = adbShell ? "persistent-adb" : "adb";
        if (daemon) {
          const dumper = resolveHierarchyDumper({ daemon, adbBin: cfg.adbBin, serial: t.serial });
          const res = await dumper.dump({ adbBin: cfg.adbBin, serial: t.serial });
          xml = typeof res === "string" ? res : String(res?.xml || "");
          transport = res?.usedFallback ? "adb-fallback" : "ms-ui-daemon";
        } else {
          xml = await dumpAndroidHierarchy({ adbBin: cfg.adbBin, serial: t.serial, adbShell });
        }
        const elements = parseUiHierarchy(xml, { maxElements: Math.max(5, Math.min(200, Math.trunc(Number(max) || 60))) });
        lastSnapshotElements.set(slot, elements);
        return {
          ok: true,
          platform: "android",
          serial: t.serial,
          count: elements.length,
          elements,
          snapshot: formatElementTable(elements),
          transport,
        };
      }
      if (action === "foreground") {
        const r = await runShell("dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -n 5", 8000);
        const component = String(parseResumedActivity(r.stdout) || "");
        const [pkg = "", activity = ""] = component.split("/");
        return { ok: true, platform: "android", serial: t.serial, package: pkg, activity, component, raw: r.stdout.trim(), transport: r.transport };
      }
      if (action === "logs") {
        const execAdb = opts.execFileImpl
          ? (args, o = {}) => execFileImpl(o.adbBin || cfg.adbBin, o.serial ? ["-s", o.serial, ...args] : args, { timeout: o.timeoutMs || 8000 })
          : undefined;
        const reqLines = Math.max(1, Math.min(200, Math.trunc(Number(lines ?? payload?.limit) || 50)));
        const fetchLines = String(filter || "").trim() ? 200 : reqLines;
        const [logRes, crashRes] = await Promise.all([
          readLogcat({ lines: fetchLines, filter: "", adbBin: cfg.adbBin, serial: t.serial, adbShell, ...(execAdb ? { execAdb } : {}) }),
          scanCrashAndAnr({ lines: 200, adbBin: cfg.adbBin, serial: t.serial, adbShell, ...(execAdb ? { execAdb } : {}) }),
        ]);
        return {
          ok: true,
          platform: "android",
          serial: t.serial,
          crashes: crashRes.fatal_count ?? crashRes.crash_count ?? 0,
          anrs: crashRes.anr_count || 0,
          entries: logRes.lines || [],
          count: (logRes.lines || []).length,
          transport: adbShell ? "persistent-adb" : "adb",
        };
      }
      if (action === "processes") {
        const r = await runShell("ps -A -o PID,RSS,NAME", 8000);
        const rows = [];
        for (const rawLine of r.stdout.trim().split(/\r?\n/).slice(1)) {
          const l = rawLine.trim();
          if (!l) continue;
          const p = l.split(/\s+/);
          if (p.length >= 3) {
            const pid = Number(p[0]);
            const memKb = Number(p[1]) || 0;
            const name = p.slice(2).join(" ");
            if (memKb <= 0 && name.startsWith("[") && name.endsWith("]")) continue;
            rows.push({ memKb, item: { pid, mem_mb: Math.round(memKb / 1024), name } });
          } else {
            rows.push({ memKb: -1, item: { raw: l } });
          }
        }
        rows.sort((a, b) => b.memKb - a.memKb);
        const procs = rows.slice(0, 200).map((r2) => r2.item);
        return { ok: true, platform: "android", serial: t.serial, count: procs.length, processes: procs, transport: r.transport };
      }
      if (action === "apps") {
        const res = await listPackages({ scope: scope || "all", adbBin: cfg.adbBin, serial: t.serial, adbShell });
        return { ok: true, platform: "android", serial: t.serial, ...res };
      }
      if (action === "network") {
        const r = await runShell("ip addr show wlan0; dumpsys connectivity | head -n 20", 8000);
        return { ok: true, platform: "android", serial: t.serial, output: r.stdout.trim(), transport: r.transport };
      }
      if (action === "tap" || action === "click") {
        if (useFastPools && t.grpcPort) {
          await getAndroidGrpc(slot, t).tap(Math.round(Number(x)), Math.round(Number(y)));
          return withMatched({ ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "android-grpc" });
        }
        await execFileImpl(cfg.adbBin, ["-s", t.serial, "shell", "input", "tap", String(Math.round(Number(x))), String(Math.round(Number(y)))], { timeout: 10_000 });
        return withMatched({ ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "adb" });
      }
      if (action === "double_click" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).doubleTap(Math.round(Number(x)), Math.round(Number(y)));
        return withMatched({ ok: true, serial: t.serial, action: "double_click", x: Number(x), y: Number(y), transport: "android-grpc" });
      }
      if (action === "right_click" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).longPress(Math.round(Number(x)), Math.round(Number(y)));
        return withMatched({ ok: true, serial: t.serial, action: "long_press", x: Number(x), y: Number(y), transport: "android-grpc" });
      }
      if (action === "drag" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).drag(Math.round(Number(payload?.x1 ?? x)), Math.round(Number(payload?.y1 ?? y)), Math.round(Number(x2)), Math.round(Number(y2)), { steps: steps || 12 });
        return { ok: true, serial: t.serial, action: "drag", transport: "android-grpc" };
      }
      if ((action === "swipe" || action === "scroll") && useFastPools && t.grpcPort) {
        let sx1 = Number(payload?.x1 ?? x), sy1 = Number(payload?.y1 ?? y), sx2 = Number(x2), sy2 = Number(y2);
        if (![sx1, sy1, sx2, sy2].every(Number.isFinite)) {
          const dir = String(direction || "up").toLowerCase();
          if (dir === "up" || (action === "scroll" && dir === "down")) { sx1 = 270; sy1 = 720; sx2 = 270; sy2 = 240; }
          else if (dir === "down" || (action === "scroll" && dir === "up")) { sx1 = 270; sy1 = 240; sx2 = 270; sy2 = 720; }
          else if (dir === "left") { sx1 = 440; sy1 = 480; sx2 = 100; sy2 = 480; }
          else { sx1 = 100; sy1 = 480; sx2 = 440; sy2 = 480; }
        }
        await getAndroidGrpc(slot, t).swipe(Math.round(sx1), Math.round(sy1), Math.round(sx2), Math.round(sy2), steps || 8);
        return { ok: true, serial: t.serial, action, x1: sx1, y1: sy1, x2: sx2, y2: sy2, transport: "android-grpc" };
      }
      if (action === "key" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).sendKey({ key: String(key || "") });
        return { ok: true, serial: t.serial, key: String(key || ""), transport: "android-grpc" };
      }
      if (action === "button" && useFastPools && t.grpcPort) {
        const mapped = ANDROID_BUTTON_MAP[String(payload?.name || key || "home").toLowerCase()] || String(payload?.name || key || "GoHome");
        await getAndroidGrpc(slot, t).sendKey({ key: mapped });
        return { ok: true, serial: t.serial, button: mapped, transport: "android-grpc" };
      }
      if (action === "hotkey" && useFastPools && t.grpcPort) {
        const rawCombo = String(keys || key || "").trim();
        const mapped = ANDROID_BUTTON_MAP[rawCombo.toLowerCase()];
        if (!mapped) {
          throw Object.assign(
            new Error(`unsupported android hotkey: ${rawCombo} (supported: ${Object.keys(ANDROID_BUTTON_MAP).join(", ")})`),
            { status: 400, code: "invalid_action" },
          );
        }
        await getAndroidGrpc(slot, t).sendKey({ key: mapped });
        return { ok: true, serial: t.serial, key: mapped, transport: "android-grpc" };
      }
      if (action === "type" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).typeText(String(text || ""), { adbSerial: t.serial, adbShell });
        return { ok: true, serial: t.serial, typed: true, transport: "android-grpc" };
      }
      if (action === "launch") {
        if (url) {
          const r = await openAndroidUrl(String(url), { adbBin: cfg.adbBin, serial: t.serial, adbShell });
          return { ok: true, serial: t.serial, url: String(url), ...r };
        }
        const r = await launchAndroidPackage(String(pkgName), { adbBin: cfg.adbBin, adbSerial: t.serial, adbShell });
        return { ok: true, serial: t.serial, package: String(pkgName), ...r };
      }
      if (action === "clipboard" && useFastPools && t.grpcPort) {
        const cAct = subaction || mode || payload?.operation || (text !== undefined ? "set" : "get");
        if (cAct === "set") {
          await getAndroidGrpc(slot, t).setClipboard(String(text ?? ""));
          return { ok: true, serial: t.serial, action: "set", length: String(text ?? "").length, transport: "android-grpc" };
        }
        const got = await getAndroidGrpc(slot, t).getClipboard();
        return { ok: true, serial: t.serial, action: "get", text: got, transport: "android-grpc" };
      }
      if (action === "location" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).setGps({ latitude: Number(lat), longitude: Number(lon) });
        return { ok: true, serial: t.serial, lat: Number(lat), lon: Number(lon), transport: "android-grpc" };
      }
      throw Object.assign(new Error(`unsupported android vm action: ${action}`), { status: 400, code: "invalid_action" });
    }
    throw Object.assign(new Error(`unsupported platform for ${slot}`), { status: 400, code: "unsupported_platform" });
  };

  // Unified Stage 2 wrapper: enforces host-VM protection, norm1000 coordinate conversion,
  // canonical snapshot/foreground normalization across all 5 platforms, snapshot --diff,
  // and optional single-RTT Action-Effect Envelope (`observe: "diff" | "full"`).
  const execSlotAction = async (slot, payload = {}) => {
    const t = resolveSlotTarget(slot);
    const action = payload?.action;
    const subaction = payload?.subaction;
    const mode = payload?.mode;
    const op = payload?.operation;
    const clipOp = subaction || mode || op || (payload?.text !== undefined ? "set" : "get");
    const isReadOnly = READ_ONLY_ACTIONS.has(action)
      || (action === "clipboard" && clipOp === "get")
      || (action === "checkpoint" && (subaction === "list" || !subaction))
      || (action === "record" && String(subaction || mode || "status").toLowerCase() === "status");
    if (t.isHostVm && !isReadOnly && payload?.allow_host_control !== true) {
      throw Object.assign(
        new Error(`slot ${slot} is a protected host VM (${t.role}); mutating actions require allow_host_control`),
        { status: 403, code: "host_vm_protected", role: t.role },
      );
    }
    if (!isReadOnly) bumpEpoch(slot);

    const curViewport = resolveSlotViewport(t.platform, { lastViewport: lastViewportBySlot.get(slot) });
    const normPayload = resolveNorm1000Coords(payload, curViewport);
    const prevElements = action === "snapshot" || INTERACTIVE_WRITE_ACTIONS.has(action)
      ? (Array.isArray(lastSnapshotElements.get(slot)) ? lastSnapshotElements.get(slot).slice() : [])
      : [];

    const rawObserve = String(payload?.observe || (INTERACTIVE_WRITE_ACTIONS.has(action) && t.platform !== "ios" ? payload?.after : "") || "").toLowerCase();
    const observeMode = (rawObserve === "diff" || rawObserve === "full") && INTERACTIVE_WRITE_ACTIONS.has(action) ? rawObserve : "";
    let beforeHash = "";
    if (observeMode) {
      const bf = await captureSlotFrame(slot, { format: "png", fresh: false }).catch(() => null);
      beforeHash = bf?.frame_hash || "";
    }

    let res = await execSlotActionCore(slot, t, normPayload);

    if (action === "snapshot" && res && typeof res === "object") {
      const snapVp = resolveSlotViewport(t.platform, { lastViewport: res.viewport || lastViewportBySlot.get(slot) });
      if (Array.isArray(res.elements)) {
        const normEls = normalizeSnapshotElements(res.elements, t.platform);
        lastSnapshotElements.set(slot, normEls);
        res = {
          ...res,
          platform: res.platform || t.platform,
          viewport: snapVp,
          count: normEls.length,
          elements: normEls,
          ...(payload?.diff ? { ui_diff: computeUiDiff(prevElements, normEls) } : {}),
        };
      } else {
        res = { ...res, platform: res.platform || t.platform, viewport: snapVp };
      }
    } else if (action === "foreground" && res && typeof res === "object") {
      res = normalizeForegroundResult(res, t.platform, resolveSlotViewport(t.platform, { lastViewport: res.viewport || lastViewportBySlot.get(slot) }));
    } else if (action === "apps" && res && typeof res === "object") {
      res = normalizeAppsResult(res, t.platform, { scope: payload?.scope, filter: payload?.filter, lines: payload?.lines, limit: payload?.limit });
    } else if (action === "processes" && res && typeof res === "object") {
      res = normalizeProcessesResult(res, t.platform, { filter: payload?.filter, lines: payload?.lines, limit: payload?.limit });
    } else if (action === "logs" && res && typeof res === "object") {
      res = normalizeLogsResult(res, t.platform, { filter: payload?.filter, lines: payload?.lines, limit: payload?.limit });
    } else if (action === "network" && res && typeof res === "object") {
      res = normalizeNetworkResult(res, t.platform, { filter: payload?.filter, lines: payload?.lines, limit: payload?.limit });
    } else if (action === "clipboard" && res && typeof res === "object") {
      res = normalizeClipboardResult(res, t.platform);
    }

    if (observeMode && res && typeof res === "object" && res.ok !== false) {
      const settleStart = Date.now();
      const maxSettleMs = payload?.settle_ms !== undefined ? Math.max(0, Math.min(3000, Number(payload.settle_ms))) : 360;
      let afterHash = beforeHash;
      let prevPollHash = "";
      let changed = false;
      if (maxSettleMs > 0) {
        const deadline = settleStart + maxSettleMs;
        while (Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, Math.min(60, Math.max(10, deadline - Date.now()))));
          const af = await captureSlotFrame(slot, { format: "png", fresh: true, settle: false }).catch(() => null);
          if (!af?.frame_hash) break;
          afterHash = af.frame_hash;
          if (beforeHash && afterHash !== beforeHash) changed = true;
          if (changed && prevPollHash && prevPollHash === afterHash) break;
          prevPollHash = afterHash;
        }
      } else {
        const af = await captureSlotFrame(slot, { format: "png", fresh: true, settle: false }).catch(() => null);
        if (af?.frame_hash) {
          afterHash = af.frame_hash;
          changed = Boolean(beforeHash && afterHash !== beforeHash);
        }
      }
      const [afterSnap, afterFg] = await Promise.all([
        execSlotAction(slot, { action: "snapshot", max: 80 }).catch(() => null),
        execSlotAction(slot, { action: "foreground" }).catch(() => null),
      ]);
      const uiDiff = computeUiDiff(prevElements, Array.isArray(afterSnap?.elements) ? afterSnap.elements : []);
      res = {
        ...res,
        effect: {
          settled_ms: Date.now() - settleStart,
          frame_changed: changed,
          before_hash: beforeHash,
          after_hash: afterHash,
          ...(afterFg?.ok ? { foreground: { app: afterFg.app, title: afterFg.title, bundle_id: afterFg.bundle_id } } : {}),
          ui_diff: uiDiff,
          ...(observeMode === "full" && afterSnap?.ok ? { elements: afterSnap.elements, snapshot: afterSnap.snapshot } : {}),
        },
      };
    }

    return res;
  };

  const execBatch = async (ops) => {
    if (!Array.isArray(ops) || !ops.length || ops.length > 32) {
      throw Object.assign(new Error("batch ops must be an array of 1..32 items"), { status: 400, code: "invalid_batch" });
    }
    const results = await Promise.all(ops.map(async (item) => {
      const t0 = Date.now();
      const slot = String(item?.slot || "").trim();
      try {
        if (item?.op === "screenshot" || item?.action === "screenshot") {
          const f = await captureSlotFrame(slot, { format: item.format, width: item.width, height: item.height, fresh: Boolean(item.fresh) });
          return {
            ok: true, slot, op: "screenshot", format: f.format, content_type: f.contentType,
            bytes: f.buffer.length, cached: f.cached, transport: f.transport, ms: Date.now() - t0,
            data_base64: f.buffer.toString("base64"),
          };
        }
        const out = await execSlotAction(slot, item);
        const itemOk = out?.ok !== false && out?.verdict !== "fail";
        return { ok: itemOk, slot, op: item?.action || "action", ms: Date.now() - t0, result: out };
      } catch (err) {
        return { ok: false, slot, op: item?.op || item?.action || "unknown", ms: Date.now() - t0, error: String(err?.message || err) };
      }
    }));
    return { ok: results.every((r) => r.ok), count: results.length, results };
  };

  const close = () => {
    closed = true;
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    for (const s of Array.from(activeRecorders.keys())) stopRecorder(s).catch(() => {});
    iosDriver?.close?.();
    macosDriver?.close?.();
    for (const c of androidGrpcPool.values()) c.close();
    for (const s of androidShellPool.values()) s.stop?.().catch?.(() => {});
    for (const d of androidUiDaemonPool.values()) d.stop?.().catch?.(() => {});
    for (const q of qmpPool.values()) q.close();
    for (const v of vncPool.values()) v.close();
    for (const sh of sshShellPool.values()) sh.close();
    androidGrpcPool.clear();
    androidShellPool.clear();
    androidUiDaemonPool.clear();
    qmpPool.clear();
    vncPool.clear();
    sshShellPool.clear();
    frameCache.clear();
  };

  // Non-blocking warm-up of VNC framebuffers, x86Sim MCP sessions, and idle Android MsUiDaemons
  // so request #1 on the live gateway hits hot RAM/HTTP/daemon paths immediately (never touches BUSY slots).
  const prewarm = async () => {
    if (!useFastPools || closed) return { ok: true, skipped: true };
    const warmed = [];
    const status = await getFleetStatus().catch(() => null);
    const busySet = new Set(
      (status?.slots || [])
        .filter((s) => /^BUSY|^IN_USE|^MANAGED|^PROD/.test(String(s.usage || "")))
        .map((s) => s.slot),
    );
    const tasks = [];
    for (const vmid of cfg.win11VmIds) {
      const slot = `win11-${vmid}`;
      tasks.push(
        captureSlotFrame(slot, { format: "png", fresh: false }).then(() => warmed.push(`${slot}:vnc`)).catch(() => {}),
      );
    }
    for (const lv of cfg.linuxVms.filter((x) => !x.role)) {
      tasks.push(
        captureSlotFrame(lv.slot, { format: "png", fresh: false }).then(() => warmed.push(`${lv.slot}:vnc`)).catch(() => {}),
      );
    }
    tasks.push(iosDriver.listDevices().then(() => warmed.push("ios-hub")).catch(() => {}));
    tasks.push(macosDriver.listDevices().then(() => warmed.push("macos-hub")).catch(() => {}));
    for (const idx of cfg.androidPoolSlots) {
      const slot = `android-a${idx}`;
      if (busySet.has(slot)) continue;
      const d = getAndroidUiDaemon(slot);
      if (d?.warmUp) tasks.push(d.warmUp().then(() => warmed.push(`${slot}:ui-daemon`)).catch(() => {}));
    }
    await Promise.allSettled(tasks);
    return { ok: true, warmed, skipped_busy: [...busySet] };
  };

  return {
    cfg,
    knownSlots,
    iosDriver,
    macosDriver,
    getCapabilities,
    getFleetStatus,
    checkLeaseAccess: (slot, owner) => checkVmLeaseAccess(slot, owner, { leasesFile: cfg.leasesFile }),
    claimSlot: (slot, a) => claimSlot(slot, { ...a, leasesFile: cfg.leasesFile, knownSlots: opts.validateKnownSlots === false ? null : knownSlots }),
    releaseSlot: (slot, a) => releaseSlot(slot, { ...a, leasesFile: cfg.leasesFile }),
    resolveSlotTarget,
    captureSlotFrame,
    captureSlotScreenshot,
    execSlotAction,
    execBatch,
    prewarm,
    close,
  };
}

export function formatFleetTable(report) {
  const lines = [`5-Platform VM Fleet @ ${report.timestamp} (total=${report.total}, leases=${report.leases_file})`];
  const hdr = `${"SLOT".padEnd(13)} ${"HOST".padEnd(11)} ${"OS".padEnd(24)} ${"STATE".padEnd(10)} ${"CPU%".padStart(5)} ${"RAM_MB".padStart(7)} ${"USAGE / OWNER".padEnd(26)} ENDPOINT`;
  lines.push(hdr, "-".repeat(hdr.length));
  for (const r of report.slots || []) {
    const cpu = r.cpu_pct || r.ram_mib ? Number(r.cpu_pct).toFixed(1) : "-";
    const ram = r.ram_mib ? String(r.ram_mib) : "-";
    lines.push(
      `${String(r.slot).padEnd(13)} ${String(r.host).padEnd(11)} ${String(r.os).slice(0, 24).padEnd(24)} ${String(r.state).padEnd(10)} ${cpu.padStart(5)} ${ram.padStart(7)} ${String(r.usage).slice(0, 26).padEnd(26)} ${r.endpoint}`,
    );
  }
  return lines.join("\n");
}
