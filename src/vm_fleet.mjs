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

import fs from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { EmulatorGrpcClient, findAdbBin } from "./grpc_client.mjs";
import { PersistentAdbShell } from "./adb_shell.mjs";
import {
  listPackages,
  openAndroidUrl,
  parseResumedActivity,
  readLogcat,
  scanCrashAndAnr,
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

const execFileAsync = promisify(execFile);

export const VM_PLATFORMS = Object.freeze(["android", "ios", "macos", "windows", "linux"]);
export const VM_CONTROL_ACTIONS = Object.freeze([
  "screenshot", "snapshot", "foreground",
  "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
  "type", "key", "hotkey", "button", "launch", "clipboard", "location",
  "logs", "processes", "apps", "network", "exec", "batch",
]);
const READ_ONLY_ACTIONS = new Set(["snapshot", "foreground", "logs", "processes", "apps", "network"]);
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

export function parseEstablishedCounts(ssOutput) {
  const counts = new Map();
  const peerSelfQemu = new Set();
  const lines = String(ssOutput || "").split("\n");
  const loopRe = /^(?:127\.0\.0\.1|\[::1\]|::ffff:127\.0\.0\.1):(\d+)$/;
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const [, , localAddr, peerAddr, proc] = parts;
    if (proc.includes("qemu-system")) {
      const m = loopRe.exec(peerAddr);
      if (m) peerSelfQemu.add(`${m[1]}|${localAddr}`);
    }
  }
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const [, , localAddr, peerAddr] = parts;
    const m = loopRe.exec(localAddr);
    if (!m) continue;
    if (peerSelfQemu.has(`${m[1]}|${peerAddr}`)) continue;
    const p = Number(m[1]);
    counts.set(p, (counts.get(p) || 0) + 1);
  }
  return counts;
}

export function sumProcTreeStats(psOutput, rootPid) {
  if (!rootPid || rootPid <= 0) return { cpu_pct: 0, ram_mib: 0 };
  const rows = [];
  for (const line of String(psOutput || "").split("\n")) {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 4) continue;
    const pid = Number(parts[0]), ppid = Number(parts[1]), cpu = Number(parts[2]), rss = Number(parts[3]);
    if (Number.isInteger(pid) && Number.isInteger(ppid) && Number.isFinite(cpu) && Number.isFinite(rss)) {
      rows.push({ pid, ppid, cpu, rss });
    }
  }
  const pids = new Set([rootPid]);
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
  let cpu = 0, rssKb = 0;
  for (const r of rows) {
    if (pids.has(r.pid)) {
      cpu += r.cpu;
      rssKb += r.rss;
    }
  }
  return { cpu_pct: Math.round(cpu * 10) / 10, ram_mib: Math.round(rssKb / 1024) };
}

export function defaultFleetCatalog({ vmToolsDir = process.env.MOBILE_SANDBOX_VM_TOOLS_DIR || "/data01/vm-tools" } = {}) {
  const keyPath = path.join(vmToolsDir, "keys/vm_ed25519");
  return {
    vmToolsDir,
    keyPath,
    leasesFile: path.join(vmToolsDir, "state/leases.json"),
    adbBin: process.env.MOBILE_SANDBOX_ADB || findAdbBin() || "/data01/android-dev/sdk/platform-tools/adb",
    mobileSandboxUrl: process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796",
    iosHost: {
      sshPort: 22213,
      hubUrl: process.env.MOBILE_SANDBOX_IOS_HUB_URL || "http://127.0.0.1:7380",
      hubToken: process.env.MOBILE_SANDBOX_IOS_HUB_TOKEN || "",
      hubTokenPath: path.join(vmToolsDir, "keys/x86sim-ios-hub.txt"),
      pool: "ios",
      slots: ["ios-1", "ios-2", "ios-3", "ios-4"],
    },
    macosHost: {
      sshPort: 22214,
      hubUrl: process.env.MOBILE_SANDBOX_MACOS_HUB_URL || "http://127.0.0.1:7381",
      hubToken: process.env.MOBILE_SANDBOX_MACOS_HUB_TOKEN || "",
      hubTokenPath: path.join(vmToolsDir, "keys/x86sim-macos-hub.txt"),
      env: { X86SIM_RETAIL_GPU: "1" },
      slots: ["macos-1", "macos-2"],
    },
    androidProd: [
      { slot: "android-u1", id: "u1", unit: "pa-phone-u1.service", os: "Android 15 Play", adbPort: 5564, grpcPort: 8554 },
      { slot: "android-u2", id: "u2", unit: "pa-phone-u2.service", os: "Android 15 Play", adbPort: 5566, grpcPort: 8556 },
    ],
    androidPoolSlots: [1, 2, 3, 4],
    win11VmIds: [21, 22],
    linuxVms: [
      { vmid: 11, slot: "linux-11", os: "Debian 12 XFCE+KVM", role: "" },
      { vmid: 13, slot: "linux-13", os: "Debian 13 iOS-Hub", role: "HOSTS_4x_IOS27" },
      { vmid: 14, slot: "linux-14", os: "Debian 13 macOS-Hub", role: "HOSTS_2x_MACOS27" },
    ],
    arm64Remote: [
      { slot: "arm64-1", host: "n199", unit: "n199:arm64-vm@1", endpoint: "n199:127.0.0.1:22301" },
      { slot: "arm64-2", host: "n199", unit: "n199:arm64-vm@2", endpoint: "n199:127.0.0.1:22302" },
    ],
  };
}

export function loadLeases(leasesFile, { nowMs = Date.now() } = {}) {
  try {
    if (!fs.existsSync(leasesFile)) return {};
    const raw = JSON.parse(fs.readFileSync(leasesFile, "utf8"));
    const out = {};
    for (const [k, v] of Object.entries(raw || {})) {
      if (!v?.expires_at_ms || v.expires_at_ms > nowMs) out[k] = v;
    }
    return out;
  } catch {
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
      fd = fs.openSync(lockPath, "wx");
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
    const data = loadLeases(leasesFile);
    const result = fn(data);
    const tmp = `${leasesFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o644 });
    fs.renameSync(tmp, leasesFile);
    return result;
  } finally {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(lockPath); } catch {}
  }
}

export function claimSlot(slot, { by, purpose = "testing", ttlMin = 120, force = false, leasesFile } = {}) {
  const cleanSlot = String(slot || "").trim();
  const cleanBy = String(by || "").trim();
  if (!SLOT_ID_RE.test(cleanSlot)) throw Object.assign(new Error(`invalid slot id: ${slot}`), { status: 400, code: "invalid_slot" });
  if (!cleanBy || cleanBy.length > 64) throw Object.assign(new Error("claim requires --by <owner>"), { status: 400, code: "invalid_owner" });
  const targetFile = leasesFile || defaultFleetCatalog().leasesFile;
  const ttl = Math.max(0, Math.min(10_080, Math.trunc(Number(ttlMin) || 0)));
  return withLeaseLock(targetFile, (data) => {
    const cur = data[cleanSlot];
    if (cur && cur.by !== cleanBy && !force) {
      return { ok: false, status: 409, error: "slot_claimed", slot: cleanSlot, lease: cur };
    }
    const nowMs = Date.now();
    const lease = {
      slot: cleanSlot,
      by: cleanBy,
      purpose: String(purpose || "testing").slice(0, 160),
      since: nowIso(),
      expires_at_ms: ttl > 0 ? nowMs + ttl * 60_000 : null,
    };
    data[cleanSlot] = lease;
    return { ok: true, status: 200, slot: cleanSlot, lease };
  });
}

export function releaseSlot(slot, { by = "", leasesFile } = {}) {
  const cleanSlot = String(slot || "").trim();
  if (!SLOT_ID_RE.test(cleanSlot)) throw Object.assign(new Error(`invalid slot id: ${slot}`), { status: 400, code: "invalid_slot" });
  const targetFile = leasesFile || defaultFleetCatalog().leasesFile;
  return withLeaseLock(targetFile, (data) => {
    const cur = data[cleanSlot];
    if (!cur) return { ok: true, status: 200, slot: cleanSlot, released: false, already_free: true };
    if (by && cur.by !== by) {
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
  const frameCacheMs = Math.max(0, Number(opts.frameCacheMs || 0));
  const backgroundRefreshMs = Math.max(0, Number(opts.backgroundRefreshMs || 0));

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
  const qmpPool = new Map();
  const vncPool = new Map();
  const sshShellPool = new Map();
  const winDirectPortState = new Map();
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
      const baseUsage = active_conns > 0
        ? `ACTIVE(${active_conns} conn)`
        : extra || (["active", "running", "running*", "ready"].includes(state) ? "IDLE" : state.toUpperCase());
      const usage = lease ? `IN_USE(${lease.by}: ${lease.purpose})` : baseUsage;
      slots.push({ slot, host, platform, os: osName, unit, state, cpu_pct, ram_mib, active_conns, lease, usage, endpoint, _baseUsage: baseUsage });
    };

    for (const p of cfg.androidProd) {
      const u = unitOf(p.unit);
      const st = sumProcTreeStats(psOut, u.pid);
      const vmState = msSlots.get(p.id)?.vm_state || (adbOnline.has(`emulator-${p.adbPort}`) ? "ONLINE" : "");
      pushSlot({
        slot: p.slot, host: "n252", platform: "android", os: p.os, unit: p.unit, state: u.state,
        ...st, endpoint: `adb:${p.adbPort} grpc:${p.grpcPort}`, extra: vmState ? `PA_PROD(${vmState})` : "PA_PROD",
      });
    }

    for (const idx of cfg.androidPoolSlots) {
      const adbP = 5568 + 2 * idx, grpcP = 8568 + 2 * idx;
      const unit = `vm-android@${idx}.service`;
      const u = unitOf(unit);
      const avdDir = path.join(cfg.vmToolsDir, `android-avd/pool_android16_${idx}.avd`);
      if (u.state === "inactive" && !fs.existsSync(avdDir)) continue;
      const st = sumProcTreeStats(psOut, u.pid);
      const extra = adbOnline.has(`emulator-${adbP}`) ? "" : (u.state === "active" ? "BOOTING" : "");
      pushSlot({
        slot: `android-a${idx}`, host: "n252", platform: "android", os: "Android 16.1 (36.1)", unit, state: u.state,
        ...st, ports: [grpcP], endpoint: `adb:${adbP} grpc:${grpcP}`, extra,
      });
    }

    for (const name of cfg.iosHost.slots) {
      const dev = iosMap.get(name) || {};
      const pl = iosPoolMap.get(name) || {};
      const extra = pl.holder ? `POOL_TAKEN(${pl.holder})` : "";
      pushSlot({
        slot: name, host: "n252(vm-13)", platform: "ios",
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
        slot: name, host: "n252(vm-14)", platform: "macos",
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
      const st = sumProcTreeStats(psOut, u.pid);
      const sshP = 22200 + vmid, rdpP = 33900 + vmid, vncP = 5900 + vmid;
      pushSlot({
        slot: `win11-${vmid}`, host: "n252", platform: "windows", os: "Win11 24H2 LTSC", unit, state: u.state,
        ...st, ports: [sshP, rdpP, vncP], endpoint: `ssh:${sshP} rdp:${rdpP} vnc:${vncP}`,
      });
    }

    for (const lv of cfg.linuxVms) {
      const inst = path.join(cfg.vmToolsDir, `instances/vm-${lv.vmid}`);
      if (!fs.existsSync(inst)) continue;
      const unit = `vm-pool@${lv.vmid}.service`;
      const u = qemuUnitOrPid(unitOf(unit), inst);
      const st = sumProcTreeStats(psOut, u.pid);
      const sshP = 22200 + lv.vmid, rdpP = 33900 + lv.vmid, vncP = 5900 + lv.vmid;
      pushSlot({
        slot: lv.slot, host: "n252", platform: "linux", os: lv.os, unit, state: u.state,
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

  const getFleetStatus = async ({ fresh = false } = {}) => {
    const now = Date.now();
    if (!fresh && statusCacheTtlMs > 0 && cachedStatus) {
      if (now - cachedStatusAt > statusCacheTtlMs && !closed) {
        refreshStatus().catch(() => {});
      }
      return sanitizeReport(overlayLeases(cachedStatus, cfg.leasesFile), true);
    }
    return sanitizeReport(await refreshStatus(), false);
  };

  if (backgroundRefreshMs > 0) {
    refreshStatus().catch(() => {});
    refreshTimer = setInterval(() => {
      if (!closed) refreshStatus().catch(() => {});
    }, backgroundRefreshMs);
    refreshTimer.unref?.();
  }

  const resolveSlotTarget = (slot) => {
    const s = String(slot || "").trim();
    if (!SLOT_ID_RE.test(s)) throw Object.assign(new Error(`invalid slot: ${slot}`), { status: 400, code: "invalid_slot" });
    if (s.startsWith("ios-")) return { platform: "ios", phone: s, driver: iosDriver };
    if (s.startsWith("macos-")) return { platform: "macos", phone: s, driver: macosDriver };
    const winM = /^win11-(\d+)$/.exec(s);
    if (winM) {
      const id = Number(winM[1]);
      return {
        platform: "windows",
        vmid: id,
        sshPort: 22200 + id,
        vncPort: 5900 + id,
        sshUser: "Administrator",
        qmpSock: path.join(cfg.vmToolsDir, `instances/vm-${id}/qmp.sock`),
      };
    }
    const linM = /^linux-(\d+)$/.exec(s);
    if (linM) {
      const id = Number(linM[1]);
      return {
        platform: "linux",
        vmid: id,
        sshPort: 22200 + id,
        vncPort: 5900 + id,
        sshUser: "tiger",
        qmpSock: path.join(cfg.vmToolsDir, `instances/vm-${id}/qmp.sock`),
      };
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

  const captureSlotFrame = async (slot, { format = "png", width = 0, height = 0, fresh = false, source = "auto" } = {}) => {
    const t = resolveSlotTarget(slot);
    const fmt = (format === "jpeg" || format === "rgb888") ? format : "png";
    const w = width > 0 ? Math.min(2560, Math.trunc(Number(width))) : 0;
    const h = height > 0 ? Math.min(1600, Math.trunc(Number(height))) : 0;
    const epoch = frameEpochs.get(slot) || 0;
    const cacheKey = `${slot}|${fmt}|${w}x${h}`;

    if (!fresh && frameCacheMs > 0) {
      const hit = frameCache.get(cacheKey);
      if (hit && hit.epoch === epoch && Date.now() - hit.at <= frameCacheMs) {
        return { ...hit.frame, cached: true };
      }
    }

    let frame;
    if (t.platform === "ios" || t.platform === "macos") {
      const xFmt = fmt === "jpeg" ? "jpeg" : "png";
      const buf = await t.driver.screenshot(t.phone, { format: xFmt, settle: Boolean(fresh) });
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

    if (frameCacheMs > 0 && (frameEpochs.get(slot) || 0) === epoch) {
      frameCache.set(cacheKey, { at: Date.now(), epoch, frame });
    }
    return frame;
  };

  const captureSlotScreenshot = async (slot, opts = {}) => (await captureSlotFrame(slot, opts)).buffer;

  const winDesktopCall = async (slot, target, method, route, body = null, { timeoutMs = 12_000 } = {}) => {
    const directPort = 17700 + Number(target.vmid || 0);
    if (directPort > 17700 && winDirectPortState.get(slot) !== false) {
      try {
        const res = await fetchImpl(`http://127.0.0.1:${directPort}${route}`, {
          method,
          ...(body !== null ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
          signal: AbortSignal.timeout(winDirectPortState.has(slot) ? timeoutMs : 350),
        });
        winDirectPortState.set(slot, true);
        const parsed = await res.json();
        return { ...parsed, transport: "win-agent-http" };
      } catch {
        if (!winDirectPortState.has(slot)) winDirectPortState.set(slot, false);
      }
    }
    const bodyB64 = body !== null ? Buffer.from(JSON.stringify(body), "utf8").toString("base64") : "";
    const ps = [
      `$req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:17777${route}")`,
      `$req.Method = "${method}"`,
      `$req.Timeout = ${Math.max(2000, timeoutMs)}`,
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

  const linuxUiCall = async (slot, target, argv, { timeoutMs = 12_000 } = {}) => {
    const cmd = `/usr/local/bin/vm-linux-ui.py ${argv.map(shellQuote).join(" ")}`;
    const out = useFastPools
      ? await getSshShell(slot, target).exec(cmd, { timeoutMs })
      : await sshExec({ host: "127.0.0.1", port: target.sshPort, user: target.sshUser, keyPath: cfg.keyPath, command: cmd, timeoutMs, execFileImpl });
    const txt = String(out.stdout || "").trim();
    const jsonStart = txt.indexOf("{");
    if (jsonStart < 0) throw new Error(`Linux UI helper failed on ${slot}: ${(out.stderr || txt).slice(0, 200)}`);
    const parsed = JSON.parse(txt.slice(jsonStart));
    return { ...parsed, transport: "linux-ui-ssh" };
  };

  const execSlotAction = async (slot, payload = {}) => {
    const {
      action, target, x, y, x2, y2, width, height, text, key, keys, command,
      button = "left", after = "none", steps, direction, amount, dy,
      app, url, bundle_id, bundleId, args, lines, filter, lat, lon,
      subaction, mode, scope, max, compact, diff, ocr,
    } = payload || {};
    const pkgName = payload?.package || bundle_id || bundleId || app || "";
    const t = resolveSlotTarget(slot);
    const isReadOnly = READ_ONLY_ACTIONS.has(action) || (action === "clipboard" && (subaction === "get" || mode === "get" || (subaction !== "set" && mode !== "set" && text === undefined)));
    if (!isReadOnly) bumpEpoch(slot);

    if (t.platform === "ios" || t.platform === "macos") {
      const pW = width || (t.platform === "macos" ? 1280 : 402);
      const pH = height || (t.platform === "macos" ? 800 : 874);
      if (action === "snapshot") return await t.driver.snapshot(t.phone, { compact: compact !== false, diff: Boolean(diff), ocr: Boolean(ocr), maxElements: Number(max) || 80 });
      if (action === "foreground") {
        if (t.platform === "ios") {
          const [snap, procs] = await Promise.all([
            t.driver.snapshot(t.phone, { compact: true }).catch(() => null),
            t.driver.processes(t.phone).catch(() => ({ processes: [] })),
          ]);
          const firstLine = String(snap?.snapshot || "").split(/\r?\n/).find((l) => l.trim()) || "";
          return { ok: true, platform: "ios", phone: t.phone, header: firstLine, process_count: (procs.processes || []).length, transport: snap?.transport || "hub-mcp" };
        }
        const procs = await t.driver.processes(t.phone);
        const apps = (procs.processes || [])
          .filter((p) => /\.app\/|Finder|Dock|Safari|Terminal|TextEdit|System Settings|oge-native/i.test(`${p.name || ""} ${p.path || ""}`))
          .slice(0, 20);
        return { ok: true, platform: "macos", phone: t.phone, apps, limitation: "foreground_window_inferred_from_processes_on_retail_macos", transport: procs.transport };
      }
      if (action === "tap") {
        if (target) return await t.driver.tap(t.phone, target, { after });
        if (Number.isFinite(Number(x)) && Number.isFinite(Number(y))) {
          return t.platform === "ios"
            ? await t.driver.tap(t.phone, `${Math.round(Number(x))},${Math.round(Number(y))}`, { after })
            : await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "click", button });
        }
        throw Object.assign(new Error("tap requires target or x,y"), { status: 400, code: "invalid_action" });
      }
      if (action === "click") return await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "click", button });
      if (action === "double_click") return await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "double-click", button });
      if (action === "right_click") return await t.driver.pointer(t.phone, { x, y, width: pW, height: pH, action: "right-click", button: "right" });
      if (action === "drag") return await t.driver.pointer(t.phone, { x, y, x2, y2, width: pW, height: pH, action: "drag", button, steps });
      if (action === "swipe") return await t.driver.swipe(t.phone, { direction, x1: payload?.x1 ?? x, y1: payload?.y1 ?? y, x2, y2, after });
      if (action === "scroll") return await t.driver.scroll(t.phone, { direction: direction || "down", amount: amount || 3, x, y, width: pW, height: pH, after });
      if (action === "type") return await t.driver.type(t.phone, text);
      if (action === "key") return await t.driver.key(t.phone, key);
      if (action === "hotkey") return await t.driver.hotkey(t.phone, keys || key);
      if (action === "button") return await t.driver.button(t.phone, payload?.name || key || "home", { ms: payload?.ms });
      if (action === "launch") return await t.driver.launch(t.phone, { bundleId: pkgName, url, args, after });
      if (action === "clipboard") {
        const cAct = subaction || mode || (text !== undefined ? "set" : "get");
        return await t.driver.clipboard(t.phone, { action: cAct, text });
      }
      if (action === "location") return await t.driver.location(t.phone, { action: subaction || "set", lat, lon });
      if (action === "logs") return await t.driver.logs(t.phone, { bundleId: pkgName || "com.apple.Preferences", lines: lines || 50, filter });
      if (action === "processes") return await t.driver.processes(t.phone);
      if (action === "apps") return await t.driver.apps(t.phone);
      if (action === "network") return await t.driver.network(t.phone, { lines: lines || 50 });
      if (action === "batch") return await t.driver.batch(t.phone, steps, { after });
      throw Object.assign(new Error(`unsupported x86sim action: ${action}`), { status: 400, code: "invalid_action" });
    }

    if (t.platform === "windows") {
      if (action === "exec") {
        return useFastPools
          ? await getSshShell(slot, t).exec(command)
          : await sshExec({ host: "127.0.0.1", port: t.sshPort, user: t.sshUser, keyPath: cfg.keyPath, command, execFileImpl });
      }
      if (action === "snapshot") return await winDesktopCall(slot, t, "GET", `/snapshot?max=${Math.max(5, Math.min(200, Math.trunc(Number(max) || 80)))}`);
      if (action === "foreground") return await winDesktopCall(slot, t, "GET", "/foreground");
      if (action === "logs") return await winDesktopCall(slot, t, "GET", `/logs?lines=${Math.max(1, Math.min(100, Math.trunc(Number(lines) || 20)))}`);
      if (action === "processes" || action === "apps") return await winDesktopCall(slot, t, "GET", "/processes");
      if (action === "clipboard") {
        const cAct = subaction || mode || (text !== undefined ? "set" : "get");
        return cAct === "set"
          ? await winDesktopCall(slot, t, "POST", "/clipboard", { text: String(text ?? "") })
          : await winDesktopCall(slot, t, "GET", "/clipboard");
      }
      if (action === "launch") return await winDesktopCall(slot, t, "POST", "/launch", { app: app || payload?.package || "", url: url || "", args: Array.isArray(args) ? args.join(" ") : (args || "") });
      if (action === "tap" || action === "click") {
        if (!useFastPools && !opts.winDesktopPreferAgent) {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return await qmpMouse(t.qmpSock, mOpts);
        }
        try {
          return await winDesktopCall(slot, t, "POST", "/input", { action: "click", x, y, button });
        } catch {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return useFastPools ? await getQmpClient(slot, t.qmpSock).mouse(mOpts) : await qmpMouse(t.qmpSock, mOpts);
        }
      }
      if (action === "double_click") return await winDesktopCall(slot, t, "POST", "/input", { action: "double_click", x, y, button });
      if (action === "right_click") return await winDesktopCall(slot, t, "POST", "/input", { action: "right_click", x, y, button: "right" });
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
        const r = await execSlotAction(slot, { action: "exec", command: "(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object -First 25 LocalAddress,LocalPort,RemoteAddress,RemotePort) | ConvertTo-Json -Compress" });
        return { ok: true, platform: "windows", connections: r.stdout.trim(), transport: r.transport };
      }
      throw Object.assign(new Error(`unsupported windows VM action: ${action}`), { status: 400, code: "invalid_action" });
    }

    if (t.platform === "linux") {
      if (action === "exec") {
        return useFastPools
          ? await getSshShell(slot, t).exec(command)
          : await sshExec({ host: "127.0.0.1", port: t.sshPort, user: t.sshUser, keyPath: cfg.keyPath, command, execFileImpl });
      }
      if (action === "snapshot") return await linuxUiCall(slot, t, ["snapshot", "--max", String(Math.max(5, Math.min(200, Math.trunc(Number(max) || 80))))]);
      if (action === "foreground") return await linuxUiCall(slot, t, ["foreground"]);
      if (action === "logs") return await linuxUiCall(slot, t, ["logs", "--lines", String(Math.max(1, Math.min(100, Math.trunc(Number(lines) || 25))))]);
      if (action === "processes" || action === "apps") return await linuxUiCall(slot, t, ["processes"]);
      if (action === "clipboard") {
        const cAct = subaction || mode || (text !== undefined ? "set" : "get");
        if (cAct === "set") {
          const b64 = Buffer.from(String(text ?? ""), "utf8").toString("base64");
          return await linuxUiCall(slot, t, ["clipboard-set", "--text-b64", b64]);
        }
        return await linuxUiCall(slot, t, ["clipboard-get"]);
      }
      if (action === "launch") {
        const lArgs = ["launch"];
        if (url) lArgs.push("--url", String(url));
        else if (app || payload?.package) lArgs.push("--app", String(app || payload?.package));
        if (Array.isArray(args)) lArgs.push(...args.map(String));
        return await linuxUiCall(slot, t, lArgs);
      }
      if (action === "tap" || action === "click") {
        if (!useFastPools) {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return await qmpMouse(t.qmpSock, mOpts);
        }
        try {
          return await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", String(button || "left"), "--count", "1"]);
        } catch {
          const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
          return await getQmpClient(slot, t.qmpSock).mouse(mOpts);
        }
      }
      if (action === "double_click") {
        return await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", String(button || "left"), "--count", "2"]);
      }
      if (action === "right_click") {
        return await linuxUiCall(slot, t, ["click", "--x", String(Math.round(Number(x))), "--y", String(Math.round(Number(y))), "--button", "right", "--count", "1"]);
      }
      if (action === "drag" || (action === "swipe" && Number.isFinite(Number(x2)) && Number.isFinite(Number(y2)))) {
        return await linuxUiCall(slot, t, [
          "drag",
          "--x", String(Math.round(Number(payload?.x1 ?? x))), "--y", String(Math.round(Number(payload?.y1 ?? y))),
          "--x2", String(Math.round(Number(x2))), "--y2", String(Math.round(Number(y2))),
          "--steps", String(Math.max(2, Math.min(30, Math.trunc(Number(steps) || 10)))),
        ]);
      }
      if (action === "scroll" || action === "swipe") {
        return await linuxUiCall(slot, t, [
          "scroll",
          "--x", String(x !== undefined ? Math.round(Number(x)) : -1),
          "--y", String(y !== undefined ? Math.round(Number(y)) : -1),
          "--direction", String(direction || "down"),
          "--amount", String(Math.max(1, Math.min(30, Math.trunc(Number(amount) || 3)))),
        ]);
      }
      if (action === "type") {
        const b64 = Buffer.from(String(text ?? ""), "utf8").toString("base64");
        return await linuxUiCall(slot, t, ["type", "--text-b64", b64]);
      }
      if (action === "key") {
        if (!useFastPools) return await qmpSendKey(t.qmpSock, key);
        try {
          return await linuxUiCall(slot, t, ["key", "--key", String(key || "")]);
        } catch {
          return await getQmpClient(slot, t.qmpSock).sendKey(key);
        }
      }
      if (action === "hotkey") {
        const combo = Array.isArray(keys) ? keys.join("+") : String(keys || key || "");
        return await linuxUiCall(slot, t, ["hotkey", "--keys", combo]);
      }
      if (action === "button") {
        const b = String(payload?.name || key || "home").toLowerCase();
        if (b === "home") return await linuxUiCall(slot, t, ["hotkey", "--keys", "ctrl+alt+d"]);
        if (b === "back") return await linuxUiCall(slot, t, ["hotkey", "--keys", "alt+left"]);
        return await linuxUiCall(slot, t, ["key", "--key", "super"]);
      }
      if (action === "network") {
        const r = await execSlotAction(slot, { action: "exec", command: "ss -Htnp state established | head -n 25" });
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
      if (action === "exec") return await runShell(command);
      if (action === "snapshot") {
        const xml = await dumpAndroidHierarchy({ adbBin: cfg.adbBin, serial: t.serial, adbShell });
        const elements = parseUiHierarchy(xml, { maxElements: Math.max(5, Math.min(200, Math.trunc(Number(max) || 60))) });
        return {
          ok: true,
          platform: "android",
          serial: t.serial,
          count: elements.length,
          elements,
          snapshot: formatElementTable(elements),
          transport: adbShell ? "persistent-adb" : "adb",
        };
      }
      if (action === "foreground") {
        const r = await runShell("dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -n 5", 8000);
        const component = String(parseResumedActivity(r.stdout) || "");
        const [pkg = "", activity = ""] = component.split("/");
        return { ok: true, platform: "android", serial: t.serial, package: pkg, activity, component, raw: r.stdout.trim(), transport: r.transport };
      }
      if (action === "logs") {
        const [logRes, crashRes] = await Promise.all([
          readLogcat({ lines: Math.max(1, Math.min(200, Math.trunc(Number(lines) || 50))), filter: filter || "", adbBin: cfg.adbBin, serial: t.serial, adbShell }),
          scanCrashAndAnr({ lines: 200, adbBin: cfg.adbBin, serial: t.serial, adbShell }),
        ]);
        return {
          ok: true,
          platform: "android",
          serial: t.serial,
          crashes: crashRes.crash_count || 0,
          anrs: crashRes.anr_count || 0,
          entries: logRes.lines || [],
          count: (logRes.lines || []).length,
          transport: adbShell ? "persistent-adb" : "adb",
        };
      }
      if (action === "processes") {
        const r = await runShell("ps -A -o PID,RSS,NAME | head -n 40", 8000);
        const procs = r.stdout.trim().split(/\r?\n/).slice(1).map((l) => {
          const p = l.trim().split(/\s+/);
          return p.length >= 3 ? { pid: Number(p[0]), mem_mb: Math.round(Number(p[1]) / 1024), name: p.slice(2).join(" ") } : { raw: l };
        });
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
          return { ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "android-grpc" };
        }
        await execFileImpl(cfg.adbBin, ["-s", t.serial, "shell", "input", "tap", String(Math.round(Number(x))), String(Math.round(Number(y)))], { timeout: 10_000 });
        return { ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "adb" };
      }
      if (action === "double_click" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).doubleTap(Math.round(Number(x)), Math.round(Number(y)));
        return { ok: true, serial: t.serial, action: "double_click", x: Number(x), y: Number(y), transport: "android-grpc" };
      }
      if (action === "right_click" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).longPress(Math.round(Number(x)), Math.round(Number(y)));
        return { ok: true, serial: t.serial, action: "long_press", x: Number(x), y: Number(y), transport: "android-grpc" };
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
        const mapped = ANDROID_BUTTON_MAP[String(keys || key || "").toLowerCase()] || String(keys || key || "GoHome");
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
        const cAct = subaction || mode || (text !== undefined ? "set" : "get");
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
        return { ok: true, slot, op: item?.action || "action", ms: Date.now() - t0, result: out };
      } catch (err) {
        return { ok: false, slot, op: item?.op || item?.action || "unknown", ms: Date.now() - t0, error: String(err?.message || err) };
      }
    }));
    return { ok: results.every((r) => r.ok), count: results.length, results };
  };

  const close = () => {
    closed = true;
    if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
    iosDriver?.close?.();
    macosDriver?.close?.();
    for (const c of androidGrpcPool.values()) c.close();
    for (const s of androidShellPool.values()) s.stop?.().catch?.(() => {});
    for (const q of qmpPool.values()) q.close();
    for (const v of vncPool.values()) v.close();
    for (const sh of sshShellPool.values()) sh.close();
    androidGrpcPool.clear();
    androidShellPool.clear();
    qmpPool.clear();
    vncPool.clear();
    sshShellPool.clear();
    frameCache.clear();
  };

  return {
    cfg,
    iosDriver,
    macosDriver,
    getFleetStatus,
    claimSlot: (slot, a) => claimSlot(slot, { ...a, leasesFile: cfg.leasesFile }),
    releaseSlot: (slot, a) => releaseSlot(slot, { ...a, leasesFile: cfg.leasesFile }),
    resolveSlotTarget,
    captureSlotFrame,
    captureSlotScreenshot,
    execSlotAction,
    execBatch,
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
