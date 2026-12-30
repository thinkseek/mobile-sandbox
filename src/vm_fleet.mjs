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
  PersistentQmpClient,
  PersistentSshShell,
  PersistentVncClient,
  qmpMouse,
  qmpScreenshotPng,
  qmpSendKey,
  sshExec,
} from "./driver_desktop.mjs";
import { createX86SimDriver } from "./driver_x86sim.mjs";

const execFileAsync = promisify(execFile);

export const VM_PLATFORMS = Object.freeze(["android", "ios", "macos", "windows", "linux"]);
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
      const buf = await t.driver.screenshot(t.phone, { format: xFmt, fresh });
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

  const execSlotAction = async (slot, { action, target, x, y, width, height, text, key, command, button = "left", after = "none", steps } = {}) => {
    const t = resolveSlotTarget(slot);
    if (action !== "snapshot") bumpEpoch(slot);
    if (t.platform === "ios" || t.platform === "macos") {
      if (action === "snapshot") return await t.driver.snapshot(t.phone);
      if (action === "tap") return await t.driver.tap(t.phone, target, { after });
      if (action === "click") return await t.driver.pointer(t.phone, { x, y, action: "click", button });
      if (action === "type") return await t.driver.type(t.phone, text);
      if (action === "key") return await t.driver.key(t.phone, key);
      if (action === "batch") return await t.driver.batch(t.phone, steps, { after });
      throw Object.assign(new Error(`unsupported x86sim action: ${action}`), { status: 400, code: "invalid_action" });
    }
    if (t.platform === "windows" || t.platform === "linux") {
      if (action === "click") {
        const mOpts = { x, y, ...(width ? { width } : {}), ...(height ? { height } : {}), click: true, button };
        return useFastPools ? await getQmpClient(slot, t.qmpSock).mouse(mOpts) : await qmpMouse(t.qmpSock, mOpts);
      }
      if (action === "key") {
        return useFastPools ? await getQmpClient(slot, t.qmpSock).sendKey(key) : await qmpSendKey(t.qmpSock, key);
      }
      if (action === "exec") {
        if (useFastPools) {
          return await getSshShell(slot, t).exec(command);
        }
        return await sshExec({ host: "127.0.0.1", port: t.sshPort, user: t.sshUser, keyPath: cfg.keyPath, command, execFileImpl });
      }
      throw Object.assign(new Error(`unsupported desktop VM action: ${action}`), { status: 400, code: "invalid_action" });
    }
    if (t.platform === "android") {
      if (action === "exec") {
        if (useFastPools) {
          const r = await getAndroidShell(slot, t).exec(String(command || ""), { serial: t.serial, timeoutMs: 20_000 });
          return { ok: r.exitCode === 0, exitCode: r.exitCode, serial: t.serial, stdout: String(r.stdout || ""), stderr: String(r.stderr || ""), transport: "persistent-adb" };
        }
        const { stdout, stderr } = await execFileImpl(cfg.adbBin, ["-s", t.serial, "shell", String(command || "")], { timeout: 20_000 });
        return { ok: true, serial: t.serial, stdout: String(stdout || ""), stderr: String(stderr || ""), transport: "adb" };
      }
      if (action === "tap") {
        if (useFastPools && t.grpcPort) {
          await getAndroidGrpc(slot, t).tap(Math.round(Number(x)), Math.round(Number(y)));
          return { ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "android-grpc" };
        }
        await execFileImpl(cfg.adbBin, ["-s", t.serial, "shell", "input", "tap", String(Math.round(Number(x))), String(Math.round(Number(y)))], { timeout: 10_000 });
        return { ok: true, serial: t.serial, x: Number(x), y: Number(y), transport: "adb" };
      }
      if (action === "key" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).sendKey({ key: String(key || "") });
        return { ok: true, serial: t.serial, key: String(key || ""), transport: "android-grpc" };
      }
      if (action === "type" && useFastPools && t.grpcPort) {
        await getAndroidGrpc(slot, t).typeText(String(text || ""), { adbSerial: t.serial, adbShell: getAndroidShell(slot, t) });
        return { ok: true, serial: t.serial, typed: true, transport: "android-grpc" };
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
