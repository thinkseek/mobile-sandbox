#!/usr/bin/env node
// Live 5-Platform Performance Benchmark for @thinkseek/mobile-sandbox.
// Compares warm persistent transports (gRPC, x86Sim Hub MCP, VNC RFB incremental, PersistentQMP,
// PersistentSshShell, SWR /vms cache, /vms/batch) against pre-optimization cold baselines.

import { performance } from "node:perf_hooks";
import { PersistentQmpClient } from "../src/driver_desktop.mjs";
import { createVmFleetManager } from "../src/vm_fleet.mjs";
import { createSandboxGateway } from "../src/gateway.mjs";

const round = (v) => Math.round(v * 100) / 100;
const avg = (arr) => round(arr.reduce((a, b) => a + b, 0) / Math.max(1, arr.length));

async function timeN(n, fn) {
  const times = [];
  let last;
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    last = await fn(i);
    times.push(round(performance.now() - t0));
  }
  return { times, avg_ms: avg(times), min_ms: Math.min(...times), last };
}

async function main() {
  const fleet = createVmFleetManager({ statusCacheTtlMs: 2500, frameCacheMs: 500 });
  const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;

  try {
    // Warm up persistent pools once (measures steady-state automation throughput)
    const coldVms = await timeN(1, () => fetch(`${base}/vms?fresh=1`).then((r) => r.json()));
    const warmVms = await timeN(10, () => fetch(`${base}/vms`).then((r) => r.json()));

    // Warm up per-platform connections
    await Promise.all([
      fleet.captureSlotFrame("android-a1", { format: "rgb888", width: 360, height: 640, fresh: true }),
      fleet.captureSlotFrame("ios-1", { format: "jpeg", fresh: true }),
      fleet.captureSlotFrame("macos-1", { format: "jpeg", fresh: true }),
      fleet.captureSlotFrame("win11-21", { fresh: true }),
      fleet.captureSlotFrame("linux-11", { fresh: true }),
      fleet.execSlotAction("linux-11", { action: "exec", command: "uname -s" }),
      fleet.execSlotAction("win11-21", { action: "exec", command: "$env:COMPUTERNAME" }),
      fleet.execSlotAction("android-a1", { action: "exec", command: "getprop ro.build.version.sdk_full" }),
    ]);

    const results = {
      fleet_vms_cold_fresh_ms: coldVms.avg_ms,
      fleet_vms_warm_swr_ms: warmVms.avg_ms,
      android_grpc_rgb360_fresh_ms: (await timeN(5, () => fleet.captureSlotFrame("android-a1", { format: "rgb888", width: 360, height: 640, fresh: true }))).avg_ms,
      android_grpc_png_fresh_ms: (await timeN(3, () => fleet.captureSlotFrame("android-a1", { format: "png", width: 540, height: 960, fresh: true }))).avg_ms,
      android_frame_cached_ms: (await timeN(10, () => fleet.captureSlotFrame("android-a1", { format: "png", width: 540, height: 960 }))).avg_ms,
      android_shell_warm_ms: (await timeN(5, () => fleet.execSlotAction("android-a1", { action: "exec", command: "getprop ro.build.version.sdk_full" }))).avg_ms,
      ios_hub_jpeg_fresh_ms: (await timeN(3, () => fleet.captureSlotFrame("ios-1", { format: "jpeg", fresh: true }))).avg_ms,
      ios_frame_cached_ms: (await timeN(10, () => fleet.captureSlotFrame("ios-1", { format: "jpeg" }))).avg_ms,
      ios_hub_snapshot_ms: (await timeN(3, () => fleet.execSlotAction("ios-1", { action: "snapshot" }))).avg_ms,
      macos_hub_jpeg_fresh_ms: (await timeN(3, () => fleet.captureSlotFrame("macos-1", { format: "jpeg", fresh: true }))).avg_ms,
      macos_frame_cached_ms: (await timeN(10, () => fleet.captureSlotFrame("macos-1", { format: "jpeg" }))).avg_ms,
      win11_vnc_unchanged_ms: (await timeN(10, () => fleet.captureSlotFrame("win11-21", { format: "png" }))).avg_ms,
      win11_ssh_warm_ms: (await timeN(5, () => fleet.execSlotAction("win11-21", { action: "exec", command: "$env:COMPUTERNAME" }))).avg_ms,
      win11_qmp_warm_ms: await (async () => {
        const q = new PersistentQmpClient("/data01/vm-tools/instances/vm-21/qmp.sock");
        try {
          await q.status();
          return (await timeN(10, () => q.status())).avg_ms;
        } finally { q.close(); }
      })(),
      linux_vnc_unchanged_ms: (await timeN(10, () => fleet.captureSlotFrame("linux-11", { format: "png" }))).avg_ms,
      linux_ssh_warm_ms: (await timeN(5, () => fleet.execSlotAction("linux-11", { action: "exec", command: "uname -s" }))).avg_ms,
      batch_all5_warm_http_ms: (await timeN(5, () => fetch(`${base}/vms/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ops: [
            { slot: "android-a1", op: "screenshot" },
            { slot: "ios-1", op: "screenshot", format: "jpeg" },
            { slot: "macos-1", op: "screenshot", format: "jpeg" },
            { slot: "win11-21", op: "screenshot" },
            { slot: "linux-11", op: "screenshot" },
          ],
        }),
      }).then((r) => r.json()))).avg_ms,
    };

    const baselines = {
      fleet_vms_ms: 1946.06,
      android_screenshot_ms: 477.15,
      ios_screenshot_ms: 442.75,
      ios_snapshot_ms: 356.40,
      macos_screenshot_ms: 369.09,
      win11_screenshot_ms: 151.0,
      win11_exec_ms: 1217.69,
      linux_screenshot_ms: 147.0,
      linux_exec_ms: 147.62,
    };

    const speedups = {
      fleet_vms_warm_x: round(baselines.fleet_vms_ms / Math.max(0.01, results.fleet_vms_warm_swr_ms)),
      android_raw_rgb_x: round(baselines.android_screenshot_ms / Math.max(0.01, results.android_grpc_rgb360_fresh_ms)),
      android_cached_x: round(baselines.android_screenshot_ms / Math.max(0.01, results.android_frame_cached_ms)),
      ios_jpeg_fresh_x: round(baselines.ios_screenshot_ms / Math.max(0.01, results.ios_hub_jpeg_fresh_ms)),
      ios_cached_x: round(baselines.ios_screenshot_ms / Math.max(0.01, results.ios_frame_cached_ms)),
      ios_snapshot_x: round(baselines.ios_snapshot_ms / Math.max(0.01, results.ios_hub_snapshot_ms)),
      macos_jpeg_fresh_x: round(baselines.macos_screenshot_ms / Math.max(0.01, results.macos_hub_jpeg_fresh_ms)),
      macos_cached_x: round(baselines.macos_screenshot_ms / Math.max(0.01, results.macos_frame_cached_ms)),
      win11_vnc_unchanged_x: round(baselines.win11_screenshot_ms / Math.max(0.01, results.win11_vnc_unchanged_ms)),
      win11_exec_warm_x: round(baselines.win11_exec_ms / Math.max(0.01, results.win11_ssh_warm_ms)),
      linux_vnc_unchanged_x: round(baselines.linux_screenshot_ms / Math.max(0.01, results.linux_vnc_unchanged_ms)),
      linux_exec_warm_x: round(baselines.linux_exec_ms / Math.max(0.01, results.linux_ssh_warm_ms)),
    };

    console.log(JSON.stringify({ ok: true, baselines_ms: baselines, results_ms: results, speedups }, null, 2));
  } finally {
    await gw.close();
    fleet.close();
  }
}

main().catch((err) => {
  console.error("bench:5platforms FAILED:", err?.stack || err);
  process.exit(1);
});
