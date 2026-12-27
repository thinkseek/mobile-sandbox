#!/usr/bin/env node
// Live KVM Android 15 Throughput & RL Bottleneck Benchmark (`node benchmarks/rl_bench.mjs`).
// Benchmarks real `u1` (emulator-5564 / :8554) and `u2` (emulator-5566 / :8556) through
// `createSandboxGateway`, tests new hardware gRPC RPCs, and restores `pa_ready` in finally.

import { performance } from "node:perf_hooks";
import crypto from "node:crypto";
import { createSandboxGateway } from "../src/gateway.mjs";
import { EmulatorGrpcClient, runAdb } from "../src/grpc_client.mjs";
import { dumpAndroidHierarchy, parseUiHierarchy } from "../src/hybrid_perception.mjs";
import { UiHierarchyDaemon } from "../src/fast_hierarchy.mjs";
import { captureBatchedAndroidState, listNotifications, scanCrashAndAnr, setAnimationScales } from "../src/driver_android.mjs";
import { captureAndroidEvidence } from "../src/evidence_collector.mjs";

const U1 = { id: "u1", avd: "pa_phone_u1", grpcUrl: "http://127.0.0.1:8554", adbSerial: "emulator-5564", width: 540, height: 960 };
const U2 = { id: "u2", avd: "pa_phone_u2", grpcUrl: "http://127.0.0.1:8556", adbSerial: "emulator-5566", width: 540, height: 960 };
const SNAP = process.env.RL_BENCH_SNAPSHOT || "pa_ready";

async function measure(label, fn) {
  const t0 = performance.now();
  try {
    const meta = await fn();
    return { label, ok: true, ms: Number((performance.now() - t0).toFixed(1)), meta };
  } catch (err) {
    return { label, ok: false, ms: Number((performance.now() - t0).toFixed(1)), error: String(err?.message || err) };
  }
}

async function reqJson(base, token, method, path, body) {
  const r = await fetch(`${base}${path}`, {
    method,
    headers: { "Content-Type": "application/json", "X-Sandbox-Token": token },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const data = await r.json().catch(() => ({ ok: false, status: r.status }));
  return { status: r.status, ok: r.ok, data };
}

async function main() {
  const token = `bench_${crypto.randomBytes(8).toString("hex")}`;
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, token, idlePauseMs: 0, fleet: [U1, U2] });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  const results = [];
  const g1 = gw.slots.get("u1").grpcClient;
  const g2 = gw.slots.get("u2").grpcClient;

  try {
    // Wake both slots cleanly.
    await reqJson(base, token, "POST", "/power?phone=u1", { state: "resume" });
    await reqJson(base, token, "POST", "/power?phone=u2", { state: "resume" });

    // Wait briefly for ADB readiness.
    const w1 = await reqJson(base, token, "POST", "/snapshot?phone=u1", { action: "load", name: SNAP });
    const w2 = await reqJson(base, token, "POST", "/snapshot?phone=u2", { action: "load", name: SNAP });
    results.push({ label: "snapshot.reset(u1)", ok: w1.ok, ms: w1.data.reset_ms, meta: { adb_ready: w1.data.adb_ready, adb_wait_ms: w1.data.adb_wait_ms } });
    results.push({ label: "snapshot.reset(u2)", ok: w2.ok, ms: w2.data.reset_ms, meta: { adb_ready: w2.data.adb_ready, adb_wait_ms: w2.data.adb_wait_ms } });

    // 1. Frame capture latency (PNG vs RGB888)
    for (const [label, opts] of [
      ["frame.png(540x960)", { format: 0, width: 540, height: 960 }],
      ["frame.png(360x640)", { format: 0, width: 360, height: 640 }],
      ["frame.rgb888(360x640)", { format: 2, width: 360, height: 640 }],
    ]) {
      results.push(await measure(label, async () => {
        const times = [];
        let bytes = 0;
        for (let i = 0; i < 5; i++) {
          const t0 = performance.now();
          const buf = await g1.getScreenshot(opts);
          times.push(performance.now() - t0);
          bytes = buf.length;
        }
        return { bytes, avg_ms: Number((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1)), min_ms: Number(Math.min(...times).toFixed(1)) };
      }));
    }

    // 2. UI Hierarchy: legacy uiautomator dump vs persistent MsUiDaemon
    results.push(await measure("hierarchy.legacy_uiautomator", async () => {
      const r = await dumpAndroidHierarchy({ serial: U1.adbSerial, timeoutMs: 10_000 });
      const xml = typeof r === "string" ? r : r.xml;
      return { nodes: parseUiHierarchy(xml).length, xml_bytes: xml.length };
    }));
    const d = new UiHierarchyDaemon();
    try {
      results.push(await measure("hierarchy.daemon_cold", async () => {
        const r = await d.dump({ adbBin: g1.adbBin, serial: U1.adbSerial, execAdb: runAdb });
        return { nodes: parseUiHierarchy(r.xml).length, xml_bytes: r.xml.length };
      }));
      results.push(await measure("hierarchy.daemon_warm_x5_avg", async () => {
        const times = [];
        let nodes = 0;
        for (let i = 0; i < 5; i++) {
          const t0 = performance.now();
          const r = await d.dump({ adbBin: g1.adbBin, serial: U1.adbSerial, execAdb: runAdb });
          times.push(performance.now() - t0);
          nodes = parseUiHierarchy(r.xml).length;
        }
        return { nodes, avg_ms: Number((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1)), min_ms: Number(Math.min(...times).toFixed(1)) };
      }));
    } finally {
      await d.stop();
    }

    // 3. Evidence collection: unbatched mock-style vs real batched single roundtrip
    results.push(await measure("evidence.batched_single_roundtrip", async () => {
      const r = await captureBatchedAndroidState({ serial: U1.adbSerial, settingsKeys: [{ namespace: "global", key: "animator_duration_scale" }], checkCrash: true });
      return { pkg: r.resumed_package, tz: r.timezone, batched: r.batched, crash: r.crash_scan?.crash_detected };
    }));
    results.push(await measure("evidence.full_captureAndroidEvidence", async () => {
      const r = await captureAndroidEvidence({ grpc: g1, serial: U1.adbSerial, adbShell: gw.slots.get("u1").adbShell, expectedPackage: "com.google.android.apps.nexuslauncher", requireNoCrash: true });
      return { batched: r.meta.batched_state, l0_ok: r.bundle.l0_ok, pkg: r.meta.resumed_package };
    }));

    // 4. Hardware gRPC RPC smoke tests (verify live QEMU 15 support!)
    results.push(await measure("grpc.getStatus", () => g1.getStatus()));
    results.push(await measure("grpc.getBattery", () => g1.getBattery()));
    results.push(await measure("grpc.setBattery(77, DISCHARGING)", async () => {
      await g1.setBattery({ chargeLevel: 77, charger: "NONE", status: "DISCHARGING" });
      return await g1.getBattery();
    }));
    results.push(await measure("grpc.setGps+getGps", async () => {
      await g1.setGps({ latitude: 39.9042, longitude: 116.4074, altitude: 43 });
      return await g1.getGps();
    }));
    results.push(await measure("grpc.touchFingerprint", () => g1.touchFingerprint(1, 50)));
    results.push(await measure("grpc.getClipboard", async () => ({ text_len: (await g1.getClipboard()).length })));
    results.push(await measure("grpc.pinch", () => g1.pinch(270, 480, 100, 220, { steps: 6 })));
    results.push(await measure("android.notifications", () => listNotifications({ limit: 5, serial: U1.adbSerial })));
    results.push(await measure("android.scanCrashAndAnr", () => scanCrashAndAnr({ lines: 120, serial: U1.adbSerial, adbShell: gw.slots.get("u1").adbShell })));
    results.push(await measure("android.disableAnimations", () => setAnimationScales(0, { serial: U1.adbSerial })));

    // 5. RL Env single-slot step() speed across obs_modes
    for (const mode of ["hybrid", "vision", "rgb888", "tree"]) {
      await reqJson(base, token, "POST", "/env/reset?phone=u1", { obs_mode: mode, max_steps: 20, disable_animations: false });
      results.push(await measure(`rl.step(${mode})_x4_avg`, async () => {
        const times = [];
        for (let i = 0; i < 4; i++) {
          const r = await reqJson(base, token, "POST", "/env/step?phone=u1", { action: "tap", x: 10, y: 10, obs_mode: mode, include_activity: false });
          if (!r.ok) throw new Error(JSON.stringify(r.data));
          times.push(r.data.info.step_ms);
        }
        const avg = times.reduce((a, b) => a + b, 0) / times.length;
        return { avg_ms: Number(avg.toFixed(1)), est_steps_per_sec: Number((1000 / avg).toFixed(2)) };
      }));
    }

    // 6. Vectorized dual-slot VecEnv batch (u1 + u2 parallel)
    await reqJson(base, token, "POST", "/env/batch", {
      ops: [
        { phone_id: "u1", op: "reset", obs_mode: "hybrid", max_steps: 10 },
        { phone_id: "u2", op: "reset", obs_mode: "hybrid", max_steps: 10 },
      ],
    });
    results.push(await measure("rl.vecenv_batch(2x_hybrid)_x3", async () => {
      let totalSteps = 0;
      const t0 = performance.now();
      for (let i = 0; i < 3; i++) {
        const r = await reqJson(base, token, "POST", "/env/batch", {
          ops: [
            { phone_id: "u1", op: "step", action: "tap", x: 10, y: 10, obs_mode: "hybrid", include_activity: false },
            { phone_id: "u2", op: "step", action: "tap", x: 10, y: 10, obs_mode: "hybrid", include_activity: false },
          ],
        });
        totalSteps += r.data.succeeded || 0;
      }
      const wallMs = performance.now() - t0;
      return { total_steps: totalSteps, wall_ms: Number(wallMs.toFixed(1)), agg_steps_per_sec: Number(((totalSteps * 1000) / wallMs).toFixed(2)) };
    }));

    console.log(JSON.stringify({ ok: results.every((r) => r.ok), snapshot: SNAP, results }, null, 2));
  } finally {
    // Always restore both live slots cleanly to `pa_ready`.
    await g1.loadSnapshot(SNAP).catch(() => {});
    await g2.loadSnapshot(SNAP).catch(() => {});
    await reqJson(base, token, "POST", "/power?phone=u1", { state: "pause" }).catch(() => {});
    await reqJson(base, token, "POST", "/power?phone=u2", { state: "pause" }).catch(() => {});
    await gw.close();
  }
}

main().catch((err) => {
  console.error(`rl_bench failed: ${err?.stack || err}`);
  process.exit(1);
});
