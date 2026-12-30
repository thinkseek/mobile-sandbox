#!/usr/bin/env node
// Live 5-Platform E2E Smoke Verification for @thinkseek/mobile-sandbox.
// Exercises Android 16.1, iOS 27.2, macOS 27.3.1, Windows 11 24H2, and Linux x86_64
// through both createVmFleetManager() and the HTTP Gateway (/vms, /vms/claim, /vms/release, /vms/frame.png, /vms/action).

import assert from "node:assert/strict";
import { createVmFleetManager, VM_PLATFORMS } from "../src/vm_fleet.mjs";
import { createSandboxGateway } from "../src/gateway.mjs";

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function assertPng(buf, label) {
  assert.ok(Buffer.isBuffer(buf) && buf.length > 1000, `${label}: PNG too small (${buf?.length || 0} bytes)`);
  assert.ok(buf.subarray(0, 8).equals(PNG_SIG), `${label}: invalid PNG signature`);
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  assert.ok(width >= 100 && height >= 100, `${label}: invalid PNG dimensions ${width}x${height}`);
  return { bytes: buf.length, width, height };
}

async function main() {
  const fleet = createVmFleetManager({ statusCacheTtlMs: 2500, frameCacheMs: 500 });
  try {
    const report = await fleet.getFleetStatus();
    assert.equal(report.ok, true);

    // 1. Verify all 5 platforms have online slots
    const onlineByPlatform = {};
    for (const p of VM_PLATFORMS) {
      const live = report.slots.filter((s) => s.platform === p && ["active", "running", "running*", "ready"].includes(s.state));
      onlineByPlatform[p] = live.map((s) => s.slot);
      assert.ok(live.length > 0, `platform ${p} has 0 online slots`);
    }

    // 2. Capture live PNG screenshots across all 5 platforms in parallel
    const targets = {
      android: process.env.E2E_ANDROID_SLOT || "android-a1",
      ios: process.env.E2E_IOS_SLOT || "ios-1",
      macos: process.env.E2E_MACOS_SLOT || "macos-1",
      windows: process.env.E2E_WINDOWS_SLOT || "win11-21",
      linux: process.env.E2E_LINUX_SLOT || "linux-11",
    };
    const shots = {};
    await Promise.all(Object.entries(targets).map(async ([plat, slot]) => {
      const t0 = Date.now();
      const frame = await fleet.captureSlotFrame(slot, { fresh: true });
      shots[plat] = { slot, transport: frame.transport, ...assertPng(frame.buffer, `${plat}/${slot}`), ms: Date.now() - t0 };
    }));

    // 3. Live non-destructive probe action on all 5 platforms
    const [andAct, iosAct, macAct, winAct, linAct] = await Promise.all([
      fleet.execSlotAction(targets.android, { action: "exec", command: "getprop ro.build.version.sdk_full" }),
      fleet.execSlotAction(targets.ios, { action: "snapshot" }),
      fleet.macosDriver.listDevices(),
      fleet.execSlotAction(targets.windows, { action: "exec", command: "hostname" }),
      fleet.execSlotAction(targets.linux, { action: "exec", command: "uname -srm" }),
    ]);
    assert.ok(String(andAct.stdout || "").trim().length > 0, "android getprop empty");
    assert.ok(String(iosAct.snapshot || "").trim().length > 0, "ios accessibility snapshot empty");
    assert.ok((macAct.phones || []).some((p) => p.name === targets.macos && p.state === "running"), "macos device not running");
    assert.ok(String(winAct.stdout || "").trim().toLowerCase().includes("win11"), `unexpected win11 hostname: ${winAct.stdout}`);
    assert.ok(String(linAct.stdout || "").includes("Linux"), `unexpected linux uname: ${linAct.stdout}`);

    // 4. Verify Gateway HTTP /vms routes + /vms/batch + atomic claim/release lifecycle on ephemeral port
    const mockGrpc = {
      width: 540, height: 960,
      async getVmState() { return { state: "RUNNING" }; },
      close() {},
    };
    const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const addr = gw.server.address();
    const base = `http://127.0.0.1:${addr.port}`;
    const testSlot = "linux-11";
    const testOwner = `e2e-5p-${process.pid}`;
    try {
      const vmsRes = await fetch(`${base}/vms`);
      assert.equal(vmsRes.status, 200);
      const vmsJson = await vmsRes.json();
      assert.equal(vmsJson.ok, true);
      assert.equal(vmsJson.platforms.length, 5);

      const claimRes = await fetch(`${base}/vms/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: testSlot, by: testOwner, purpose: "5-platform-e2e", ttl_min: 5 }),
      });
      assert.equal(claimRes.status, 200);

      const conflictRes = await fetch(`${base}/vms/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: testSlot, by: "other-agent", purpose: "conflict" }),
      });
      assert.equal(conflictRes.status, 409);

      const relRes = await fetch(`${base}/vms/release`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: testSlot, by: testOwner }),
      });
      assert.equal(relRes.status, 200);

      const frameRes = await fetch(`${base}/vms/frame.png?slot=${encodeURIComponent(targets.ios)}`);
      assert.equal(frameRes.status, 200);
      assertPng(Buffer.from(await frameRes.arrayBuffer()), "gateway /vms/frame.png");

      const batchRes = await fetch(`${base}/vms/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ops: [
            { slot: targets.android, op: "screenshot" },
            { slot: targets.ios, op: "screenshot", format: "jpeg" },
            { slot: targets.macos, op: "screenshot", format: "jpeg" },
            { slot: targets.windows, op: "screenshot" },
            { slot: targets.linux, op: "screenshot" },
          ],
        }),
      });
      assert.equal(batchRes.status, 200);
      const batchJson = await batchRes.json();
      assert.equal(batchJson.ok, true);
      assert.equal(batchJson.count, 5);
    } finally {
      await fleet.releaseSlot(testSlot, { by: testOwner });
      await gw.close();
    }

    console.log(JSON.stringify({
      ok: true,
      platforms_verified: 5,
      total_slots: report.total,
      online_by_platform: onlineByPlatform,
      screenshots: shots,
      probes: {
        android_sdk: String(andAct.stdout).trim(),
        ios_snapshot_chars: String(iosAct.snapshot).length,
        macos_running: (macAct.phones || []).filter((p) => p.state === "running").map((p) => p.name),
        windows_host: String(winAct.stdout).trim(),
        linux_uname: String(linAct.stdout).trim(),
      },
      gateway_vms_http: "PASS",
      gateway_vms_batch: "PASS",
    }, null, 2));
  } finally {
    fleet.close();
  }
}

main().catch((err) => {
  console.error("e2e-5platforms FAILED:", err?.stack || err);
  process.exit(1);
});
