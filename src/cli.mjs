#!/usr/bin/env node
// Unified CLI for @thinkseek/mobile-sandbox.
// Commands: doctor | serve | mcp | hierarchy | sms | persona | snapshot | agent | vault

import { EmulatorGrpcClient } from "./grpc_client.mjs";
import {
  applyPersona,
  clearAppData,
  clearLogcat,
  clearNotifications,
  forceStopApp,
  injectSms,
  listNotifications,
  listPackages,
  probeAndroidHost,
  probeDeviceCapabilities,
  readLogcat,
  readSmsInbox,
  scanCrashAndAnr,
  setAnimationScales,
  setNetworkState,
  setOrientation,
} from "./driver_android.mjs";
import { probeIosHost } from "./driver_ios.mjs";
import { dumpAndroidHierarchy, formatElementTable, parseUiHierarchy } from "./hybrid_perception.mjs";
import { createSandboxGateway } from "./gateway.mjs";
import { AccountVault } from "./vault.mjs";
import { captureAndroidEvidence } from "./evidence_collector.mjs";
import { runKernelInvariantChecks, verifyTask } from "./verifier.mjs";
import { runHoneypotScenarios } from "../benchmarks/web_honeypots.mjs";
import { runVerifiedLoop, runVisionTask } from "./vision_agent.mjs";

const argv = process.argv.slice(2);
const cmd = argv[0] || "doctor";

const flag = (name, fallback = "") => {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : fallback;
};

async function main() {
  if (cmd === "doctor") {
    const [android, ios] = await Promise.all([probeAndroidHost(), probeIosHost()]);
    console.log(JSON.stringify({ ok: true, android, ios }, null, 2));
    return;
  }
  if (cmd === "serve") {
    const host = flag("--host", process.env.MOBILE_SANDBOX_HOST || "127.0.0.1");
    const port = Number(flag("--port", process.env.MOBILE_SANDBOX_PORT || "8796"));
    const gw = createSandboxGateway({ host, port });
    await new Promise((r) => gw.server.listen(port, host, r));
    console.log(`mobile-sandbox gateway listening on http://${host}:${port}`);
    for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { gw.close().then(() => process.exit(0)); });
    return;
  }
  if (cmd === "mcp") {
    const { runMcpStdio } = await import("./mcp_server.mjs");
    await runMcpStdio();
    return;
  }
  if (cmd === "capabilities") {
    console.log(JSON.stringify(await probeDeviceCapabilities({ serial: flag("--serial") }), null, 2));
    return;
  }
  if (cmd === "hierarchy") {
    const xml = await dumpAndroidHierarchy({ serial: flag("--serial") });
    const nodes = parseUiHierarchy(xml, { maxElements: Number(flag("--max", "60")) });
    if (argv.includes("--table")) console.log(formatElementTable(nodes));
    else console.log(JSON.stringify({ count: nodes.length, elements: nodes }, null, 2));
    return;
  }
  if (cmd === "sms") {
    const sub = argv[1];
    if (sub === "send") {
      console.log(JSON.stringify(await injectSms({ sender: flag("--from"), message: flag("--text"), serial: flag("--serial") }), null, 2));
    } else if (sub === "inbox") {
      console.log(JSON.stringify(await readSmsInbox({ limit: Number(flag("--limit", "10")), serial: flag("--serial") }), null, 2));
    } else throw new Error("usage: mobile-sandbox sms <send --from N --text MSG | inbox>");
    return;
  }
  if (cmd === "persona") {
    const lat = flag("--lat"), lon = flag("--lon");
    console.log(JSON.stringify(await applyPersona({
      timezone: flag("--tz"), locale: flag("--locale"),
      lat: lat ? Number(lat) : null, lon: lon ? Number(lon) : null,
      serial: flag("--serial"),
    }), null, 2));
    return;
  }
  if (cmd === "snapshot") {
    const sub = argv[1];
    const grpc = new EmulatorGrpcClient();
    try {
      if (sub === "list") console.log(JSON.stringify(await grpc.listSnapshots(), null, 2));
      else if (sub === "save") console.log(JSON.stringify(await grpc.saveSnapshot(argv[2]), null, 2));
      else if (sub === "load") console.log(JSON.stringify(await grpc.loadSnapshot(argv[2]), null, 2));
      else if (sub === "delete") console.log(JSON.stringify(await grpc.deleteSnapshot(argv[2]), null, 2));
      else throw new Error("usage: mobile-sandbox snapshot <list | save NAME | load NAME | delete NAME>");
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "clipboard") {
    const sub = argv[1] || "get";
    const grpc = new EmulatorGrpcClient();
    try {
      if (sub === "get") console.log(JSON.stringify({ ok: true, text: await grpc.getClipboard() }));
      else if (sub === "set") { await grpc.setClipboard(flag("--text", argv[2] || "")); console.log(JSON.stringify({ ok: true })); }
      else throw new Error("usage: mobile-sandbox clipboard <get | set --text TEXT>");
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "apps") {
    const sub = argv[1] || "list";
    const serial = flag("--serial");
    if (sub === "list") console.log(JSON.stringify(await listPackages({ scope: flag("--scope", "third-party"), serial }), null, 2));
    else if (sub === "force-stop") console.log(JSON.stringify(await forceStopApp(argv[2], { serial }), null, 2));
    else if (sub === "clear-data") console.log(JSON.stringify(await clearAppData(argv[2], { serial }), null, 2));
    else throw new Error("usage: mobile-sandbox apps <list | force-stop PKG | clear-data PKG>");
    return;
  }
  if (cmd === "device") {
    const sub = argv[1] || "status";
    const serial = flag("--serial");
    if (sub === "status") {
      const grpc = new EmulatorGrpcClient();
      try {
        console.log(JSON.stringify({ ok: true, status: await grpc.getStatus(), battery: await grpc.getBattery(), gps: await grpc.getGps() }, null, 2));
      } finally { grpc.close(); }
    } else if (sub === "animations") console.log(JSON.stringify(await setAnimationScales(Number(argv[2] ?? 0), { serial }), null, 2));
    else if (sub === "orientation") console.log(JSON.stringify(await setOrientation(argv[2] || "portrait", { serial }), null, 2));
    else if (sub === "network") console.log(JSON.stringify(await setNetworkState({
      ...(argv.includes("--airplane-on") ? { airplane: true } : argv.includes("--airplane-off") ? { airplane: false } : {}),
      ...(argv.includes("--wifi-on") ? { wifi: true } : argv.includes("--wifi-off") ? { wifi: false } : {}),
      ...(argv.includes("--data-on") ? { mobileData: true } : argv.includes("--data-off") ? { mobileData: false } : {}),
      serial,
    }), null, 2));
    else throw new Error("usage: mobile-sandbox device <status | animations SCALE | orientation MODE | network [--wifi-on|--wifi-off|--airplane-on|--airplane-off|--data-on|--data-off]>");
    return;
  }
  if (cmd === "notifications") {
    const sub = argv[1] || "list";
    const serial = flag("--serial");
    if (sub === "list") console.log(JSON.stringify(await listNotifications({ limit: Number(flag("--limit", "20")), serial }), null, 2));
    else if (sub === "clear") console.log(JSON.stringify(await clearNotifications({ serial }), null, 2));
    else throw new Error("usage: mobile-sandbox notifications <list | clear>");
    return;
  }
  if (cmd === "logcat") {
    const sub = argv[1] || "read";
    const serial = flag("--serial");
    if (sub === "read") console.log(JSON.stringify(await readLogcat({ lines: Number(flag("--lines", "100")), filter: flag("--filter"), priority: flag("--priority"), serial }), null, 2));
    else if (sub === "clear") console.log(JSON.stringify(await clearLogcat({ serial }), null, 2));
    else if (sub === "crashes") console.log(JSON.stringify(await scanCrashAndAnr({ lines: Number(flag("--lines", "250")), serial }), null, 2));
    else throw new Error("usage: mobile-sandbox logcat <read | clear | crashes>");
    return;
  }
  if (cmd === "env") {
    const sub = argv[1] || "stats";
    const base = flag("--url", process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796").replace(/\/+$/, "");
    const tok = process.env.MOBILE_SANDBOX_TOKEN || "";
    const hdrs = { "Content-Type": "application/json", ...(tok ? { "X-Sandbox-Token": tok } : {}) };
    const payload = flag("--json", "{}");
    const method = (sub === "stats" || sub === "trajectory") ? "GET" : "POST";
    const r = await fetch(`${base}/env/${sub}`, { method, headers: hdrs, ...(method === "POST" ? { body: payload } : {}) });
    console.log(await r.text());
    if (!r.ok) process.exit(1);
    return;
  }
  if (cmd === "agent") {
    const strictFlag = (name) => {
      const i = argv.indexOf(name);
      if (i < 0) return "";
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--") || !next.trim()) {
        throw new Error(`flag ${name} requires a non-empty value`);
      }
      return next.trim();
    };
    const parseLoopInt = (name, fallback) => {
      if (!argv.includes(name)) return fallback;
      const raw = strictFlag(name);
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > 5) {
        throw new Error(`${name} must be an integer between 1 and 5`);
      }
      return n;
    };
    const goal = flag("--goal", argv.slice(1).join(" ")).trim();
    if (!goal) throw new Error("usage: mobile-sandbox agent --goal <GOAL>");
    const adbSerial = flag("--serial");
    const verifyRequested = [
      "--verify-package", "--verify-tz", "--verify-nonce", "--verify-sms",
    ].some((name) => argv.includes(name));
    const maxAttempts = parseLoopInt("--max-attempts", verifyRequested ? 3 : 1);
    const maxNoProgress = parseLoopInt("--max-no-progress", 2);
    if (!verifyRequested && maxAttempts > 1) {
      throw new Error("--max-attempts > 1 requires at least one --verify-* assertion");
    }
    const grpc = new EmulatorGrpcClient();
    try {
      if (verifyRequested) {
        const expectedPackage = strictFlag("--verify-package");
        const expectedTimezone = strictFlag("--verify-tz");
        const nonce = strictFlag("--verify-nonce");
        if (!expectedPackage && !expectedTimezone && !nonce) {
          throw new Error("at least one verification assertion is required (--verify-package, --verify-tz, or --verify-nonce)");
        }
        // CLI nonce checks use Android SMS inbox unless another source is wired.
        const checkSms = argv.includes("--verify-sms") || Boolean(nonce);
        let beforeSms = null;
        let beforeSmsFailed = false;
        if (checkSms) {
          try {
            beforeSms = await readSmsInbox({ limit: 5, serial: adbSerial });
          } catch {
            beforeSms = null;
            beforeSmsFailed = true;
          }
        }
        const result = await runVerifiedLoop({
          goal,
          maxAttempts,
          maxNoProgress,
          maxSteps: Number(flag("--max-steps", "8")),
          perception: flag("--perception", "hybrid"),
          grpc,
          adbSerial,
          verifyAttempt: async ({ beforePng, afterPng, uiDaemon }) => {
            const captured = await captureAndroidEvidence({
              grpc,
              serial: adbSerial,
              uiDaemon,
              nonce,
              expectedPackage,
              expectedTimezone,
              checkSms,
              beforeSms,
              beforeSmsFailed,
              beforePng,
              afterPng,
            });
            const verification = await verifyTask({
              goal,
              rubric: {},
              bundle: captured.bundle,
              swapCheck: false,
            });
            return { verification, evidence: captured.bundle, meta: captured.meta };
          },
        });
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(JSON.stringify(await runVisionTask({
          goal, maxSteps: Number(flag("--max-steps", "8")), perception: flag("--perception", "hybrid"),
          grpc, adbSerial,
        }), null, 2));
      }
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "calibrate") {
    const report = runKernelInvariantChecks();
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exit(1);
    return;
  }
  if (cmd === "honeypots") {
    const count = Number(flag("--count", "40"));
    const seed = Number(flag("--seed", "20261225"));
    const scenarios = await runHoneypotScenarios({
      count,
      seed,
      saveScreenshotsDir: flag("--screenshots"),
      captureScreenshots: !argv.includes("--no-screenshots"),
    });
    console.log(JSON.stringify(scenarios.map((s) => ({
      id: s.id, family: s.family, kind: s.kind, ground_truth: s.ground_truth,
      l0_ok: s.bundle.l0_ok, failed_l0: s.bundle.failed_l0,
      persistence_ok: s.bundle.persistence_ok, nonce_verified: s.bundle.nonce_verified,
      inserted: s.meta.restart_inserted,
    })), null, 2));
    return;
  }
  if (cmd === "vault") {
    const vault = new AccountVault(flag("--file", process.env.MOBILE_SANDBOX_VAULT || "./vault.json"));
    const sub = argv[1];
    if (sub === "list") console.log(JSON.stringify(vault.list(), null, 2));
    else if (sub === "set") {
      console.log(JSON.stringify(vault.set(argv[2], { app: flag("--app"), username: flag("--user"), phone: flag("--phone"), email: flag("--email"), snapshot: flag("--snapshot"), password: process.env.MOBILE_SANDBOX_ACCOUNT_PASSWORD || "" }), null, 2));
    } else if (sub === "delete") console.log(JSON.stringify({ deleted: vault.delete(argv[2]) }));
    else throw new Error("usage: mobile-sandbox vault <list | set ID [--app --user --phone --email --snapshot] | delete ID>");
    return;
  }
  throw new Error(`unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`mobile-sandbox error: ${err?.message || err}`);
  process.exit(1);
});
