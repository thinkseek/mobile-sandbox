#!/usr/bin/env node
// Unified CLI for @thinkseek/mobile-sandbox.
// Commands: doctor | serve | mcp | hierarchy | sms | persona | snapshot | agent | vault

import { EmulatorGrpcClient } from "./grpc_client.mjs";
import { applyPersona, injectSms, probeAndroidHost, probeDeviceCapabilities, readSmsInbox } from "./driver_android.mjs";
import { probeIosHost } from "./driver_ios.mjs";
import { dumpAndroidHierarchy, formatElementTable, parseUiHierarchy } from "./hybrid_perception.mjs";
import { createSandboxGateway } from "./gateway.mjs";
import { AccountVault } from "./vault.mjs";
import { runKernelInvariantChecks } from "./verifier.mjs";
import { runHoneypotScenarios } from "../benchmarks/web_honeypots.mjs";
import { runVisionTask } from "./vision_agent.mjs";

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
      else throw new Error("usage: mobile-sandbox snapshot <list | save NAME | load NAME>");
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "agent") {
    const goal = flag("--goal", argv.slice(1).join(" "));
    const grpc = new EmulatorGrpcClient();
    try {
      console.log(JSON.stringify(await runVisionTask({
        goal, maxSteps: Number(flag("--max-steps", "8")), perception: flag("--perception", "hybrid"),
        grpc, adbSerial: flag("--serial"),
      }), null, 2));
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
