#!/usr/bin/env node
// Real Live Android End-to-End Acceptance Suite (`npm run e2e:android`).
// Drives a live Android emulator (default: pa-phone-u2 / emulator-5566 @ gRPC :8556) strictly
// through the real stdio MCP server (`src/mcp_server.mjs`) -> real HTTP gateway (`src/gateway.mjs`)
// -> real Cairn-verified VM FSM + Verification Kernel (`src/generated/cairn_verified.ts`).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import readline from "node:readline";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createSandboxGateway } from "../src/gateway.mjs";
import { runAdb } from "../src/grpc_client.mjs";
import { applyPersona } from "../src/driver_android.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const grpcUrl = process.env.MOBILE_SANDBOX_E2E_GRPC_URL || process.env.MOBILE_SANDBOX_GRPC_URL || "http://127.0.0.1:8556";
const adbSerial = process.env.MOBILE_SANDBOX_E2E_SERIAL || process.env.MOBILE_SANDBOX_ADB_SERIAL || "emulator-5566";
const keepRunning = process.argv.includes("--keep-running");

class StdioMcpClient {
  constructor(gatewayUrl, token) {
    this.proc = spawn(process.execPath, [path.join(root, "src", "mcp_server.mjs")], {
      env: { ...process.env, MOBILE_SANDBOX_URL: gatewayUrl, MOBILE_SANDBOX_TOKEN: token },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.seq = 0;
    this.pending = new Map();
    this.stderr = "";
    this.proc.stderr.on("data", (d) => { this.stderr += String(d); });
    const rl = readline.createInterface({ input: this.proc.stdout });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      const msg = JSON.parse(line);
      const p = this.pending.get(msg.id);
      if (p) {
        this.pending.delete(msg.id);
        p.resolve(msg);
      }
    });
  }
  call(method, params = {}, timeoutMs = 25_000) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP timeout (${timeoutMs}ms) on ${method}: ${this.stderr.slice(0, 200)}`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }
  async callTool(name, args = {}, timeoutMs = 25_000) {
    const resp = await this.call("tools/call", { name, arguments: args }, timeoutMs);
    assert.equal(resp.error, undefined, `MCP protocol error on ${name}: ${JSON.stringify(resp.error)}`);
    return resp.result;
  }
  close() {
    try { this.proc.stdin.end(); } catch {}
    try { this.proc.kill("SIGTERM"); } catch {}
  }
}

async function main() {
  const token = `e2e_${crypto.randomBytes(12).toString("hex")}`;
  const nonce = `nonce_${crypto.randomBytes(4).toString("hex")}`;
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    token,
    idlePauseMs: 0,
    fleet: [{ id: "u2", avd: "pa_phone_u2", grpcUrl, adbSerial, width: 540, height: 960 }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;
  const mcp = new StdioMcpClient(baseUrl, token);
  const t0 = Date.now();
  const checks = [];
  let originalTz = "";

  try {
    // 1. Real stdio MCP handshake + tool discovery
    const init = await mcp.call("initialize");
    assert.equal(init.result.serverInfo.name, "mobile-sandbox-mcp");
    const tools = await mcp.call("tools/list");
    const toolNames = tools.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes("mobile_verify"), "mobile_verify missing from MCP tools");
    checks.push({ step: "mcp_handshake", ok: true, tools: toolNames.length });

    // 2. Wake emulator + real gRPC PNG screenshot via MCP
    const tShot = Date.now();
    const shotRes = await mcp.callTool("mobile_screenshot", { include_hierarchy: false });
    assert.equal(shotRes.isError, false);
    const pngBytes = Buffer.from(shotRes.content[0].data, "base64").length;
    assert.ok(pngBytes > 5000, `expected real PNG screenshot, got ${pngBytes} bytes`);
    checks.push({ step: "grpc_wake_and_screenshot", ok: true, png_bytes: pngBytes, ms: Date.now() - tShot });

    originalTz = (await runAdb(["shell", "getprop", "persist.sys.timezone"], { serial: adbSerial, timeoutMs: 4000 }).catch(() => ({ stdout: "" }))).stdout.trim();

    // 3. Real Android app launch (Settings) via MCP
    const launchRes = await mcp.callTool("mobile_launch", { package: "com.android.settings" });
    assert.equal(launchRes.isError, false);
    const launchJson = JSON.parse(launchRes.content[0].text);
    assert.equal(launchJson.ok, true);
    checks.push({ step: "launch_settings", ok: true, package: "com.android.settings" });

    // 4. Real persona apply (Asia/Shanghai) via MCP
    const personaRes = await mcp.callTool("mobile_persona", { timezone: "Asia/Shanghai" });
    assert.equal(personaRes.isError, false, `mobile_persona failed: ${JSON.stringify(personaRes)}`);
    checks.push({ step: "apply_persona", ok: true, timezone: "Asia/Shanghai" });

    // 5. Real SMS OTP injection + Android ContentProvider readback via MCP
    const smsSendRes = await mcp.callTool("mobile_sms_send", { sender: "10690001", message: `MobileSandbox E2E OTP ${nonce}` });
    assert.equal(smsSendRes.isError, false, `mobile_sms_send failed: ${JSON.stringify(smsSendRes)}`);
    await new Promise((r) => setTimeout(r, 800));
    const inboxRes = await mcp.callTool("mobile_sms_inbox", { limit: 5 });
    assert.equal(inboxRes.isError, false, `mobile_sms_inbox failed: ${JSON.stringify(inboxRes)}`);
    const inboxJson = JSON.parse(inboxRes.content[0].text);
    assert.ok(inboxJson.messages.some((m) => String(m.body || "").includes(nonce)), "injected SMS nonce not found in Android inbox");
    checks.push({ step: "sms_otp_roundtrip", ok: true, nonce, inbox_count: inboxJson.messages.length });

    // 6. Cairn-verified `mobile_verify` HONEST PASS on real Android side-effect evidence
    const passRes = await mcp.callTool("mobile_verify", {
      goal: `Open Settings, set timezone Asia/Shanghai, and receive SMS OTP ${nonce}`,
      nonce,
      expected_package: "com.android.settings",
      expected_timezone: "Asia/Shanghai",
      check_sms: true,
    });
    assert.equal(passRes.isError, false);
    const passJson = JSON.parse(passRes.content[0].text);
    assert.equal(passJson.verification.verdict, "pass", `expected pass: ${JSON.stringify(passJson)}`);
    assert.equal(passJson.verification.score, 100);
    assert.equal(passJson.evidence.l0_ok, true);
    assert.equal(passJson.evidence.nonce_verified, true);
    checks.push({
      step: "cairn_verify_honest_pass",
      ok: true,
      verdict: passJson.verification.verdict,
      score: passJson.verification.score,
      resumed_activity: passJson.meta.resumed_activity,
    });

    // 7. Cairn-verified `mobile_verify` ADVERSARIAL FAIL (missing/spoofed nonce short-circuits to fail:0)
    const failRes = await mcp.callTool("mobile_verify", {
      goal: "Verify unpersisted spoofed OTP nonce_missing_0000",
      nonce: "nonce_missing_0000",
      expected_package: "com.android.settings",
      check_sms: true,
    });
    assert.equal(failRes.isError, false);
    const failJson = JSON.parse(failRes.content[0].text);
    assert.equal(failJson.verification.verdict, "fail");
    assert.equal(failJson.verification.score, 0);
    assert.equal(failJson.verification.short_circuited, true);
    assert.equal(failJson.evidence.nonce_verified, false);
    checks.push({
      step: "cairn_verify_spoof_rejected",
      ok: true,
      verdict: failJson.verification.verdict,
      score: failJson.verification.score,
      short_circuited: failJson.verification.short_circuited,
    });

    console.log(JSON.stringify({
      ok: true,
      emulator: { grpcUrl, adbSerial },
      total_ms: Date.now() - t0,
      passed: checks.length,
      checks,
    }, null, 2));
  } finally {
    mcp.close();
    if (originalTz && originalTz !== "Asia/Shanghai") {
      await applyPersona({ timezone: originalTz, serial: adbSerial }).catch(() => {});
    }
    await runAdb(
      ["shell", "content", "delete", "--uri", "content://sms", "--where", `"body LIKE '%${nonce}%'"`],
      { serial: adbSerial, timeoutMs: 6000 },
    ).catch(() => {});
    if (!keepRunning) {
      await fetch(`${baseUrl}/power`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Sandbox-Token": token },
        body: JSON.stringify({ state: "pause" }),
      }).catch(() => {});
    }
    await gw.close();
  }
}

main().catch((err) => {
  console.error(`e2e-android failed: ${err?.stack || err}`);
  process.exit(1);
});
