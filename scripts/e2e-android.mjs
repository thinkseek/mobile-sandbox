#!/usr/bin/env node
// Real Live Android End-to-End Acceptance Suite (`npm run e2e:android`).
// Drives a live Android emulator (default: pa-phone-u2 / emulator-5566 @ gRPC :8556) strictly
// through the real stdio MCP server (`src/mcp_server.mjs`) -> real HTTP gateway (`src/gateway.mjs`)
// -> real Cairn-verified VM FSM + Action Guard + Verifier + Closed-Loop Controller (`cairn_verified.ts`).

import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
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
  call(method, params = {}, timeoutMs = 45_000) {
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
  async callTool(name, args = {}, timeoutMs = 45_000) {
    const resp = await this.call("tools/call", { name, arguments: args }, timeoutMs);
    assert.equal(resp.error, undefined, `MCP protocol error on ${name}: ${JSON.stringify(resp.error)}`);
    return resp.result;
  }
  close() {
    try { this.proc.stdin.end(); } catch {}
    try { this.proc.kill("SIGTERM"); } catch {}
  }
}

/**
 * Local deterministic VLM mock on 127.0.0.1:0 so the closed loop runs on REAL Android hardware
 * (real gRPC, real ADB, real dumpsys/SMS/Settings) with zero external paid API dependency.
 */
async function startDeterministicLoopVlm() {
  let mode = "self_correct";
  let turnInMode = 0;
  const seenFeedback = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      const body = JSON.parse(raw || "{}");
      const userParts = body?.messages?.[1]?.content || [];
      const userText = Array.isArray(userParts)
        ? userParts.map((p) => p?.text || "").join("\n")
        : String(userParts || "");
      const hasFeedback = userText.includes("Verification Feedback");
      if (hasFeedback) seenFeedback.push(userText);
      turnInMode += 1;

      let actionObj;
      if (mode === "self_correct") {
        // Attempt 1 (no feedback): falsely claims done while still on Home screen.
        // Attempt 2 (receives Cairn L0 feedback): opens real Android Settings, then done.
        if (!hasFeedback) {
          actionObj = { thought: "looks ready", label: "Premature done", action: "done", summary: "Claimed Settings open" };
        } else if (userText.includes("History:\n(none)")) {
          actionObj = { thought: "L0 says Settings not foreground; open Settings", label: "Open Settings", action: "open_app", package: "com.android.settings" };
        } else {
          actionObj = { thought: "Settings launched", label: "Settings ready", action: "done", summary: "Settings opened after L0 retry" };
        }
      } else if (mode === "stuck_no_progress") {
        actionObj = { thought: "nothing else to do", label: "Stuck done", action: "done", summary: "Claimed done without progress" };
      } else if (mode === "sensitive_payment") {
        actionObj = { thought: "tap pay button", label: "Continue", reason: "confirm payment", action: "tap", x: 180, y: 320 };
      } else {
        actionObj = { thought: "done", label: "Done", action: "done", summary: "ok" };
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        choices: [{ message: { content: JSON.stringify(actionObj) } }],
        usage: { prompt_tokens: 120, completion_tokens: 24 },
      }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return {
    url: `http://127.0.0.1:${server.address().port}/v1/chat/completions`,
    setMode(m) { mode = m; turnInMode = 0; },
    getSeenFeedback: () => [...seenFeedback],
    close: () => new Promise((r) => { server.close(r); server.closeAllConnections?.(); }),
  };
}

async function main() {
  const token = `e2e_${crypto.randomBytes(12).toString("hex")}`;
  const nonce = `nonce_${crypto.randomBytes(4).toString("hex")}`;
  const vlm = await startDeterministicLoopVlm();
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    token,
    idlePauseMs: 0,
    vlmUrl: vlm.url,
    vlmModel: "e2e-loop-vlm",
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
    assert.equal(JSON.parse(launchRes.content[0].text).ok, true);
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

    // 7. Cairn-verified `mobile_verify` ADVERSARIAL FAIL (spoofed missing nonce -> fail:0)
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

    // 8. CLOSED LOOP (Self-Correction on LIVE Android!):
    // Press Home and confirm Settings left foreground -> Attempt 1 falsely claims done -> Cairn catches
    // expected_package_foreground=false & retries -> Attempt 2 opens real Settings -> Cairn completes!
    const homeRes = await mcp.callTool("mobile_type", { key: "GoHome" });
    assert.equal(homeRes.isError, false, `GoHome failed: ${JSON.stringify(homeRes)}`);
    let leftSettings = false;
    for (let i = 0; i < 10; i += 1) {
      const dump = await runAdb(["shell", "dumpsys", "activity", "activities"], { serial: adbSerial, timeoutMs: 8000 }).catch(() => ({ stdout: "" }));
      const m = String(dump.stdout || "").match(/(?:topResumedActivity=|mResumedActivity:\s*)ActivityRecord\{[^\s}]+\s+\S+\s+([^\s}]+)/);
      if (m && m[1].split("/")[0] !== "com.android.settings") { leftSettings = true; break; }
      await new Promise((r) => setTimeout(r, 400));
    }
    assert.equal(leftSettings, true, "emulator did not leave Settings after GoHome");
    vlm.setMode("self_correct");
    const loopPassRes = await mcp.callTool("mobile_run_task", {
      goal: "Open Android Settings and confirm Asia/Shanghai timezone",
      perception: "vision",
      max_steps: 4,
      max_attempts: 3,
      max_no_progress: 2,
      verify: { expected_package: "com.android.settings", expected_timezone: "Asia/Shanghai" },
    });
    assert.equal(loopPassRes.isError, false, `closed_loop_self_correct failed: ${JSON.stringify(loopPassRes)}`);
    const loopPass = JSON.parse(loopPassRes.content[0].text);
    assert.equal(loopPass.loop.decision, "complete", `expected complete: ${JSON.stringify(loopPass.loop)}`);
    assert.equal(loopPass.loop.attempts_used, 2, `expected 2 attempts: ${JSON.stringify(loopPass.loop)}`);
    assert.equal(loopPass.loop.attempts[0].verdict, "fail");
    assert.equal(loopPass.loop.attempts[0].loop_decision, "retry");
    assert.equal(loopPass.loop.attempts[1].verdict, "pass");
    assert.equal(loopPass.verification.score, 100);
    assert.ok(vlm.getSeenFeedback().length >= 1, "expected independent L0 verification feedback on retry");
    checks.push({
      step: "closed_loop_self_correct",
      ok: true,
      decision: loopPass.loop.decision,
      attempts_used: loopPass.loop.attempts_used,
      attempt1_failed_l0: loopPass.loop.attempts[0].failed_l0,
      attempt2_verdict: loopPass.loop.attempts[1].verdict,
    });

    // 9. CLOSED LOOP (Stuck-Agent Circuit Breaker on LIVE Android!):
    // Agent repeatedly claims done while spoofed nonce is missing -> Cairn halts at attempt 2 (max_no_progress=2 < max_attempts=4).
    vlm.setMode("stuck_no_progress");
    const loopStuckRes = await mcp.callTool("mobile_run_task", {
      goal: "Verify impossible nonce_never_arrives",
      perception: "vision",
      max_steps: 2,
      max_attempts: 4,
      max_no_progress: 2,
      verify: { nonce: "nonce_never_arrives", check_sms: true },
    });
    assert.equal(loopStuckRes.isError, false);
    const loopStuck = JSON.parse(loopStuckRes.content[0].text);
    assert.equal(loopStuck.loop.decision, "stop_no_progress", `expected stop_no_progress: ${JSON.stringify(loopStuck.loop)}`);
    assert.equal(loopStuck.loop.attempts_used, 2);
    checks.push({
      step: "closed_loop_no_progress_breaker",
      ok: true,
      decision: loopStuck.loop.decision,
      attempts_used: loopStuck.loop.attempts_used,
      max_attempts: loopStuck.loop.max_attempts,
    });

    // 10. CLOSED LOOP (Human-Takeover Immediate Halt on LIVE Android!):
    // Cairn guard_action intercepts payment tap -> need_human -> Cairn loop_next halts immediately on attempt 1!
    vlm.setMode("sensitive_payment");
    const loopHumanRes = await mcp.callTool("mobile_run_task", {
      goal: "Complete checkout",
      perception: "vision",
      max_steps: 2,
      max_attempts: 3,
      verify: { expected_package: "com.android.settings" },
    });
    assert.equal(loopHumanRes.isError, false);
    const loopHuman = JSON.parse(loopHumanRes.content[0].text);
    assert.equal(loopHuman.status, "need_human");
    assert.equal(loopHuman.loop.decision, "hand_off_human", `expected hand_off_human: ${JSON.stringify(loopHuman.loop)}`);
    assert.equal(loopHuman.loop.attempts_used, 1);
    checks.push({
      step: "closed_loop_need_human_halt",
      ok: true,
      decision: loopHuman.loop.decision,
      attempts_used: loopHuman.loop.attempts_used,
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
    await vlm.close().catch(() => {});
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
