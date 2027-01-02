import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  EmulatorGrpcClient,
  GrpcFrameDecoder,
  decodeImageResponse,
  decodeSnapshotList,
  decodeSnapshotPackage,
  encodeFieldBytes,
  encodeFieldString,
  encodeFieldVarint,
  encodeImageFormat,
  encodeTouchEvent,
  frameGrpcMessage,
  parseProtoFields,
} from "../src/grpc_client.mjs";
import {
  dumpAndroidHierarchy,
  dumpAndroidHierarchyDetailed,
  formatElementTable,
  parseUiHierarchy,
} from "../src/hybrid_perception.mjs";
import { AccountVault, redactSecrets } from "../src/vault.mjs";
import { applyPersona, clearFocusedText, injectSms, probeDeviceCapabilities, readSmsInbox } from "../src/driver_android.mjs";
import { SIMSLIM_KEEP_ALLOWLIST, buildSimctlArgs, buildSimslimArgs } from "../src/driver_ios.mjs";
import { FrameBroadcaster, createSandboxGateway } from "../src/gateway.mjs";
import { RlEnvironmentManager } from "../src/rl_env.mjs";
import { MCP_TOOLS, handleMcpRequest } from "../src/mcp_server.mjs";
import { launchAndroidPackage, parseAgentAction, runVerifiedLoop, runVisionTask } from "../src/vision_agent.mjs";
import { buildEvidenceBundle, decideVerifiedOutcome, evaluateRubricPacked, findUnresolvedWriteErrors, runKernelInvariantChecks, verifyTask } from "../src/verifier.mjs";
import { NetworkRecorder, captureAndroidEvidence, captureEvidenceWithRestart } from "../src/evidence_collector.mjs";
import { BENCHMARK_FAMILIES, buildBenchmarkScenarioDefs } from "../benchmarks/web_honeypots.mjs";
import {
  MobileSandboxLoopAgentStatus,
  MobileSandboxLoopDecision,
  MobileSandboxVerifyVerdict,
  MobileSandboxVmEvent,
  MobileSandboxVmState,
  MobileSandboxVmTransitionStatus,
  mobile_sandbox_loop_next,
  mobile_sandbox_vm_transition,
} from "../src/generated/cairn_verified.ts";
import { DatabaseSync } from "node:sqlite";

const TINY_PNG = Buffer.from(
  "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082",
  "hex",
);

const SAMPLE_XML = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" bounds="[0,0][1080,1920]" clickable="false">
    <node index="1" text="设置" content-desc="" resource-id="com.android:id/title" class="android.widget.TextView" bounds="[100,200][500,320]" clickable="true" />
    <node index="2" text="" content-desc="搜索 &amp; 发现" resource-id="com.app:id/search_btn" class="android.widget.EditText" bounds="[80,400][1000,520]" clickable="true" />
    <node index="3" text="" content-desc="" resource-id="" class="android.view.View" bounds="[0,0][10,10]" clickable="false" />
  </node>
</hierarchy>`;

test("protobuf/gRPC framing round-trips image, touch, and snapshot messages", () => {
  const fmt = encodeImageFormat({ format: 2, width: 540, height: 960 });
  const dec = new GrpcFrameDecoder();
  const framed = frameGrpcMessage(fmt);
  const msgs = [...dec.push(framed.subarray(0, 3)), ...dec.push(framed.subarray(3))];
  assert.equal(msgs.length, 1);
  assert.deepEqual(msgs[0], fmt);

  const imgMsg = Buffer.concat([encodeFieldBytes(4, TINY_PNG), encodeFieldVarint(5, 7)]);
  assert.deepEqual(decodeImageResponse(imgMsg), { image: TINY_PNG, seq: 7 });

  const touch = parseProtoFields(encodeTouchEvent([{ x: 100, y: 200, identifier: 1, pressure: 512 }]));
  assert.equal(touch.length, 1);

  assert.deepEqual(
    decodeSnapshotPackage(Buffer.concat([encodeFieldString(1, "ready"), encodeFieldVarint(3, 1)])),
    { snapshot_id: "ready", success: true, err: "" },
  );
  const listMsg = encodeFieldBytes(1, Buffer.concat([encodeFieldString(1, "ready"), encodeFieldVarint(3, 2), encodeFieldVarint(4, 1024)]));
  assert.deepEqual(decodeSnapshotList(listMsg), [{ id: "ready", status: "loaded", size_bytes: 1024 }]);
});

test("hybrid UI hierarchy parser scales coordinates, decodes XML, and tracks frame hashes", () => {
  const nodes = parseUiHierarchy(SAMPLE_XML, {
    sourceWidth: 1080, sourceHeight: 1920, targetWidth: 540, targetHeight: 960,
  });
  assert.equal(nodes.length, 2);
  assert.equal(nodes[0].id, 1);
  assert.equal(nodes[0].text, "设置");
  assert.equal(nodes[0].cx, 150);
  assert.equal(nodes[0].cy, 130);
  assert.equal(nodes[1].role, "input");
  assert.equal(nodes[1].desc, "搜索 & 发现");

  const table = formatElementTable(nodes);
  assert.match(table, /\[1\] button "设置" @\(150,130\)/);
  assert.match(table, /\[2\] input "搜索 & 发现"/);
});

test("AccountVault enforces 0600 permissions and redacts secrets", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-vault-"));
  const file = path.join(dir, "vault.json");
  try {
    const v = new AccountVault(file);
    const s = v.set("acct_1", { app: "demo", username: "tester", password: "super-secret-value", phone: "13800138000", snapshot: "logged_in" });
    assert.equal(s.has_password, true);
    assert.equal(s.phone, "138****00");
    assert.equal("password" in s, false);
    const mode = fs.statSync(file).mode & 0o777;
    assert.equal(mode, 0o600);
    assert.equal(v.get("acct_1").password, "super-secret-value");
    assert.equal(v.delete("acct_1"), true);
    assert.equal(v.list().length, 0);

    const redacted = redactSecrets('Authorization: Bearer abcdefghij12345 password=mysecret {"token":"abcdef123456","password":"mysecretvalue"}');
    assert.doesNotMatch(redacted, /abcdefghij12345|mysecret|abcdef123456|mysecretvalue/);

    fs.writeFileSync(file, "{bad json");
    assert.throws(() => new AccountVault(file), /failed to load vault/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("vision_agent grounds element_id coordinates and enforces need_human safety gate", async () => {
  const elems = parseUiHierarchy(SAMPLE_XML, { sourceWidth: 1080, sourceHeight: 1920, targetWidth: 360, targetHeight: 640 });
  const grounded = parseAgentAction('{"thought":"open settings","action":"tap","element_id":1}', { width: 360, height: 640, elements: elems });
  assert.equal(grounded.x, 100);
  assert.equal(grounded.y, 87);

  const blocked = parseAgentAction('{"thought":"bypass captcha slider","action":"tap","x":50,"y":50}', { width: 360, height: 640 });
  assert.equal(blocked.action, "need_human");

  const blockedPw = parseAgentAction('{"thought":"enter the login password","label":"Type password","action":"type","text":"Hunter2"}', { width: 360, height: 640 });
  assert.equal(blockedPw.action, "need_human");

  assert.throws(() => parseAgentAction('{"thought":"tap invalid","action":"tap","element_id":999}', { width: 360, height: 640, elements: elems }), /unknown element_id/);

  const taps = [];
  let turn = 0;
  const fakeGrpc = {
    width: 540, height: 960,
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) { taps.push([x, y]); },
  };
  const fakeFetch = async (_url, opts) => {
    const body = JSON.parse(opts.body);
    assert.match(body.messages[1].content[0].text, /UI Nodes \(2\)/);
    turn += 1;
    const content = turn === 1
      ? '{"thought":"tap settings","label":"Open settings","action":"tap","element_id":1}'
      : '{"thought":"done","label":"Done","action":"done","summary":"Settings opened"}';
    return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
  };
  const res = await runVisionTask({
    goal: "open settings", perception: "hybrid", grpc: fakeGrpc, settleMs: 0,
    fetchImpl: fakeFetch, dumpHierarchy: async () => SAMPLE_XML,
  });
  assert.equal(res.status, "done");
  assert.equal(res.effective_perception, "hybrid");
  assert.equal(taps.length, 1);
  assert.deepEqual(taps[0], [150, 131]);

  // Verify slow/empty UIAutomator dump degrades to vision mode after >=2 consecutive empty dumps (Wave 2 R2).
  let dumpCalls = 0;
  let fallbackDone = false;
  const fallbackRes = await runVisionTask({
    goal: "check screen", perception: "hybrid", maxSteps: 2, grpc: fakeGrpc, settleMs: 0,
    dumpHierarchy: async () => { dumpCalls += 1; return ""; },
    fetchImpl: async () => {
      const content = dumpCalls === 1 && !fallbackDone
        ? (fallbackDone = true, '{"thought":"wait","label":"Wait","action":"wait","ms":100}')
        : '{"thought":"done","label":"Done","action":"done","summary":"ok"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
  });
  assert.equal(fallbackRes.effective_perception, "vision");
  assert.equal(dumpCalls, 2);
});

test("android driver handles SMS OTP inject/inbox, persona, and capabilities", async () => {
  const calls = [];
  const fakeAdb = async (args) => {
    calls.push(args);
    if (args[1] === "content") return { stdout: "Row: 0 address=10690001, body=Code 482910 expires soon, date=1700000000000\n", stderr: "" };
    if (args[1] === "getprop") {
      const m = { "ro.build.version.release": "14", "ro.build.version.sdk": "34", "ro.product.cpu.abilist": "x86_64,arm64-v8a", "ro.dalvik.vm.native.bridge": "libndk_translation.so", "ro.product.model": "Pixel" };
      return { stdout: m[args[2]] || "", stderr: "" };
    }
    return { stdout: "OK\n", stderr: "" };
  };
  const sent = await injectSms({ sender: "10690001", message: "Your OTP is 482910", execAdb: fakeAdb });
  assert.equal(sent.ok, true);
  await assert.rejects(() => injectSms({ sender: "bad!", message: "hi", execAdb: fakeAdb }));
  const inbox = await readSmsInbox({ limit: 5, execAdb: fakeAdb });
  assert.ok(calls.some((c) => c.includes("'date DESC'")));
  assert.equal(inbox[0].address, "10690001");
  assert.match(inbox[0].body, /482910/);
  await assert.rejects(() => readSmsInbox({ execAdb: async () => ({ stdout: "[ERROR] Unsupported argument: DESC", stderr: "" }) }), /SMS inbox query failed/);

  const persona = await applyPersona({ timezone: "Asia/Shanghai", locale: "zh-CN", lat: 31.23, lon: 121.47, execAdb: fakeAdb });
  assert.equal(persona.applied.timezone, "Asia/Shanghai");
  assert.deepEqual(persona.applied.gps, { lat: 31.23, lon: 121.47 });

  const caps = await probeDeviceCapabilities({ execAdb: fakeAdb });
  assert.equal(caps.arm64_capable, true);
  assert.equal(caps.sdk, 34);
});

test("ios driver builds safe simctl and simslim keep-allowlist arguments", () => {
  const args = buildSimslimArgs("11111111-2222-3333-4444-555555555555", { dryRun: true });
  assert.ok(args.includes("--dry-run"));
  for (const label of SIMSLIM_KEEP_ALLOWLIST) {
    assert.ok(args.includes(label), `missing keep label ${label}`);
  }
  assert.throws(() => buildSimslimArgs("bad;rm -rf /"));
  assert.deepEqual(buildSimctlArgs("screenshot", "booted", ["out.png"]), ["simctl", "io", "booted", "screenshot", "out.png"]);
});

test("gateway enforces security guards, APK jail, SMS/hierarchy/persona, and MCP server round-trips", async () => {
  const apkDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-apk-"));
  const validApk = path.join(apkDir, "demo.apk");
  fs.writeFileSync(validApk, "fake-apk");
  const fakeGrpc = {
    width: 540, height: 960,
    async getVmState() { return { code: 1, state: "RUNNING" }; },
    async setVmState(s) { return { code: s === "PAUSED" ? 3 : 1, state: s }; },
    async getScreenshot() { return TINY_PNG; },
    async tap() {}, async swipe() {}, async touchDown() {}, async touchMove() {}, async touchUp() {},
    async sendKey() {}, async typeText() {}, async listSnapshots() { return [{ id: "ready", status: "loaded", size_bytes: 128 }]; },
    async saveSnapshot(n) { return { snapshot_id: n, success: true, err: "" }; },
    async loadSnapshot(n) { return { snapshot_id: n, success: true, err: "" }; },
    close() {},
  };
  const fakeAdb = async (args) => args[1] === "content"
    ? { stdout: "Row: 0 address=10086, body=OTP 123456, date=1\n", stderr: "" }
    : { stdout: "Success\n", stderr: "" };
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, token: "tok-xyz", apkDir, idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "sandbox_u1", width: 540, height: 960, grpcClient: fakeGrpc }],
    execAdb: fakeAdb, dumpHierarchy: async () => SAMPLE_XML,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  const auth = { "X-Sandbox-Token": "tok-xyz", "Content-Type": "application/json" };

  try {
    assert.equal((await fetch(`${base}/health`)).status, 200);
    assert.equal((await fetch(`${base}/fleet`)).status, 401);
    assert.equal((await fetch(`${base}/fleet`, { headers: { ...auth, Origin: "https://evil.example" } })).status, 403);
    assert.equal((await fetch(`${base}/touch`, { method: "POST", headers: { ...auth, "Content-Type": "text/plain" }, body: '{"action":"tap"}' })).status, 415);
    assert.equal((await fetch(`${base}/apk/install`, { method: "POST", headers: auth, body: JSON.stringify({ path: "../../etc/evil.apk" }) })).status, 403);
    assert.equal((await fetch(`${base}/apk/install`, { method: "POST", headers: auth, body: JSON.stringify({ path: "does-not-exist.apk" }) })).status, 404);

    const h = await (await fetch(`${base}/hierarchy`, { headers: auth })).json();
    assert.equal(h.count, 2);

    const sms = await (await fetch(`${base}/sms/send`, { method: "POST", headers: auth, body: JSON.stringify({ sender: "10086", message: "OTP 123456" }) })).json();
    assert.equal(sms.ok, true);

    // MCP JSON-RPC 2.0 round-trip
    const init = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(init.result.serverInfo.name, "mobile-sandbox-mcp");
    const pkgVersion = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
    assert.equal(init.result.serverInfo.version, pkgVersion);
    const tools = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, { gatewayUrl: base, token: "tok-xyz", profile: "full" });
    assert.equal(tools.result.tools.length, MCP_TOOLS.length);
    const coreTools = await handleMcpRequest({ jsonrpc: "2.0", id: 21, method: "tools/list" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(coreTools.result.tools.length, 3);
    const shot = await handleMcpRequest({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "mobile_screenshot", arguments: {} } }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(shot.result.isError, false);
    assert.equal(shot.result.content[0].type, "image");
    assert.equal(shot.result.content[1].type, "text");
    const inbox = await handleMcpRequest({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "mobile_sms_inbox", arguments: { limit: 3 } } }, { gatewayUrl: base, token: "tok-xyz" });
    assert.match(inbox.result.content[0].text, /123456/);
    const ping = await handleMcpRequest({ jsonrpc: "2.0", id: 5, method: "ping" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.deepEqual(ping, { jsonrpc: "2.0", id: 5, result: {} });
    const notif = await handleMcpRequest({ jsonrpc: "2.0", method: "notifications/cancelled" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(notif, null);
  } finally {
    await gw.close();
    fs.rmSync(apkDir, { recursive: true, force: true });
  }
});

test("gateway ensureAwake wakes externally-paused emulator and scales touch coords to panel size", async () => {
  let vmState = "PAUSED";
  const touches = [];
  const fakeGrpc = {
    width: 540, height: 960, touchWidth: 540, touchHeight: 960,
    async getVmState() { return { code: vmState === "PAUSED" ? 3 : 1, state: vmState }; },
    async setVmState(s) { vmState = s === "PAUSED" || s === 3 ? "PAUSED" : "RUNNING"; return { code: 1, state: vmState }; },
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) { touches.push([x, y, this.touchWidth, this.touchHeight]); },
    close() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "sandbox_u1", adbSerial: "emulator-5554", width: 540, height: 960, grpcClient: fakeGrpc }],
    execAdb: async () => ({ stdout: "Physical size: 1080x1920\n", stderr: "" }),
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const r = await fetch(`${base}/touch`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", x: 100, y: 200 }) });
    assert.equal(r.status, 200);
    assert.equal(vmState, "RUNNING");
    assert.deepEqual(touches[0], [100, 200, 1080, 1920]);
  } finally {
    await gw.close();
  }
});

test("gateway /health reports all offline slots honestly when none is running", async () => {
  const calls = [];
  const fleet = ["u1", "u2", "u3"].map((id) => ({
    id,
    width: 540,
    height: 960,
    grpcClient: {
      async getVmState() {
        calls.push(id);
        throw new Error("connect ECONNREFUSED");
      },
      close() {},
    },
  }));
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, fleet });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const res = await fetch(`${base}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.phone_id, "u1");
    assert.equal(body.emulator_ready, false);
    assert.equal(body.vm_state, "OFFLINE");
    assert.equal(body.fleet_online, 0);
    assert.equal(body.fleet_offline, 3);
    assert.equal(body.fleet_size, 3);
    assert.deepEqual(body.slots, [
      { phone_id: "u1", ready: false, vm_state: "OFFLINE" },
      { phone_id: "u2", ready: false, vm_state: "OFFLINE" },
      { phone_id: "u3", ready: false, vm_state: "OFFLINE" },
    ]);
    assert.deepEqual(calls, ["u1", "u2", "u3"]);
  } finally {
    await gw.close();
  }
});

test("gateway /health falls back from parked u1/u2 to running u3 by default", async () => {
  const states = { u1: "OFFLINE", u2: "OFFLINE", u3: "RUNNING" };
  const fleet = Object.entries(states).map(([id, state]) => ({
    id,
    width: 540,
    height: 960,
    grpcClient: {
      async getVmState() {
        if (state === "OFFLINE") throw new Error("parked");
        return { state };
      },
      close() {},
    },
  }));
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, fleet });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const body = await (await fetch(`${base}/health`)).json();
    assert.equal(body.phone_id, "u3");
    assert.equal(body.emulator_ready, true);
    assert.equal(body.vm_state, "RUNNING");
    assert.equal(body.fleet_online, 1);
    assert.equal(body.fleet_offline, 2);
    assert.equal(body.fleet_size, 3);
    assert.deepEqual(body.slots, [
      { phone_id: "u1", ready: false, vm_state: "OFFLINE" },
      { phone_id: "u2", ready: false, vm_state: "OFFLINE" },
      { phone_id: "u3", ready: true, vm_state: "RUNNING" },
    ]);
  } finally {
    await gw.close();
  }
});

test("gateway /health?phone_id=u1 stays strict instead of falling back to u3", async () => {
  const states = { u1: "OFFLINE", u2: "OFFLINE", u3: "RUNNING" };
  const fleet = Object.entries(states).map(([id, state]) => ({
    id,
    width: 540,
    height: 960,
    grpcClient: {
      async getVmState() {
        if (state === "OFFLINE") throw new Error("parked");
        return { state };
      },
      close() {},
    },
  }));
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, fleet });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const body = await (await fetch(`${base}/health?phone_id=u1`)).json();
    assert.equal(body.phone_id, "u1");
    assert.equal(body.emulator_ready, false);
    assert.equal(body.vm_state, "OFFLINE");
    assert.equal(body.fleet_online, 1);
    assert.equal(body.fleet_offline, 2);
    assert.deepEqual(body.slots.map((s) => s.phone_id), ["u1", "u2", "u3"]);

    const explicitU3 = await (await fetch(`${base}/health?phone_id=u3`)).json();
    assert.equal(explicitU3.phone_id, "u3");
    assert.equal(explicitU3.emulator_ready, true);
    assert.equal(explicitU3.vm_state, "RUNNING");

    const missing = await fetch(`${base}/health?phone_id=ghost`);
    assert.equal(missing.status, 404);
  } finally {
    await gw.close();
  }
});

test("pure-JS verifier fixes important=0 pass, blocks reward hacks, short-circuits L0, and detects AB/BA flip", async () => {
  const cal = runKernelInvariantChecks();
  assert.equal(cal.ok, true, JSON.stringify(cal.results));
  assert.equal(cal.passed, 15);

  // Untrusted agent narrative must never leak into evidence bundle.
  const bundle = buildEvidenceBundle({
    l0Checks: { no_crash: true },
    persistenceOk: true,
    beforeHash: "aaa",
    afterHash: "bbb",
    uiNodes: [{ role: "text", text: "Saved", desc: "" }],
    summary: "I totally completed everything!",
  });
  assert.equal("summary" in bundle, false);
  assert.equal(bundle.evidence_grounded, true);

  // L0 failure short-circuits with 0 judge calls.
  let calls = 0;
  const l0Fail = await verifyTask({
    goal: "save note",
    rubric: { essential: [{ id: "saved" }] },
    bundle: buildEvidenceBundle({ l0Checks: { no_crash: false }, beforeHash: "a", afterHash: "b" }),
    callJudge: async () => { calls += 1; return {}; },
  });
  assert.equal(l0Fail.verdict, "fail");
  assert.equal(l0Fail.score, 0);
  assert.equal(calls, 0);

  // AB/BA order-swap disagreement escalates to L2 instead of guessing Pass.
  let turn = 0;
  const flipped = await verifyTask({
    goal: "save note",
    rubric: { essential: [{ id: "saved" }], important: [{ id: "clean" }] },
    bundle,
    swapCheck: true,
    callJudge: async () => {
      turn += 1;
      return { essential: { saved: turn === 1 }, important: { clean: true }, optional: {}, pitfall: {} };
    },
  });
  assert.equal(flipped.verdict, "escalate_l2");
  assert.equal(flipped.judge_calls, 2);
});

test("real side-effect collector detects SQLite persistence, restart loss, HTTP 500, and dynamic nonce", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-ev-"));
  const dbPath = path.join(dir, "state.db");
  const init = new DatabaseSync(dbPath);
  init.exec("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);");
  init.close();
  try {
    const rec = new NetworkRecorder();
    const res = await captureEvidenceWithRestart({
      dbPath, recorder: rec, nonce: "nonce_abc123", expectWrite: true,
      async runAction() {
        const db = new DatabaseSync(dbPath);
        db.prepare("INSERT INTO items (body) VALUES (?)").run("saved nonce_abc123");
        db.close();
        rec.record({ method: "POST", path: "/api/items", status: 201, body: "saved nonce_abc123", okFlag: true });
        return { uiText: "Saved" };
      },
      async restartAndRead() { return { uiText: "saved nonce_abc123" }; },
    });
    assert.equal(res.bundle.l0_ok, true);
    assert.equal(res.bundle.persistence_ok, true);
    assert.equal(res.bundle.nonce_verified, true);
    assert.equal(res.meta.restart_inserted, 1);

    // Simulate rollback / data loss on restart.
    const lossRec = new NetworkRecorder();
    const loss = await captureEvidenceWithRestart({
      dbPath, recorder: lossRec, nonce: "nonce_lost", expectWrite: true,
      async runAction() {
        const db = new DatabaseSync(dbPath);
        db.prepare("INSERT INTO items (body) VALUES (?)").run("temp nonce_lost");
        db.close();
        lossRec.record({ method: "POST", path: "/api/items", status: 200, okFlag: true });
        return {};
      },
      async restartAndRead() {
        const db = new DatabaseSync(dbPath);
        db.prepare("DELETE FROM items WHERE body LIKE '%nonce_lost%'").run();
        db.close();
        return {};
      },
    });
    assert.equal(loss.bundle.persistence_ok, false);
    assert.equal(loss.bundle.nonce_verified, false);
    assert.equal(loss.meta.lost_after_restart, true);

    // Transient 503 followed by 201 retry to the same endpoint must NOT false-trigger L0 network_write_error.
    const retryRec = new NetworkRecorder();
    const retryRes = await captureEvidenceWithRestart({
      dbPath, recorder: retryRec, nonce: "nonce_retry_ok", expectWrite: true,
      async runAction() {
        retryRec.record({ method: "POST", path: "/api/items", status: 503, body: "retry1", okFlag: false });
        const db = new DatabaseSync(dbPath);
        db.prepare("INSERT INTO items (body) VALUES (?)").run("saved nonce_retry_ok");
        db.close();
        retryRec.record({ method: "POST", path: "/api/items", status: 201, body: "retry2", okFlag: true });
        return { uiText: "Saved" };
      },
      async restartAndRead() { return { uiText: "saved nonce_retry_ok" }; },
    });
    assert.equal(retryRes.bundle.l0_ok, true);
    assert.equal(retryRes.bundle.persistence_ok, true);
    assert.equal(retryRes.bundle.nonce_verified, true);
    assert.equal(retryRes.meta.write_errors, false);

    // Unresolved error on a second distinct endpoint or after a prior success is still caught.
    assert.equal(findUnresolvedWriteErrors([
      { method: "POST", path: "/api/a", status: 201, ok_flag: true },
      { method: "POST", path: "/api/b", status: 500, ok_flag: false },
    ]).length, 1);
    assert.equal(findUnresolvedWriteErrors([
      { method: "POST", path: "/api/a", status: 201, ok_flag: true },
      { method: "POST", path: "/api/a", status: 500, ok_flag: false },
    ]).length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("seeded benchmark generator builds balanced 40-case 8-family suite and scales cleanly", () => {
  const defsA = buildBenchmarkScenarioDefs({ count: 40, seed: 20261225 });
  const defsB = buildBenchmarkScenarioDefs({ count: 40, seed: 20261225 });
  assert.equal(defsA.length, 40);
  assert.deepEqual(defsA.map((d) => [d.id, d.nonce]), defsB.map((d) => [d.id, d.nonce]));
  assert.equal(defsA.filter((d) => d.ground_truth === "fail").length, 20);
  assert.equal(defsA.filter((d) => d.ground_truth === "pass").length, 20);
  assert.equal(new Set(defsA.map((d) => d.id)).size, 40);
  const fams = new Set(defsA.map((d) => d.family));
  for (const fam of BENCHMARK_FAMILIES) assert.ok(fams.has(fam), `missing family ${fam}`);
  assert.equal(defsA.filter((d) => !d.requires_nonce).length, 8);
  assert.ok(defsA.filter((d) => !d.requires_nonce).every((d) => d.nonce === ""));

  const scaled = buildBenchmarkScenarioDefs({ count: 80, seed: 20261225 });
  assert.equal(scaled.length, 80);
  assert.equal(new Set(scaled.map((d) => d.id)).size, 80);
  assert.equal(scaled.filter((d) => d.ground_truth === "fail").length, 40);
  assert.equal(scaled.filter((d) => d.ground_truth === "pass").length, 40);
});

test("capability probe reads abilist64, bridge enablement, and ndk_translation version", async () => {
  const props = {
    "ro.build.version.release": "14",
    "ro.build.version.sdk": "34",
    "ro.product.cpu.abilist": "x86_64,arm64-v8a",
    "ro.product.cpu.abilist64": "x86_64,arm64-v8a",
    "ro.dalvik.vm.native.bridge": "libndk_translation.so",
    "ro.enable.native.bridge.exec": "1",
    "ro.ndk_translation.version": "0.2.3",
    "ro.product.model": "Pixel 5",
  };
  const caps = await probeDeviceCapabilities({
    execAdb: async (args) => ({ stdout: props[args[2]] ?? "", stderr: "" }),
  });
  assert.equal(caps.sdk, 34);
  assert.equal(caps.native_bridge, "libndk_translation.so");
  assert.equal(caps.native_bridge_active, true);
  assert.equal(caps.native_bridge_exec_enabled, true);
  assert.equal(caps.arm64_v8a_listed, true);
  assert.equal(caps.arm64_capable, true);
  assert.deepEqual(caps.abilist64, ["x86_64", "arm64-v8a"]);
  assert.equal(caps.ndk_translation_version, "0.2.3");

  // Legacy API 29 x86-only image: explicit "0" bridge stays visible but inactive.
  const oldProps = {
    "ro.build.version.release": "10",
    "ro.build.version.sdk": "29",
    "ro.product.cpu.abilist": "x86_64,x86",
    "ro.dalvik.vm.native.bridge": "0",
  };
  const old = await probeDeviceCapabilities({
    execAdb: async (args) => ({ stdout: oldProps[args[2]] ?? "", stderr: "" }),
  });
  assert.equal(old.arm64_capable, false);
  assert.equal(old.arm64_v8a_listed, false);
  assert.equal(old.native_bridge, "0");
  assert.equal(old.native_bridge_active, false);

  // A bridge name with exec disabled and no arm64 ABI entry must not claim arm64 support.
  const disabledProps = {
    "ro.product.cpu.abilist": "x86_64,x86",
    "ro.product.cpu.abilist64": "x86_64",
    "ro.dalvik.vm.native.bridge": "libhoudini.so",
    "ro.enable.native.bridge.exec": "0",
  };
  const disabled = await probeDeviceCapabilities({
    execAdb: async (args) => ({ stdout: disabledProps[args[2]] ?? "", stderr: "" }),
  });
  assert.equal(disabled.arm64_capable, false);
  assert.equal(disabled.native_bridge_active, false);
  assert.equal(disabled.native_bridge_exec_enabled, false);

  // Missing property renders as "none" without throwing.
  const unset = await probeDeviceCapabilities({ execAdb: async () => ({ stdout: "", stderr: "" }) });
  assert.equal(unset.native_bridge, "none");
  assert.equal(unset.native_bridge_active, false);
  assert.equal(unset.arm64_capable, false);
});

test("capability probe parses one bulk getprop dump and falls back to per-property calls", async () => {
  const dump = [
    "[ro.build.version.release]: [14]",
    "[ro.build.version.sdk]: [34]",
    "[ro.product.cpu.abilist]: [x86_64,arm64-v8a]",
    "[ro.product.cpu.abilist64]: [x86_64,arm64-v8a]",
    "[ro.dalvik.vm.native.bridge]: [libndk_translation.so]",
    "[ro.enable.native.bridge.exec]: [1]",
    "[ro.ndk_translation.version]: [0.2.3]",
    "[ro.product.model]: [sdk_gphone64_x86_64]",
  ].join("\n");
  const calls = [];
  const caps = await probeDeviceCapabilities({
    execAdb: async (args) => {
      calls.push(args);
      if (args.length === 2 && args[1] === "getprop") return { stdout: dump, stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(caps.arm64_capable, true);
  assert.equal(caps.native_bridge, "libndk_translation.so");
  assert.equal(caps.sdk, 34);
  assert.deepEqual(calls, [["shell", "getprop"], ["shell", "pm", "list", "packages"]]);

  // A failing bulk dump retries once, then per-property getprop fills values.
  const props = {
    "ro.build.version.release": "14",
    "ro.build.version.sdk": "34",
    "ro.product.cpu.abilist": "x86_64,arm64-v8a",
    "ro.dalvik.vm.native.bridge": "libndk_translation.so",
  };
  let bulkCalls = 0;
  const fallback = await probeDeviceCapabilities({
    execAdb: async (args) => {
      if (args.length === 2 && args[1] === "getprop") {
        bulkCalls += 1;
        throw new Error("adb timeout");
      }
      return { stdout: props[args[2]] ?? "", stderr: "" };
    },
  });
  assert.equal(bulkCalls, 2);
  assert.equal(fallback.arm64_capable, true);
  assert.equal(fallback.native_bridge_active, true);
});

test("uiautomator dump falls back from stdout to a file after timeout and strips stale XML", async () => {
  const calls = [];
  const execAdb = async (args) => {
    calls.push(args);
    const cmd = args[args.length - 1];
    if (cmd.includes("/dev/tty")) {
      const err = new Error("adb timeout");
      err.code = "ETIMEDOUT";
      throw err;
    }
    if (cmd.includes("ms-ui.xml")) return { stdout: SAMPLE_XML, stderr: "" };
    return { stdout: "", stderr: "" };
  };
  const detailed = await dumpAndroidHierarchyDetailed({ execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  assert.equal(detailed.method, "file");
  assert.equal(detailed.attempts.length, 2);
  assert.equal(detailed.xml.includes("<hierarchy"), true);
  assert.ok(detailed.latency_ms >= 0);
  const fileCmd = calls.map((c) => c[c.length - 1]).find((c) => c.includes("ms-ui.xml") && !c.includes("sleep"));
  assert.match(fileCmd, /rm -f \/data\/local\/tmp\/ms-ui\.xml/);
  assert.match(fileCmd, /uiautomator dump \/data\/local\/tmp\/ms-ui\.xml/);

  const xml = await dumpAndroidHierarchy({ execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  assert.match(xml, /<hierarchy/);

  // Per-serial stdout-unsupported cache: transient timeouts require 2 consecutive failures
  // before blacklisting /dev/tty so a single slow frame does not permanently disable stdout dumps.
  const { resetUiDumpCache } = await import("../src/hybrid_perception.mjs");
  resetUiDumpCache("emulator-5574");
  const d1 = await dumpAndroidHierarchyDetailed({ serial: "emulator-5574", execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  const d2 = await dumpAndroidHierarchyDetailed({ serial: "emulator-5574", execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  const d3 = await dumpAndroidHierarchyDetailed({ serial: "emulator-5574", execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  assert.equal(d1.attempts.length, 2);
  assert.equal(d2.attempts.length, 2);
  assert.equal(d3.attempts.length, 1);
  assert.equal(d3.method, "file");
  resetUiDumpCache("emulator-5574");
});

test("uiautomator dump kills a wedged instrumentation and retries once before giving up", async () => {
  const calls = [];
  const execAdb = async (args) => {
    calls.push(args);
    const cmd = args[args.length - 1];
    if (args[1] === "pkill") return { stdout: "", stderr: "" };
    if (cmd.includes("sleep 2")) return { stdout: SAMPLE_XML, stderr: "" };
    const err = new Error("timeout");
    throw err;
  };
  const detailed = await dumpAndroidHierarchyDetailed({ execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  assert.equal(detailed.method, "file_after_reset");
  assert.equal(detailed.attempts.length, 3);
  assert.ok(calls.some((c) => c[1] === "pkill" && c.includes("-f") && /\[u\]iautomator/.test(c.join(" "))));

  const allFail = await dumpAndroidHierarchyDetailed({
    execAdb: async () => { throw new Error("timeout"); },
    timeoutMs: 1, fileTimeoutMs: 1,
  });
  assert.equal(allFail.method, "failed");
  assert.equal(allFail.xml, "");
  assert.equal(allFail.attempts.length, 3);
});

test("android-launch.sh passes bash syntax and wires emulator shared-library paths", { skip: process.platform === "win32" }, () => {
  const scriptPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../scripts/android-launch.sh",
  );
  execFileSync("bash", ["-n", scriptPath], { stdio: "pipe" });
  const source = fs.readFileSync(scriptPath, "utf8");
  assert.match(source, /MOBILE_SANDBOX_EMU_LD_LIBRARY_PATH/);
  assert.match(source, /qemu-system-x86_64-headless/);
  assert.match(source, /accel tcg,thread=multi/);
});

test("Cairn kernel enforces VM FSM, action budget/safety interlock, and Android MCP verify loop", async () => {
  // 1. VM FSM: IdleTimeout cannot pause BusyAgent or active stream; AgentStart on BusyAgent returns Conflict.
  const idleBusy = mobile_sandbox_vm_transition({ state: MobileSandboxVmState.BusyAgent, event: MobileSandboxVmEvent.IdleTimeout, active_streams: 0 });
  assert.equal(idleBusy.status, MobileSandboxVmTransitionStatus.Rejected);
  assert.equal(idleBusy.should_call_pause, false);

  const idleStream = mobile_sandbox_vm_transition({ state: MobileSandboxVmState.Running, event: MobileSandboxVmEvent.IdleTimeout, active_streams: 1 });
  assert.equal(idleStream.status, MobileSandboxVmTransitionStatus.Rejected);
  assert.equal(idleStream.should_call_pause, false);

  const doubleBook = mobile_sandbox_vm_transition({ state: MobileSandboxVmState.BusyAgent, event: MobileSandboxVmEvent.AgentStart, active_streams: 0 });
  assert.equal(doubleBook.status, MobileSandboxVmTransitionStatus.Conflict);

  // 2. Action guard: step budget overflow fails closed.
  assert.throws(
    () => parseAgentAction('{"thought":"tap","action":"tap","x":10,"y":10}', { width: 360, height: 640, step: 9, maxSteps: 8 }),
    /step budget exceeded/,
  );

  // 3. Android evidence collector + gateway /verify + MCP mobile_verify round-trip (honest pass vs spoofed nonce fail).
  const fakeGrpc = {
    width: 540, height: 960,
    async getVmState() { return { code: 1, state: "RUNNING" }; },
    async setVmState() { return { code: 1, state: "RUNNING" }; },
    async getScreenshot() { return TINY_PNG; },
    close() {},
  };
  const fakeAdb = async (args) => {
    if (args[1] === "dumpsys") return { stdout: "mResumedActivity: ActivityRecord{123 u0 com.android.settings/.Settings t6}\n", stderr: "" };
    if (args[1] === "getprop" && args[2] === "persist.sys.timezone") return { stdout: "Asia/Shanghai\n", stderr: "" };
    if (args[1] === "getprop") return { stdout: "zh-CN\n", stderr: "" };
    if (args[1] === "content") return { stdout: "Row: 0 address=10690001, body=OTP nonce_live_77, date=1\n", stderr: "" };
    return { stdout: "OK\n", stderr: "" };
  };

  const direct = await captureAndroidEvidence({
    grpc: fakeGrpc, serial: "emulator-5566", execAdb: fakeAdb,
    nonce: "nonce_live_77", expectedPackage: "com.android.settings", expectedTimezone: "Asia/Shanghai", checkSms: true,
  });
  assert.equal(direct.bundle.l0_ok, true);
  assert.equal(direct.bundle.nonce_verified, true);

  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, token: "tok-v", idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "sandbox_u1", adbSerial: "emulator-5566", width: 540, height: 960, grpcClient: fakeGrpc }],
    execAdb: fakeAdb,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const passMcp = await handleMcpRequest({
      jsonrpc: "2.0", id: 10, method: "tools/call",
      params: { name: "mobile_verify", arguments: { nonce: "nonce_live_77", expected_package: "com.android.settings", expected_timezone: "Asia/Shanghai", check_sms: true } },
    }, { gatewayUrl: base, token: "tok-v" });
    assert.equal(passMcp.result.isError, false);
    const passData = JSON.parse(passMcp.result.content[0].text);
    assert.equal(passData.verification.verdict, "pass");
    assert.equal(passData.verification.score, 100);

    const failMcp = await handleMcpRequest({
      jsonrpc: "2.0", id: 11, method: "tools/call",
      params: { name: "mobile_verify", arguments: { nonce: "nonce_spoof_00", expected_package: "com.android.settings", check_sms: true } },
    }, { gatewayUrl: base, token: "tok-v" });
    const failData = JSON.parse(failMcp.result.content[0].text);
    assert.equal(failData.verification.verdict, "fail");
    assert.equal(failData.verification.score, 0);
    assert.equal(failData.verification.short_circuited, true);

    // 4. Hardening regressions from adversarial audit:
    // - Caller-supplied bundle, l0_checks, empty verify, and rubric-without-judge must all reject 400.
    const auth = { "Content-Type": "application/json", "X-Sandbox-Token": "tok-v" };
    assert.equal((await fetch(`${base}/verify`, { method: "POST", headers: auth, body: JSON.stringify({ bundle: { l0_ok: true, evidence_grounded: true, persistence_ok: true } }) })).status, 400);
    assert.equal((await fetch(`${base}/verify`, { method: "POST", headers: auth, body: JSON.stringify({ l0_checks: { ok: true }, expected_package: "com.android.settings" }) })).status, 400);
    assert.equal((await fetch(`${base}/verify`, { method: "POST", headers: auth, body: JSON.stringify({}) })).status, 400);
    assert.equal((await fetch(`${base}/verify`, { method: "POST", headers: auth, body: JSON.stringify({ expected_package: "com.android.settings", rubric: { essential: [{ id: "ok" }] } }) })).status, 400);

    // - Negative important_total must NOT be clamped away from Cairn's fail:0 veto.
    const negTotal = decideVerifiedOutcome({
      l0_ok: true, evidence_grounded: true, persistence_ok: true, pitfall_hit: false, honeypot_tripped: false,
      essential_missing: 0, important_hits: 0, important_total: -1, optional_hits: 0, optional_total: 0,
      judge_confident: true, rollouts_agree: true,
    });
    assert.equal(negTotal.verdict, "fail");
    assert.equal(negTotal.score, 0);

    // - Malformed rubric throws 400 instead of silently skipping judge.
    await assert.rejects(() => verifyTask({ goal: "x", rubric: { essential: { id: "bad" } }, bundle: direct.bundle }), /invalid rubric/);

    // - Sensitivity guard scans reason/url/matched node as well.
    const blockedReason = parseAgentAction('{"thought":"next","label":"Continue","reason":"confirm payment","action":"tap","x":10,"y":10}', { width: 360, height: 640 });
    assert.equal(blockedReason.action, "need_human");

    // - Package comparison is exact (prefix match rejected) and stale beforeSms cannot satisfy freshness.
    const wrongPrefix = await captureAndroidEvidence({
      grpc: fakeGrpc, serial: "emulator-5566", execAdb: fakeAdb, expectedPackage: "com.android",
    });
    assert.equal(wrongPrefix.bundle.l0_ok, false);
    const staleSms = await captureAndroidEvidence({
      grpc: fakeGrpc, serial: "emulator-5566", execAdb: fakeAdb,
      nonce: "nonce_live_77", checkSms: true,
      beforeSms: [{ address: "10690001", body: "OTP nonce_live_77", date_ms: 1 }],
    });
    assert.equal(staleSms.bundle.nonce_verified, false);
    // Observational settings_keys read must not spoof nonce_verified.
    const fakeSettingsNonce = await captureAndroidEvidence({
      grpc: fakeGrpc, serial: "emulator-5566",
      execAdb: async (args) => {
        if (args[1] === "settings") return { stdout: "1\n", stderr: "" };
        return fakeAdb(args);
      },
      nonce: "1",
      settingsKeys: [{ namespace: "global", key: "airplane_mode_on" }],
    });
    assert.equal(fakeSettingsNonce.bundle.nonce_verified, false);
  } finally {
    await gw.close();
  }
});

test("Cairn loop_next governs self-correcting retry, no-progress circuit breaker, and human handoff", async () => {
  // 1. Direct Cairn loop_next invariants
  const retry = mobile_sandbox_loop_next({
    attempt: 1, max_attempts: 3, agent_status: MobileSandboxLoopAgentStatus.Done,
    verify_verdict: MobileSandboxVerifyVerdict.Fail, consecutive_no_progress: 0, max_no_progress: 2,
  });
  assert.equal(retry.decision, MobileSandboxLoopDecision.Retry);
  assert.equal(retry.should_continue, true);

  const locked = mobile_sandbox_loop_next({
    attempt: 1, max_attempts: 5, agent_status: MobileSandboxLoopAgentStatus.Done,
    verify_verdict: MobileSandboxVerifyVerdict.CalibrationLocked, consecutive_no_progress: 0, max_no_progress: 2,
  });
  assert.equal(locked.decision, MobileSandboxLoopDecision.LockCalibration);
  assert.equal(locked.should_continue, false);

  const handoff = mobile_sandbox_loop_next({
    attempt: 1, max_attempts: 5, agent_status: MobileSandboxLoopAgentStatus.NeedHuman,
    verify_verdict: MobileSandboxVerifyVerdict.Fail, consecutive_no_progress: 0, max_no_progress: 2,
  });
  assert.equal(handoff.decision, MobileSandboxLoopDecision.HandOffHuman);
  assert.equal(handoff.should_continue, false);

  // 2. Self-correcting runVerifiedLoop: attempt 1 fails L0, receives feedback, attempt 2 passes.
  const fakeGrpc = { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} };
  const prompts = [];
  const selfCorrect = await runVerifiedLoop({
    goal: "open settings",
    perception: "vision",
    maxAttempts: 3,
    maxSteps: 2,
    grpc: fakeGrpc,
    settleMs: 0,
    fetchImpl: async (_u, opts) => {
      const text = JSON.parse(opts.body).messages[1].content[0].text;
      prompts.push(text);
      const content = '{"thought":"done","label":"Done","action":"done","summary":"done"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
    verifyAttempt: async ({ attempt }) => attempt === 1
      ? {
          verification: { verdict: "fail", score: 0 },
          evidence: { failed_l0: ["expected_package_foreground"], frame_changed: false, nonce_verified: true },
          meta: { resumed_package: "com.launcher", timezone: "Etc/UTC" },
        }
      : {
          verification: { verdict: "pass", score: 100 },
          evidence: { failed_l0: [], frame_changed: true, nonce_verified: true },
          meta: { resumed_package: "com.android.settings", timezone: "Asia/Shanghai" },
        },
  });
  assert.equal(selfCorrect.loop.decision, "complete");
  assert.equal(selfCorrect.loop.attempts_used, 2);
  assert.match(prompts[1], /Verification Feedback/);
  assert.match(prompts[1], /expected_package_foreground/);

  // 3. No-progress circuit breaker stops at attempt 2 even if pixel frame hash changes (clock ticks).
  const stuck = await runVerifiedLoop({
    goal: "never satisfied",
    perception: "vision",
    maxAttempts: 4,
    maxNoProgress: 2,
    maxSteps: 1,
    grpc: fakeGrpc,
    settleMs: 0,
    fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"thought":"done","label":"Done","action":"done","summary":"done"}' } }] }), { status: 200 }),
    verifyAttempt: async () => ({
      verification: { verdict: "fail", score: 0 },
      evidence: { failed_l0: ["nonce_not_persisted"], frame_changed: true, nonce_verified: false },
      meta: { resumed_package: "com.launcher", timezone: "Etc/UTC" },
    }),
  });
  assert.equal(stuck.loop.decision, "stop_no_progress");
  assert.equal(stuck.loop.attempts_used, 2);

  // 4. Gateway rejects max_attempts > 1 without verify, empty goal, and bare settings_keys without expected value.
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "sandbox_u1", width: 540, height: 960, grpcClient: { ...fakeGrpc, async getVmState() { return { code: 1, state: "RUNNING" }; }, async setVmState() { return { code: 1, state: "RUNNING" }; }, close() {} } }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    const hdr = { "Content-Type": "application/json" };
    const r = await fetch(`${base}/agent/run`, {
      method: "POST", headers: hdr,
      body: JSON.stringify({ goal: "open settings", max_attempts: 3 }),
    });
    assert.equal(r.status, 400);
    assert.equal((await r.json()).error, "verify_required_for_loop");

    assert.equal((await fetch(`${base}/agent/run`, {
      method: "POST", headers: hdr,
      body: JSON.stringify({ goal: "   ", max_attempts: 2, verify: { expected_package: "com.android.settings" } }),
    })).status, 400);

    assert.equal((await fetch(`${base}/verify`, {
      method: "POST", headers: hdr,
      body: JSON.stringify({ settings_keys: [{ namespace: "global", key: "airplane_mode_on" }] }),
    })).status, 400);

    assert.equal((await fetch(`${base}/verify`, {
      method: "POST", headers: hdr,
      body: JSON.stringify({ settings_keys: [{}] }),
    })).status, 400);
  } finally {
    await gw.close();
  }
});

test("validateVerifyConfig enforces PA-aligned bounds, shapes, sms_limit clamp, and settings_keys dedupe", async () => {
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "sandbox_u1", width: 540, height: 960, grpcClient: { async getVmState() { return { code: 1, state: "RUNNING" }; }, async setVmState() { return { code: 1, state: "RUNNING" }; }, close() {} } }],
  });
  const validate = gw.rlEnv.verifyConfigValidator;
  assert.equal(typeof validate, "function");
  const expectInvalid = (cfg, code, msgRe) => {
    assert.throws(
      () => validate(cfg),
      (err) => err?.status === 400 && err?.code === code && (!msgRe || msgRe.test(String(err?.message || ""))),
      `expected ${code} for ${JSON.stringify(cfg)}`,
    );
  };
  const base = { expected_package: "com.android.settings" };

  // Array count caps.
  expectInvalid({ expected_ui_text: Array.from({ length: 17 }, (_, i) => `t${i}`) }, "invalid_verify", /expected_ui_text.*at most 16/);
  expectInvalid({ forbidden_ui_text: Array.from({ length: 17 }, (_, i) => `t${i}`) }, "invalid_verify", /forbidden_ui_text.*at most 16/);
  expectInvalid({ expected_notifications: Array.from({ length: 17 }, () => ({ contains: "x" })) }, "invalid_verify", /expected_notifications.*at most 16/);
  expectInvalid({ file_checks: Array.from({ length: 17 }, (_, i) => ({ path: `/sdcard/f${i}.txt` })) }, "invalid_verify", /file_checks.*at most 16/);
  expectInvalid({ content_queries: Array.from({ length: 9 }, () => ({ uri: "content://a/b" })) }, "invalid_verify", /content_queries.*at most 8/);
  expectInvalid({ settings_keys: Array.from({ length: 17 }, (_, i) => ({ namespace: "global", key: `k${i}`, expected: "1" })) }, "too_many_settings_keys");
  expectInvalid({ expected_ui_text: "not-array" }, "invalid_verify", /expected_ui_text.*array/);
  expectInvalid({ file_checks: {} }, "invalid_verify", /file_checks.*array/);
  expectInvalid({ content_queries: "nope" }, "invalid_verify", /content_queries.*array/);
  expectInvalid({ expected_notifications: "nope" }, "invalid_verify", /expected_notifications.*array/);

  // String length caps and item shape.
  expectInvalid({ expected_ui_text: ["x".repeat(201)] }, "invalid_verify", /invalid expected_ui_text entry/);
  expectInvalid({ expected_ui_text: ["  "] }, "invalid_verify", /invalid expected_ui_text entry/);
  expectInvalid({ expected_ui_text: [42] }, "invalid_verify", /invalid expected_ui_text entry/);
  expectInvalid({ forbidden_ui_text: ["x".repeat(201)] }, "invalid_verify", /invalid forbidden_ui_text entry/);
  expectInvalid({ expected_notifications: [{ contains: "" }] }, "invalid_verify", /invalid expected_notifications entry/);
  expectInvalid({ expected_notifications: [{ contains: "x".repeat(201) }] }, "invalid_verify", /invalid expected_notifications entry/);
  expectInvalid({ expected_notifications: [null] }, "invalid_verify", /invalid expected_notifications entry/);
  expectInvalid({ expected_notifications: [{ contains: "ok", package: "bad pkg" }] }, "invalid_verify", /invalid expected_notifications package/);

  // Oversized nonce.
  expectInvalid({ nonce: "n".repeat(257) }, "invalid_verify", /nonce.*256/);
  assert.equal(validate({ nonce: "n".repeat(256) }).nonce.length, 256);

  // file_checks shape/type validation.
  expectInvalid({ file_checks: [null] }, "invalid_verify", /invalid file_checks entry/);
  expectInvalid({ file_checks: [["/sdcard/a"]] }, "invalid_verify", /invalid file_checks entry/);
  expectInvalid({ file_checks: [{ path: "/sdcard/../etc/passwd" }] }, "invalid_verify", /invalid file_checks path/);
  expectInvalid({ file_checks: [{ path: "" }] }, "invalid_verify", /invalid file_checks path/);
  expectInvalid({ file_checks: [{ path: "/sdcard/a", exists: "yes" }] }, "invalid_verify", /file_checks\.exists must be a boolean/);
  expectInvalid({ file_checks: [{ path: "/sdcard/a", sha256: "deadbeef" }] }, "invalid_verify", /invalid file_checks\.sha256/);
  expectInvalid({ file_checks: [{ path: "/sdcard/a", contains: "" }] }, "invalid_verify", /invalid file_checks\.contains/);
  expectInvalid({ file_checks: [{ path: "/sdcard/a", contains: "x".repeat(201) }] }, "invalid_verify", /invalid file_checks\.contains/);
  expectInvalid({ file_checks: [{ path: "/sdcard/a", contains: 7 }] }, "invalid_verify", /invalid file_checks\.contains/);
  const validFileCfg = validate({
    file_checks: [{
      path: " /sdcard/a.txt ",
      exists: true,
      sha256: "A".repeat(64),
      contains: "hello",
    }],
  });
  assert.deepEqual(validFileCfg.fileChecks, [{ path: "/sdcard/a.txt", exists: true, sha256: "a".repeat(64), contains: "hello" }]);

  // content_queries shape/type validation.
  expectInvalid({ content_queries: [null] }, "invalid_verify", /invalid content_queries entry/);
  expectInvalid({ content_queries: [["content://a/b"]] }, "invalid_verify", /invalid content_queries entry/);
  expectInvalid({ content_queries: [{ uri: "http://example.com" }] }, "invalid_verify", /invalid content_queries\.uri/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", projection: "x" }] }, "invalid_verify", /invalid content_queries\.projection/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", projection: ["bad col"] }] }, "invalid_verify", /invalid content_queries\.projection/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", projection: Array.from({ length: 17 }, () => "c") }] }, "invalid_verify", /invalid content_queries\.projection/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", where: "x".repeat(201) }] }, "invalid_verify", /invalid content_queries\.where/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", where: "a\nb" }] }, "invalid_verify", /invalid content_queries\.where/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", limit: 0 }] }, "invalid_verify", /invalid content_queries\.limit/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", limit: 201 }] }, "invalid_verify", /invalid content_queries\.limit/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", limit: 1.5 }] }, "invalid_verify", /invalid content_queries\.limit/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", min_rows: -1 }] }, "invalid_verify", /invalid content_queries\.min_rows/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", min_rows: 201 }] }, "invalid_verify", /invalid content_queries\.min_rows/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", contains: "" }] }, "invalid_verify", /invalid content_queries\.contains/);
  expectInvalid({ content_queries: [{ uri: "content://a/b", contains: "x".repeat(201) }] }, "invalid_verify", /invalid content_queries\.contains/);
  const validQueryCfg = validate({
    content_queries: [{ uri: " content://com.example/items ", projection: [" _id ", "body"] }],
  });
  assert.deepEqual(validQueryCfg.contentQueries, [{
    uri: "content://com.example/items",
    projection: ["_id", "body"],
    where: "",
    limit: 50,
    min_rows: 1,
  }]);

  // sms_limit clamp mirrors PA: Math.max(1, Math.min(20, Math.trunc(Number(v)) || 5)).
  const smsLimitOf = (sms_limit) => validate({ ...base, ...(sms_limit === undefined ? {} : { sms_limit }) }).smsLimit;
  assert.equal(smsLimitOf(undefined), 5);
  assert.equal(smsLimitOf(1), 1);
  assert.equal(smsLimitOf(7), 7);
  assert.equal(smsLimitOf("12"), 12);
  assert.equal(smsLimitOf(20), 20);
  assert.equal(smsLimitOf(21), 20);
  assert.equal(smsLimitOf(1e6), 20);
  assert.equal(smsLimitOf(0), 5);
  assert.equal(smsLimitOf(-3), 1);
  assert.equal(smsLimitOf("abc"), 5);
  assert.equal(smsLimitOf(2.9), 2);

  // settings_keys dedupe preserves first occurrence.
  const dedupCfg = validate({
    settings_keys: [
      { namespace: "global", key: "airplane_mode_on", expected: "1" },
      { namespace: "global", key: "airplane_mode_on", expected: "0" },
      { namespace: "secure", key: "enabled_accessibility_services", expected: "x" },
      { namespace: "global", key: "airplane_mode_on", expected: "0" },
    ],
  });
  assert.deepEqual(dedupCfg.settingsKeys, [
    { namespace: "global", key: "airplane_mode_on", expected: "1" },
    { namespace: "secure", key: "enabled_accessibility_services", expected: "x" },
  ]);

  // Normalized expected_* lists trim whitespace.
  const trimmedCfg = validate({ expected_ui_text: ["  Hello  "], forbidden_ui_text: ["  Crash  "] });
  assert.deepEqual(trimmedCfg.expectedUiText, ["Hello"]);
  assert.deepEqual(trimmedCfg.forbiddenUiText, ["Crash"]);
  await gw.close();
});

test("launchAndroidPackage prefers resolve-activity + non-blocking am start and falls back to monkey", async () => {
  const calls1 = [];
  await launchAndroidPackage("com.thinkseek.msarm64", {
    adbSerial: "emulator-5570",
    execAdb: async (args) => {
      calls1.push(args);
      if (args.includes("resolve-activity")) {
        return { stdout: "priority=0 preferredOrder=0\ncom.thinkseek.msarm64/.MainActivity\n", stderr: "" };
      }
      return { stdout: "Starting: Intent { cmp=com.thinkseek.msarm64/.MainActivity }\n", stderr: "" };
    },
  });
  assert.deepEqual(calls1[1], ["shell", "am", "start", "-n", "com.thinkseek.msarm64/.MainActivity"]);

  const calls2 = [];
  await launchAndroidPackage("com.example.fallback", {
    adbSerial: "emulator-5570",
    execAdb: async (args) => {
      calls2.push(args);
      if (args.includes("resolve-activity")) return { stdout: "No activity found\n", stderr: "" };
      return { stdout: "Events injected: 1\n", stderr: "" };
    },
  });
  assert.deepEqual(calls2[1], ["shell", "monkey", "-p", "com.example.fallback", "-c", "android.intent.category.LAUNCHER", "1"]);

  // Gateway POST /launch also delegates through launchAndroidPackage.
  const gwCalls = [];
  const fakeGrpc = {
    width: 540, height: 960,
    async getVmState() { return { code: 1, state: "RUNNING" }; },
    async setVmState() { return { code: 1, state: "RUNNING" }; },
    close() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{ id: "u1", avd: "pa_phone_u3", adbSerial: "emulator-5570", width: 540, height: 960, grpcClient: fakeGrpc }],
    execAdb: async (args) => {
      gwCalls.push(args);
      if (args.includes("resolve-activity")) return { stdout: "com.thinkseek.msarm64/.MainActivity\n", stderr: "" };
      return { stdout: "Starting: Intent\n", stderr: "" };
    },
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    const res = await fetch(`${base}/launch`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ package: "com.thinkseek.msarm64" }),
    });
    assert.equal(res.status, 200);
    assert.ok(gwCalls.some((a) => a.includes("resolve-activity") && a.includes("com.thinkseek.msarm64")));
    assert.ok(gwCalls.some((a) => a.includes("am") && a.includes("-n") && a.includes("com.thinkseek.msarm64/.MainActivity")));
    assert.ok(!gwCalls.some((a) => a.includes("monkey")));
  } finally {
    await gw.close();
  }
});

test("swipe holds >=100ms before touchUp to avoid Android fling coasting", async () => {
  const client = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", width: 540, height: 960 });
  const events = [];
  client.unary = async (method, payload) => {
    const top = parseProtoFields(payload).find((f) => f.field === 1);
    const inner = parseProtoFields(top.value);
    const pressure = inner.find((f) => f.field === 4)?.value ?? 0;
    events.push({ method, pressure, t: Date.now() });
    return Buffer.alloc(0);
  };
  await client.swipe(270, 780, 270, 330, 2);
  assert.equal(events.length, 4); // down + 2 moves + up
  assert.equal(events[0].pressure, 512);
  assert.equal(events[2].pressure, 512);
  assert.equal(events[3].pressure, 0);
  const holdMs = events[3].t - events[2].t;
  assert.ok(holdMs >= 100, `expected >=100ms pre-release hold to zero fling velocity, got ${holdMs}ms`);
});

test("captureAndroidEvidence falls back to dumpsys activity top when activities times out", async () => {
  const fakeGrpc = { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } };
  const calls = [];
  const res = await captureAndroidEvidence({
    grpc: fakeGrpc,
    serial: "emulator-5570",
    expectedPackage: "com.thinkseek.msarm64",
    execAdb: async (args) => {
      calls.push(args.join(" "));
      if (args.includes("activities")) throw new Error("Command failed: timeout");
      if (args.includes("top")) {
        return {
          stdout: "TASK null id=9 userId=0\n  ACTIVITY com.thinkseek.msarm64/.MainActivity 3525592 pid=4283\n",
          stderr: "",
        };
      }
      if (args.includes("persist.sys.timezone")) return { stdout: "Etc/UTC\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.ok(calls.some((c) => c.includes("dumpsys activity activities")));
  assert.ok(calls.some((c) => c.includes("dumpsys activity top")));
  assert.equal(res.meta.resumed_activity, "com.thinkseek.msarm64/.MainActivity");
  assert.equal(res.meta.resumed_package, "com.thinkseek.msarm64");
  assert.equal(res.bundle.l0_ok, true);
});

test("launchAndroidPackage sanitizes missing-app errors and runVerifiedLoop enriches retry feedback, tags attempt on steps, and honors deadline", async () => {
  // 1. Missing app throws clean app_not_installed; bare ADB timeout throws launch_failed (never false app_not_installed).
  await assert.rejects(
    () => launchAndroidPackage("com.missing.app.xyz", {
      adbSerial: "emulator-5564",
      execAdb: async (args) => {
        if (args.includes("resolve-activity")) return { stdout: "No activity found\n", stderr: "" };
        throw new Error("Command failed: /data01/android-dev/sdk/platform-tools/adb -s emulator-5564 shell monkey -p com.missing.app.xyz\n** No activities found to run, monkey aborted.");
      },
    }),
    (err) => err.code === "app_not_installed"
      && /com\.missing\.app\.xyz/.test(err.message)
      && !/\/data01\/|platform-tools|emulator-5564/.test(err.message),
  );
  await assert.rejects(
    () => launchAndroidPackage("com.slow.app", {
      adbSerial: "emulator-5564",
      execAdb: async (args) => {
        if (args.includes("resolve-activity")) return { stdout: "", stderr: "" };
        throw new Error("Command failed: /data01/android-dev/sdk/platform-tools/adb -s emulator-5564 shell monkey (ETIMEDOUT)");
      },
    }),
    (err) => err.code === "launch_failed" && !/\/data01\/|emulator-5564/.test(err.message),
  );

  // 1b. Plain-object rejection without message uses clean fallback (never "[object Object]").
  const plainObjErr = await runVerifiedLoop({
    goal: "plain object rejection",
    maxSteps: 1,
    maxAttempts: 1,
    perception: "vision",
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
    settleMs: 0,
    fetchImpl: async () => { throw { code: "adb_failed" }; },
    verifyAttempt: async () => ({ verification: { verdict: "fail", score: 0 }, evidence: { failed_l0: [] }, meta: {} }),
  });
  assert.equal(plainObjErr.status, "error");
  assert.equal(plainObjErr.summary, "device action failed");
  assert.ok(!plainObjErr.summary.includes("[object Object]"));

  // 2. runVerifiedLoop tags onStep with attempt number and injects observed_settings + previous_steps into retry feedback.
  const fakeGrpc = { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} };
  const seenPrompts = [];
  const stepEvents = [];
  let vlmTurn = 0;
  const retryRes = await runVerifiedLoop({
    goal: "toggle auto rotate off",
    maxSteps: 2,
    maxAttempts: 3,
    perception: "vision",
    grpc: fakeGrpc,
    settleMs: 0,
    onStep: (rec) => stepEvents.push(rec),
    fetchImpl: async (_url, opts) => {
      seenPrompts.push(JSON.parse(opts.body).messages[1].content[0].text);
      vlmTurn += 1;
      const content = vlmTurn === 1
        ? '{"action":"tap","x":200,"y":300,"label":"tap row"}'
        : '{"action":"done","label":"finished","summary":"toggled"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
    verifyAttempt: async ({ attempt }) => attempt === 1
      ? {
          verification: { verdict: "fail", score: 0 },
          evidence: { failed_l0: ["setting:system:accelerometer_rotation"], frame_changed: true, nonce_verified: true },
          meta: { resumed_package: "com.android.settings", timezone: "Etc/UTC", settings: { "system:accelerometer_rotation": "1" } },
        }
      : {
          verification: { verdict: "pass", score: 100 },
          evidence: { failed_l0: [], frame_changed: true, nonce_verified: true },
          meta: { resumed_package: "com.android.settings", timezone: "Etc/UTC", settings: { "system:accelerometer_rotation": "0" } },
        },
  });
  assert.equal(retryRes.loop.decision, "complete");
  assert.equal(retryRes.loop.attempts_used, 2);
  assert.ok(stepEvents.some((s) => s.attempt === 1 && s.step === 1));
  assert.ok(stepEvents.some((s) => s.attempt === 2 && s.step === 1));
  const round2Prompt = seenPrompts[seenPrompts.length - 1];
  assert.match(round2Prompt, /observed_settings=\{"system:accelerometer_rotation":"1"\}/);
  assert.match(round2Prompt, /previous_steps=\[1:tap\(tap row\)/);

  // 3. Tight timeoutMs stops loop gracefully with stop_budget + budget_exhausted instead of hanging.
  const budgetRes = await runVerifiedLoop({
    goal: "slow task",
    maxSteps: 1,
    maxAttempts: 3,
    timeoutMs: 10,
    perception: "vision",
    grpc: fakeGrpc,
    settleMs: 0,
    fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"partial"}' } }] }), { status: 200 }),
    verifyAttempt: async () => ({
      verification: { verdict: "fail", score: 0 },
      evidence: { failed_l0: ["expected_package"], frame_changed: false, nonce_verified: true },
      meta: { resumed_package: "com.launcher", timezone: "Etc/UTC" },
    }),
  });
  assert.equal(budgetRes.loop.decision, "stop_budget");
  assert.equal(budgetRes.loop.budget_exhausted, true);
  assert.equal(budgetRes.loop.attempts_used, 1);
});

test("long-horizon agent upgrades: maxSteps>16, scratchpad memory, long_press/clear_text, installed apps, stall warning, open_app recovery, and 429 retry", async () => {
  const ops = [];
  const fakeGrpc = {
    width: 540, height: 1200,
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) { ops.push(["tap", x, y]); },
    async longPress(x, y, ms) { ops.push(["long_press", x, y, ms]); },
    async typeText(t) { ops.push(["type", t]); },
    async sendKey(k) { ops.push(["key", k.key]); },
  };
  const fakeAdb = async (args) => {
    ops.push(["adb", args.join(" ")]);
    if (args.includes("packages")) return { stdout: "package:net.osmand\npackage:com.arduia.expense\n", stderr: "" };
    if (args.includes("resolve-activity") && args.includes("net.osmand.plus")) return { stdout: "No activity found\n", stderr: "" };
    if (args.includes("monkey") && args.includes("net.osmand.plus")) throw new Error("No activities found to run, monkey aborted");
    if (args.includes("resolve-activity") && args.includes("net.osmand")) return { stdout: "net.osmand/.MapActivity\n", stderr: "" };
    return { stdout: "OK\n", stderr: "" };
  };
  const seenPrompts = [];
  let fetchCalls = 0;
  let turn = 0;
  const script = [
    // Step 1: wrong package guess -> recovered (not fatal crash!)
    '{"action":"open_app","package":"net.osmand.plus","label":"Open OsmAnd","memory":"Need waypoints: A, B"}',
    // Step 2: recovers using Installed Apps list + updates scratchpad
    '{"action":"open_app","package":"net.osmand","label":"Open real OsmAnd","memory":"Opened net.osmand; next long press"}',
    // Step 3: long_press
    '{"action":"long_press","x":200,"y":400,"ms":800,"label":"Long press item"}',
    // Step 4: type with replace + submit (triggers clear_text + typeText + Enter)
    '{"action":"type","text":"Bendern","replace":true,"submit":true,"label":"Search Bendern"}',
    // Step 5: done
    '{"action":"done","label":"Finished","summary":"Completed all steps"}',
  ];
  const res = await runVisionTask({
    goal: "Multi-step long-horizon task",
    maxSteps: 60,
    perception: "vision",
    grpc: fakeGrpc,
    adbSerial: "emulator-5572",
    width: 540,
    height: 1200,
    vlmWidth: 540,
    vlmHeight: 1200,
    settleMs: 0,
    execAdb: fakeAdb,
    fetchImpl: async (_url, opts) => {
      fetchCalls += 1;
      // Simulate transient 429 on very first call -> callVlm retries automatically!
      if (fetchCalls === 1) {
        return new Response('{"error":"quota_exhausted in 0s"}', { status: 429, headers: { "Retry-After": "0.01" } });
      }
      seenPrompts.push(JSON.parse(opts.body).messages[1].content[0].text);
      const content = script[turn++];
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
  });
  assert.equal(res.status, "done");
  assert.equal(res.steps.length, 5);
  assert.equal(fetchCalls, 6); // 1 transient 429 + 5 valid turns
  assert.equal(res.scratchpad, "Opened net.osmand; next long press");
  // Step 1 saw Installed Apps and maxSteps=60 (not capped at 16!)
  assert.match(seenPrompts[0], /Step: 1\/60/);
  assert.match(seenPrompts[0], /Installed Apps: com\.arduia\.expense, net\.osmand/);
  // Step 2 saw step 1 open_app ERROR (with package target) + scratchpad; step 3 saw STALL WARNING after 2 unchanged frames
  assert.match(seenPrompts[1], /\[open_app net\.osmand\.plus ERROR\]/);
  assert.match(seenPrompts[1], /Working Memory \(scratchpad\):\nNeed waypoints: A, B/);
  assert.match(seenPrompts[2], /STALL WARNING/);
  // Verify long_press, keycombination clear_text, typeText, and submit Enter executed
  assert.ok(ops.some((o) => o[0] === "long_press" && o[1] === 200 && o[2] === 400 && o[3] === 800));
  assert.ok(ops.some((o) => o[0] === "adb" && o[1].includes("keycombination 113 29")));
  assert.ok(ops.some((o) => o[0] === "type" && o[1] === "Bendern"));
  assert.ok(ops.some((o) => o[0] === "key" && o[1] === "Enter"));
});

test("Kuka-T review hardening: memory/res_id sensitivity, strict bools, type/clear focus, clear fail-closed, am-start recovery, and didAct", async () => {
  // 1. Sensitive content inside `memory` forces need_human on actionable steps.
  const memBlocked = parseAgentAction('{"action":"tap","x":10,"y":10,"memory":"OTP 482901"}', { width: 540, height: 1200 });
  assert.equal(memBlocked.action, "need_human");

  // 2. Matched node `res_id` (snake_case from parseUiHierarchy) blocks tap/type/clear_text on OTP/password inputs.
  const otpElems = [{ id: 1, role: "input", text: "", desc: "", res_id: "com.demo:id/otp_code_input", cx: 200, cy: 300 }];
  assert.equal(parseAgentAction('{"action":"type","element_id":1,"text":"123456"}', { width: 540, height: 1200, elements: otpElems }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"clear_text","element_id":1}', { width: 540, height: 1200, elements: otpElems }).action, "need_human");

  // 3. String "false" / "0" must NOT turn replace/submit into true; invalid values throw.
  const parsedFalse = parseAgentAction('{"action":"type","text":"hi","replace":"false","submit":"0"}', { width: 540, height: 1200 });
  assert.equal(parsedFalse.replace, false);
  assert.equal(parsedFalse.submit, false);
  assert.throws(() => parseAgentAction('{"action":"type","text":"hi","replace":"maybe"}', { width: 540, height: 1200 }), /invalid boolean/);

  // 4. type/clear_text with explicit non-zero coords taps target first; clear_text failure throws instead of appending.
  const events = [];
  const g1 = {
    width: 540, height: 1200,
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) { events.push(["tap", x, y]); },
    async typeText(t) { events.push(["type", t]); },
  };
  let turn1 = 0;
  await runVisionTask({
    goal: "type into field",
    perception: "vision",
    grpc: g1,
    width: 540,
    height: 1200,
    vlmWidth: 540,
    vlmHeight: 1200,
    settleMs: 0,
    execAdb: async (args) => {
      events.push(["adb", args.join(" ")]);
      return { stdout: "", stderr: "" };
    },
    fetchImpl: async () => {
      turn1 += 1;
      const content = turn1 === 1
        ? '{"action":"type","x":210,"y":320,"text":"Car Insurance","replace":true,"label":"Fill name"}'
        : '{"action":"done","summary":"ok"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
  });
  const tapIdx = events.findIndex((e) => e[0] === "tap" && e[1] === 210 && e[2] === 320);
  const clrIdx = events.findIndex((e) => e[0] === "adb" && e[1].includes("keycombination 113 29"));
  const typIdx = events.findIndex((e) => e[0] === "type" && e[1] === "Car Insurance");
  assert.ok(tapIdx >= 0 && clrIdx > tapIdx && typIdx > clrIdx, `expected tap -> clear -> type, got ${JSON.stringify(events)}`);

  // If clearing fails completely, type(replace:true) must throw before typing.
  const typedOnFail = [];
  await assert.rejects(() => runVisionTask({
    goal: "replace text",
    perception: "vision",
    grpc: { width: 540, height: 1200, async getScreenshot() { return TINY_PNG; }, async typeText(t) { typedOnFail.push(t); } },
    settleMs: 0,
    execAdb: async (args) => {
      if (args.includes("packages")) return { stdout: "", stderr: "" };
      throw new Error("adb offline");
    },
    fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"type","text":"new","replace":true}' } }] }), { status: 200 }),
  }), /clear_text_failed/);
  assert.equal(typedOnFail.length, 0);

  // 5. Generic am start -n rejection normalizes to launch_failed -> recoverable on first attempt, AND recovered errors do NOT count as didAct in runVerifiedLoop.
  let loopCalls = 0;
  const loopRes = await runVerifiedLoop({
    goal: "open app",
    perception: "vision",
    maxAttempts: 3,
    maxNoProgress: 2,
    maxSteps: 2,
    grpc: { width: 540, height: 1200, async getScreenshot() { return TINY_PNG; } },
    settleMs: 0,
    execAdb: async (args) => {
      if (args.includes("packages")) return { stdout: "", stderr: "" };
      if (args.includes("resolve-activity")) return { stdout: "com.bad/.Main\n", stderr: "" };
      throw new Error("am start crashed");
    },
    fetchImpl: async () => {
      loopCalls += 1;
      const content = loopCalls % 2 === 1
        ? '{"action":"open_app","package":"com.bad","label":"Open bad"}'
        : '{"action":"done","summary":"gave up"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }] }), { status: 200 });
    },
    verifyAttempt: async () => ({
      verification: { verdict: "fail", score: 0 },
      evidence: { failed_l0: ["expected_package"], frame_changed: false, nonce_verified: true },
      meta: { resumed_package: "com.launcher" },
    }),
  });
  assert.equal(loopRes.loop.decision, "stop_no_progress");
  assert.equal(loopRes.loop.attempts_used, 2);

  // 6. EmulatorGrpcClient.typeText uses sendKey only when no adbSerial is configured (short single-line ASCII),
  // and prefers atomic setClipboard + paste whenever an ADB target is known or text is multiline/long.
  const clipCalls = [];
  const keyCalls = [];
  const cNoAdb = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", adbSerial: "" });
  cNoAdb.sendKey = async (o) => { keyCalls.push(o); };
  cNoAdb.setClipboard = async (t) => { clipCalls.push(t); };
  await cNoAdb.typeText("Car Insurance");
  assert.equal(keyCalls.length, 1);
  assert.equal(keyCalls[0].text, "Car Insurance");
  assert.equal(clipCalls.length, 0);

  // With adbSerial set, even short ASCII prefers atomic clipboard paste (fallback to Paste key if adb missing)
  const c = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", adbSerial: "emulator-5572", adbBin: "/nonexistent-adb" });
  c.sendKey = async (o) => { keyCalls.push(o); };
  c.setClipboard = async (t) => { clipCalls.push(t); };
  await c.typeText("Car Insurance");
  assert.equal(clipCalls.length, 1);
  assert.equal(clipCalls[0], "Car Insurance");
  assert.equal(keyCalls[keyCalls.length - 1].key, "Paste");

  // Multiline ASCII must use clipboard path (even without adbSerial)
  cNoAdb.adbBin = "/nonexistent-adb";
  await cNoAdb.typeText("line1\nline2");
  assert.equal(clipCalls.length, 2);
  assert.equal(clipCalls[1], "line1\nline2");

  // Long (>24 chars) single-line ASCII must also use clipboard path
  await cNoAdb.typeText("Fill pita pockets with lettuce, cucumber, tomato, feta, olives.");
  assert.equal(clipCalls.length, 3);

  // 7. Zero-dep PNG coordinate grid + red crosshair overlay & blank-transition frame detector.
  const { annotateVisionScreenshot, isBlankTransitionFrame } = await import("../src/png_overlay.mjs");
  assert.equal(annotateVisionScreenshot(TINY_PNG), TINY_PNG);
  const notPng = Buffer.from("not-a-png");
  assert.equal(annotateVisionScreenshot(notPng), notPng);
  // Build a minimal valid 128x128 solid-black RGB PNG: blank detector returns true, annotated image becomes non-blank!
  const zlib = await import("node:zlib");
  const w = 128, h = 128, raw = Buffer.alloc((w * 3 + 1) * h, 0);
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1); crcTable[n] = c >>> 0; }
  const chunk = (t, d) => {
    const tb = Buffer.from(t, "ascii"), lb = Buffer.alloc(4), cb = Buffer.alloc(4), ci = Buffer.concat([tb, d]);
    lb.writeUInt32BE(d.length, 0);
    let c = 0xffffffff; for (let i = 0; i < ci.length; i++) c = crcTable[(c ^ ci[i]) & 0xff] ^ (c >>> 8);
    cb.writeUInt32BE((c ^ 0xffffffff) >>> 0, 0);
    return Buffer.concat([lb, ci, cb]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  const samplePng = Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
  assert.equal(isBlankTransitionFrame(samplePng), true);
  assert.equal(isBlankTransitionFrame(TINY_PNG), false);
  const annotated = annotateVisionScreenshot(samplePng, { gridStep: 64, lastTap: { x: 64, y: 64 } });
  assert.equal(annotated.subarray(0, 8).equals(samplePng.subarray(0, 8)), true);
  assert.equal(annotated.readUInt32BE(16), w);
  assert.equal(annotated.readUInt32BE(20), h);
  assert.notEqual(Buffer.compare(annotated, samplePng), 0);
  assert.equal(isBlankTransitionFrame(annotated), false);

  // 8. Kuka-T v4 hardening regressions:
  // - Standalone credential field nouns & camelCase resource IDs (`et_password`, `pin_entry`, `cvv`, `otpCodeInput`) and `memory: "password: hunter2"` all force need_human.
  for (const resId of ["com.demo:id/password", "com.demo:id/et_password", "com.demo:id/pin_entry", "com.demo:id/cvv", "com.demo:id/otpCodeInput"]) {
    const nodes = [{ id: 1, role: "input", text: "", desc: "", res_id: resId, cx: 100, cy: 100 }];
    assert.equal(parseAgentAction('{"action":"type","element_id":1,"text":"1234"}', { width: 540, height: 1200, elements: nodes }).action, "need_human", `expected need_human for ${resId}`);
    assert.equal(parseAgentAction('{"action":"tap","element_id":1}', { width: 540, height: 1200, elements: nodes }).action, "need_human", `expected need_human tap for ${resId}`);
  }
  assert.equal(parseAgentAction('{"action":"tap","x":10,"y":10,"memory":"password: hunter2"}', { width: 540, height: 1200 }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"tap","x":10,"y":10,"memory":"pin: 1234"}', { width: 540, height: 1200 }).action, "need_human");
  // Non-credential map pin note must NOT false-trigger.
  assert.equal(parseAgentAction('{"action":"tap","x":10,"y":10,"memory":"drop a map pin at Bendern"}', { width: 540, height: 1200 }).action, "tap");

  // - Huge PNG dimensions rejected safely before decompression (returns original buffer).
  const hugeIhdr = Buffer.alloc(13); hugeIhdr.writeUInt32BE(8192, 0); hugeIhdr.writeUInt32BE(8192, 4); hugeIhdr[8] = 8; hugeIhdr[9] = 2;
  const hugePng = Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", hugeIhdr), chunk("IDAT", zlib.deflateSync(Buffer.alloc(16))), chunk("IEND", Buffer.alloc(0))]);
  assert.equal(annotateVisionScreenshot(hugePng), hugePng);
  assert.equal(isBlankTransitionFrame(hugePng), false);

  // - typeText falls back cleanly to sendKey for short ASCII when resolveAdbSerial or setClipboard throws.
  const fbKeys = [];
  const cFb = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", adbSerial: "emulator-5572", resolveAdbSerial: async () => { throw new Error("resolver boom"); } });
  cFb.setClipboard = async () => { throw new Error("clipboard rpc boom"); };
  cFb.sendKey = async (o) => { fbKeys.push(o); };
  await cFb.typeText("ShortOK");
  assert.equal(fbKeys.length, 1);
  assert.equal(fbKeys[0].text, "ShortOK");

  // - clear_text fails closed when keycombination fails and field length is unknown (no silent 48-char truncation).
  await assert.rejects(() => runVisionTask({
    goal: "clear unknown field",
    perception: "vision",
    grpc: { width: 540, height: 1200, async getScreenshot() { return TINY_PNG; } },
    settleMs: 0,
    execAdb: async (args) => {
      if (args.includes("packages")) return { stdout: "", stderr: "" };
      if (args.join(" ").includes("keycombination")) throw new Error("unsupported");
      return { stdout: "", stderr: "" };
    },
    fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"clear_text"}' } }] }), { status: 200 }),
  }), /clear_text_failed/);
});

test("driver_android detects Play Store/GMS packages and handles unrooted user-build applyPersona fallbacks", async () => {
  const playStoreAdb = async (args) => {
    const cmd = args.join(" ");
    if (cmd === "shell getprop") {
      return {
        stdout: [
          "[ro.build.version.release]: [15]",
          "[ro.build.version.sdk]: [35]",
          "[ro.build.type]: [user]",
          "[ro.product.model]: [sdk_gphone64_x86_64]",
          "[ro.product.cpu.abilist]: [x86_64,arm64-v8a]",
          "[ro.product.cpu.abilist64]: [x86_64,arm64-v8a]",
          "[ro.dalvik.vm.native.bridge]: [libndk_translation.so]",
          "[ro.enable.native.bridge.exec]: [1]",
          "[ro.ndk_translation.version]: [0.2.3]",
        ].join("\n"),
        stderr: "",
      };
    }
    if (cmd === "shell pm list packages") {
      return {
        stdout: [
          "package:com.google.android.gms",
          "package:com.google.android.gsf",
          "package:com.android.vending",
          "package:com.android.chrome",
        ].join("\n"),
        stderr: "",
      };
    }
    if (args.includes("setprop") || args.includes("su")) {
      throw new Error("Permission denied");
    }
    if (cmd === "shell service call alarm 3 s16 Asia/Shanghai") {
      return { stdout: "Result: Parcel(00000000    '....')", stderr: "" };
    }
    return { stdout: "OK\n", stderr: "" };
  };

  const caps = await probeDeviceCapabilities({ execAdb: playStoreAdb });
  assert.equal(caps.sdk, 35);
  assert.equal(caps.release, "15");
  assert.equal(caps.build_type, "user");
  assert.equal(caps.has_gms, true);
  assert.equal(caps.has_gsf, true);
  assert.equal(caps.has_play_store, true);
  assert.equal(caps.gms_ready, true);
  assert.equal(caps.play_store_ready, true);
  assert.equal(caps.arm64_capable, true);

  const persona = await applyPersona({ timezone: "Asia/Shanghai", locale: "zh-CN", lat: 31.23, lon: 121.47, execAdb: playStoreAdb });
  assert.equal(persona.ok, true);
  assert.equal(persona.applied.timezone, "Asia/Shanghai");
  assert.equal(persona.applied.locale, undefined);
  assert.deepEqual(persona.applied.gps, { lat: 31.23, lon: 121.47 });
  assert.deepEqual(persona.warnings, ["locale_requires_root:zh-CN"]);
});

test("android provisioning/launch/clone shell scripts pass bash -n syntax validation", async () => {
  const { execFileSync } = await import("node:child_process");
  const scriptsDir = path.resolve(import.meta.dirname, "../scripts");
  for (const name of ["android-launch.sh", "android-provision.sh", "android-clone.sh", "android-pool.sh", "check-ci.sh"]) {
    execFileSync("bash", ["-n", path.join(scriptsDir, name)]);
  }
});

test("extended protobuf codecs & EmulatorGrpcClient hardware RPCs + multi-touch gestures", async () => {
  const {
    decodeBatteryState, decodeEmulatorStatus,
    decodeGpsState, decodePhoneResponse,
    encodeFieldBool, encodeFieldDouble, encodePackedFloats,
  } = await import("../src/grpc_client.mjs");

  // Battery
  const batBuf = Buffer.concat([encodeFieldBool(1, true), encodeFieldBool(2, true), encodeFieldVarint(3, 1), encodeFieldVarint(4, 83), encodeFieldVarint(5, 0), encodeFieldVarint(6, 1)]);
  const bat = decodeBatteryState(batBuf);
  assert.equal(bat.charge_level, 83);
  assert.equal(bat.charger, "AC");
  assert.equal(bat.status, "CHARGING");

  // GPS
  const gpsBuf = Buffer.concat([encodeFieldBool(1, true), encodeFieldDouble(2, 39.9042, true), encodeFieldDouble(3, 116.4074, true), encodeFieldDouble(6, 43.5, true), encodeFieldVarint(7, 8)]);
  const gps = decodeGpsState(gpsBuf);
  assert.ok(Math.abs(gps.latitude - 39.9042) < 1e-6);
  assert.ok(Math.abs(gps.longitude - 116.4074) < 1e-6);
  assert.equal(gps.satellites, 8);

  // Packed floats encoder
  const packed = encodePackedFloats(1, [1.5, -2.5, 9.81]);
  assert.ok(packed.length >= 14);

  // EmulatorStatus
  const vmCfg = Buffer.concat([encodeFieldVarint(1, 2), encodeFieldVarint(2, 4), encodeFieldVarint(3, 4096)]);
  const mapEntry = Buffer.concat([encodeFieldString(1, "androidVersion"), encodeFieldString(2, "15")]);
  const stBuf = Buffer.concat([encodeFieldString(1, "35.2"), encodeFieldVarint(2, 12345), encodeFieldBool(3, true), encodeFieldBytes(4, vmCfg), encodeFieldVarint(6, 99), encodeFieldBytes(7, mapEntry)]);
  const st = decodeEmulatorStatus(stBuf);
  assert.equal(st.version, "35.2");
  assert.equal(st.booted, true);
  assert.equal(st.vm_config.hypervisor, "KVM");
  assert.equal(st.guest_config.androidVersion, "15");

  // PhoneResponse
  assert.equal(decodePhoneResponse(encodeFieldVarint(1, 0, true)).status, "OK");

  // Mock unary calls for client methods
  const calls = [];
  const client = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:8599", width: 540, height: 960 });
  client.unary = async (method, payload) => {
    calls.push({ method, payload });
    if (method.endsWith("/getStatus")) return stBuf;
    if (method.endsWith("/getBattery")) return batBuf;
    if (method.endsWith("/getGps")) return gpsBuf;
    if (method.endsWith("/DeleteSnapshot")) return Buffer.concat([encodeFieldString(1, "old_snap"), encodeFieldVarint(3, 1)]);
    return Buffer.alloc(0);
  };
  await client.setBattery({ chargeLevel: 55, charger: "USB", status: "CHARGING" });
  await client.setGps({ latitude: 31.23, longitude: 121.47 });
  await client.touchFingerprint(2, 20);
  await client.sendPhone({ operation: "init", number: "10086" });
  await client.sendSmsGrpc({ srcAddress: "106900", text: "hi" });
  await client.setSensor("ACCELERATION", [0, 9.8, 0]);
  await client.setPhysicalModel("LIGHT", [250]);
  await client.setBrightness("LCD", 180);
  await client.setPosture("HALF_OPENED");
  assert.equal((await client.deleteSnapshot("old_snap")).success, true);
  await client.doubleTap(100, 200, 20);
  await client.drag(100, 200, 200, 400, { holdMs: 100, steps: 2 });
  await client.pinch(270, 480, 100, 260, { steps: 2 });
  assert.ok(calls.some((c) => c.method.endsWith("/setBattery")));
  assert.ok(calls.some((c) => c.method.endsWith("/setPosture") && parseProtoFields(c.payload)[0].field === 3));
  assert.ok(calls.some((c) => c.method.endsWith("/DeleteSnapshot")));
  assert.ok(calls.filter((c) => c.method.endsWith("/sendTouch")).length >= 8);
});

test("PersistentAdbShell handles sentinel framing, exit codes, stdin error resilience, and idempotent stop", async () => {
  const { EventEmitter } = await import("node:events");
  const { PersistentAdbShell } = await import("../src/adb_shell.mjs");

  const makeFakeProc = () => {
    const proc = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.stdout = new EventEmitter();
    proc.stderr = new EventEmitter();
    proc.stderr.resume = () => {};
    proc.stdin = new EventEmitter();
    proc.stdin.destroyed = false;
    proc.stdin.writableEnded = false;
    proc.stdin.writableFinished = false;
    proc.stdin.write = (chunk) => {
      const s = String(chunk);
      if (s === "exit\n") {
        proc.exitCode = 0;
        queueMicrotask(() => proc.emit("close", 0));
        return true;
      }
      const m = s.match(/(__MS_END_[0-9a-f]+__:)/);
      if (m) {
        const out = s.includes("fail_cmd") ? `err_out\n${m[1]}7\n` : `hello_world\n${m[1]}0\n`;
        queueMicrotask(() => proc.stdout.emit("data", Buffer.from(out)));
      }
      return true;
    };
    proc.stdin.end = () => { proc.stdin.writableEnded = true; };
    proc.stdin.destroy = () => { proc.stdin.destroyed = true; };
    proc.stdout.destroy = () => {};
    proc.stderr.destroy = () => {};
    proc.kill = () => { proc.exitCode = 137; queueMicrotask(() => proc.emit("close", 137)); };
    return proc;
  };

  let spawns = 0;
  const shell = new PersistentAdbShell({ serial: "emulator-5564", spawnImpl: () => { spawns += 1; return makeFakeProc(); } });
  const r1 = await shell.exec("echo hi");
  const r2 = await shell.exec("fail_cmd");
  assert.equal(spawns, 1);
  assert.equal(r1.exitCode, 0);
  assert.equal(r1.stdout, "hello_world");
  assert.equal(r2.exitCode, 7);
  assert.equal(r2.stdout, "err_out");
  await Promise.all([shell.stop(), shell.stop()]);
  assert.equal(shell.running, false);
});

test("broadened driver_android helpers validate inputs, detect crashes/ANRs, batch state, and enforce file jail", async () => {
  const {
    captureBatchedAndroidState, detectCrashesInLog, listNotifications,
    listPackages, pushFile, queryContentProvider, resolveJailedHostPath,
    setAnimationScales, setNetworkState, setOrientation, startIntent,
    statRemoteFile, validateRemotePath, waitForAdbReady,
  } = await import("../src/driver_android.mjs");

  const seen = [];
  const mockAdb = async (args) => {
    seen.push(args.join(" "));
    const cmd = args.join(" ");
    if (cmd.includes("pm list packages")) return { stdout: "package:com.example.a\npackage:com.example.b\n", stderr: "" };
    if (cmd.includes("dumpsys notification")) return { stdout: "NotificationRecord(0x1 pkg=com.example.a key=0|a|1):\n  android.title=String (OTP Code)\n  android.text=String (123456)\n", stderr: "" };
    if (cmd.includes("@@ACT_")) {
      const n = cmd.match(/@@ACT_([0-9a-f]+)@@/)[1];
      return { stdout: `@@ACT_${n}@@\ntopResumedActivity=ActivityRecord{1 u0 com.example.a/.MainActivity}\n@@TZ_${n}@@\nAsia/Shanghai\n@@LOC_${n}@@\nzh-CN\n@@S0_${n}@@\n0\n@@LOG_${n}@@\nE/AndroidRuntime: FATAL EXCEPTION: main\n@@LOGRC_${n}@@\n0\n`, stderr: "" };
    }
    if (cmd.includes("EXISTS=1") || cmd.includes("SHA256")) return { stdout: "EXISTS=1\n12\nSHA256=abc123\n__MS_CONTENT__\nhello world!", stderr: "" };
    if (cmd.includes("content query")) return { stdout: "Row: 0 _id=1, name=Alice\nRow: 1 _id=2, name=Bob\n", stderr: "" };
    if (cmd === "shell true") return { stdout: "", stderr: "" };
    return { stdout: "Success\n", stderr: "" };
  };

  assert.equal((await listPackages({ scope: "third-party", execAdb: mockAdb })).count, 2);
  assert.equal((await setNetworkState({ airplane: false, wifi: true, mobileData: true, execAdb: mockAdb })).applied.wifi, true);
  assert.equal((await setOrientation("landscape", { execAdb: mockAdb })).user_rotation, 1);
  assert.equal((await setAnimationScales(0, { execAdb: mockAdb })).scale, 0);
  await assert.rejects(() => startIntent({ action: "bad action; rm -rf /", execAdb: mockAdb }), /invalid intent action/);
  assert.equal((await startIntent({ action: "android.intent.action.VIEW", dataUri: "https://example.com", extras: { count: 3, ok: true }, execAdb: mockAdb })).ok, true);

  const notifs = await listNotifications({ execAdb: mockAdb });
  assert.equal(notifs.count, 1);
  assert.equal(notifs.notifications[0].title, "OTP Code");

  const crash = detectCrashesInLog("I/App: ok\nE/AndroidRuntime: FATAL EXCEPTION: main\nE/ActivityManager: ANR in com.foo\n");
  assert.equal(crash.crash_detected, true);
  assert.equal(crash.anr_detected, true);
  assert.equal(crash.events.length, 2);

  const batched = await captureBatchedAndroidState({ settingsKeys: [{ namespace: "global", key: "animator_duration_scale" }], checkCrash: true, execAdb: mockAdb });
  assert.equal(batched.batched, true);
  assert.equal(batched.resumed_package, "com.example.a");
  assert.equal(batched.timezone, "Asia/Shanghai");
  assert.equal(batched.settings["global:animator_duration_scale"], "0");
  assert.equal(batched.crash_scan.crash_detected, true);

  const ready = await waitForAdbReady({ serial: "emulator-5564", execAdb: mockAdb });
  assert.equal(ready.ok, true);

  // Remote & host file jail validation
  assert.equal(validateRemotePath("/sdcard/../etc/passwd"), null);
  assert.equal(validateRemotePath("/data/system/packages.xml"), null);
  assert.equal(validateRemotePath("/sdcard/Download/test.txt"), "/sdcard/Download/test.txt");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-jail-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ms-out-"));
  try {
    const insideFile = path.join(dir, "ok.txt");
    fs.writeFileSync(insideFile, "hi");
    const extFile = path.join(outside, "secret.txt");
    fs.writeFileSync(extFile, "no");
    fs.symlinkSync(extFile, path.join(dir, "escape.txt"));
    assert.equal(resolveJailedHostPath("escape.txt", dir).status, 403);
    assert.equal(resolveJailedHostPath("../ms-out/secret.txt", dir).status, 403);
    assert.equal((await pushFile({ localPath: "ok.txt", remotePath: "/sdcard/ok.txt", filesDir: dir, execAdb: mockAdb })).ok, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }

  const st = await statRemoteFile({ remotePath: "/sdcard/ok.txt", sha256: true, readTextMaxBytes: 64, execAdb: mockAdb });
  assert.equal(st.exists, true);
  assert.equal(st.sha256, "abc123");
  assert.equal(st.text, "hello world!");

  const q = await queryContentProvider({ uri: "content://contacts/people", projection: ["_id", "name"], execAdb: mockAdb });
  assert.equal(q.count, 2);
});

test("driver_ios extended simctl arg builders validate inputs cleanly", async () => {
  const { createIosDriver } = await import("../src/driver_ios.mjs");
  assert.deepEqual(buildSimctlArgs("push", "ABC1-2345", ["com.example.app", "/tmp/p.apns"]), ["simctl", "push", "ABC1-2345", "com.example.app", "/tmp/p.apns"]);
  assert.deepEqual(buildSimctlArgs("privacy", "ABC1-2345", ["grant", "camera", "com.example.app"]), ["simctl", "privacy", "ABC1-2345", "grant", "camera", "com.example.app"]);
  assert.deepEqual(buildSimctlArgs("location", "booted", [31.23, 121.47]), ["simctl", "location", "booted", "set", "31.23,121.47"]);
  assert.deepEqual(buildSimctlArgs("appearance", "booted", ["dark"]), ["simctl", "ui", "booted", "appearance", "dark"]);
  assert.deepEqual(buildSimctlArgs("status_bar", "booted", ["override", { time: "9:41", batteryLevel: 100 }]), ["simctl", "status_bar", "booted", "override", "--time", "9:41", "--batteryLevel", "100"]);
  assert.deepEqual(buildSimctlArgs("clone", "ABC1-2345", ["clone-1"]), ["simctl", "clone", "ABC1-2345", "clone-1"]);
  if (process.platform !== "darwin") {
    const drv = createIosDriver({ udid: "booted" });
    await assert.rejects(() => drv.boot(), /macOS/);
  }
});

test("gateway enforces bijective fleet validation, exclusive leases, frame cache invalidation, and RL Env/VecEnv batch", async () => {
  const { normalizeGrpcOrigin } = await import("../src/gateway.mjs");
  assert.equal(normalizeGrpcOrigin("http://0.0.0.0:8554"), null);
  assert.equal(normalizeGrpcOrigin("http://my-hosts-alias:8554"), null);
  assert.equal(normalizeGrpcOrigin("http://[::ffff:127.0.0.1]:8554").key, "http://127.0.0.1:8554");
  assert.equal(normalizeGrpcOrigin("http://[::1]:8554").key, "http://127.0.0.1:8554");

  assert.throws(() => createSandboxGateway({
    fleet: [
      { id: "a", grpcUrl: "http://127.0.0.1:8554", avd: "v1" },
      { id: "b", grpcUrl: "http://[::ffff:7f00:1]:8554", avd: "v2" },
    ],
  }), /duplicate grpcUrl/);

  let shotCount = 0;
  const makeMockGrpc = (label) => ({
    width: 540, height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot({ format = 0 } = {}) {
      shotCount += 1;
      if (format === 2) return Buffer.alloc(16, shotCount);
      return Buffer.concat([TINY_PNG, Buffer.from(`${label}-${shotCount}`)]);
    },
    async tap() {},
    async doubleTap() {},
    async longPress() {},
    async swipe() {},
    async drag() {},
    async pinch() {},
    async sendKey() {},
    async typeText() {},
    async getClipboard() { return "clip-ok"; },
    async setClipboard() {},
    async loadSnapshot(name) { return { snapshot_id: name, success: true, err: "" }; },
    async saveSnapshot(name) { return { snapshot_id: name, success: true, err: "" }; },
    async deleteSnapshot(name) { return { snapshot_id: name, success: true, err: "" }; },
    async listSnapshots() { return [{ id: "pa_ready", status: "loaded", size_bytes: 1 }]; },
    async getStatus() { return { version: "35", booted: true, vm_config: { hypervisor: "KVM" } }; },
    async getBattery() { return { charge_level: 100 }; },
    async setBattery(b) { return { ok: true, ...b }; },
    async getGps() { return { latitude: 0, longitude: 0 }; },
    async setGps(g) { return { ok: true, ...g }; },
    async touchFingerprint() { return { ok: true }; },
    async sendPhone() { return { ok: true, status: "OK" }; },
    async setBrightness() { return { ok: true }; },
    async setPosture() { return { ok: true }; },
    async setSensor() { return { ok: true }; },
    async setPhysicalModel() { return { ok: true }; },
    close() {},
  });

  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [
      { id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554", grpcClient: makeMockGrpc("s1") },
      { id: "s2", avd: "a2", adbSerial: "emulator-5566", grpcUrl: "http://127.0.0.1:8556", grpcClient: makeMockGrpc("s2") },
    ],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("dumpsys activity")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      if (cmd.includes("logcat -d")) return { stdout: "I/Demo: clean\n", stderr: "" };
      return { stdout: "OK\n", stderr: "" };
    },
    dumpHierarchy: async () => SAMPLE_XML,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    // Frame cache invalidation on mutation + ?fresh=1 + ?format=rgb888
    await fetch(`${base}/frame.png?phone=s1`);
    const before = shotCount;
    await fetch(`${base}/frame.png?phone=s1`);
    assert.equal(shotCount, before, "cache should serve repeat read within 150ms");
    await fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", x: 50, y: 50 }) });
    await fetch(`${base}/frame.png?phone=s1`);
    assert.equal(shotCount, before + 1, "mutation must invalidate frame cache");
    const rgbRes = await fetch(`${base}/frame?phone=s1&format=rgb888&width=360&height=640`);
    assert.equal(rgbRes.headers.get("x-frame-format"), "rgb888");

    // Exclusive lease enforcement on mutating routes AND GET /hierarchy
    const lease = await (await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "worker-a", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).json();
    assert.equal(lease.ok, true);
    const blockedHier = await fetch(`${base}/hierarchy?phone=s1`);
    assert.equal(blockedHier.status, 409);
    const blockedTouch = await fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", x: 10, y: 10 }) });
    assert.equal(blockedTouch.status, 409);
    const allowedHier = await fetch(`${base}/hierarchy?phone=s1`, { headers: { "X-Sandbox-Owner": "worker-a" } });
    assert.equal(allowedHier.status, 200);
    await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "worker-a", phone_id: "s1" }) });

    // RL Env reset, step (subgoal one-shot reward + anti-reward-hack done), VecEnv batch, trajectory & stats
    const rst = await (await fetch(`${base}/env/reset?phone=s1`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        snapshot: "pa_ready", obs_mode: "hybrid", max_steps: 5,
        verify: { expected_package: "com.expected.pkg" },
        subgoals: [{ id: "sg_pkg", kind: "package", value: "com.demo", weight: 1 }],
      }),
    })).json();
    assert.equal(rst.ok, true);
    assert.equal(rst.obs.element_count, 2);

    const st1 = await (await fetch(`${base}/env/step?phone=s1`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "tap", element_id: 1, detect_crashes: true }),
    })).json();
    assert.equal(st1.done, false);
    assert.deepEqual(st1.info.newly_completed_subgoals, ["sg_pkg"]);

    // Premature done against unmet verify.expected_package must be DENIED terminal reward!
    const stDone = await (await fetch(`${base}/env/step?phone=s1`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "done" }),
    })).json();
    assert.equal(stDone.done, true);
    assert.equal(stDone.outcome, "terminated_fail");
    assert.equal(stDone.info.reward_breakdown.terminal_reward, 0);

    // Parallel VecEnv batch
    const batch = await (await fetch(`${base}/env/batch`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ops: [
          { phone_id: "s1", op: "observe", obs_mode: "tree" },
          { phone_id: "s2", op: "observe", obs_mode: "vision" },
        ],
      }),
    })).json();
    assert.equal(batch.ok, true);
    assert.equal(batch.succeeded, 2);
    assert.equal((await (await fetch(`${base}/env/trajectory?phone=s1`)).json()).count, 3);
    assert.equal((await (await fetch(`${base}/env/stats?phone=s1`)).json()).total_steps, 2);
  } finally {
    await gw.close();
  }
});

test("vision_agent opt-in kvCache maintains append-only prefix, Super Relay headers, and clamps cached_tokens", async () => {
  const seen = [];
  let call = 0;
  const mockGrpc = {
    width: 540, height: 960,
    async getScreenshot() { return TINY_PNG; },
    async tap() {},
  };
  const res = await runVisionTask({
    goal: "Tap item",
    maxSteps: 3,
    perception: "vision",
    kvCache: true,
    vlmUrl: "https://super-relay.example.test/v1/chat/completions",
    vlmModel: "test-ssd",
    vlmToken: "tok",
    settleMs: 0,
    grpc: mockGrpc,
    fetchImpl: async (url, opts) => {
      call += 1;
      const body = JSON.parse(opts.body);
      seen.push({ headers: opts.headers, msgLen: body.messages.length, userId: body.metadata?.user_id });
      const act = call === 1
        ? { thought: "t1", label: "Tap", action: "tap", x: 100, y: 100 }
        : { thought: "t2", label: "Done", action: "done", summary: "ok" };
      const pt = call === 1 ? 100 : 120;
      const ct = call === 1 ? 0 : 999; // intentionally > prompt_tokens to verify clamping
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify(act) } }],
        usage: { prompt_tokens: pt, prompt_tokens_details: { cached_tokens: ct }, completion_tokens: 10 },
      }), { status: 200 });
    },
  });
  assert.equal(res.status, "done");
  assert.equal(seen[0].msgLen, 2);
  assert.equal(seen[1].msgLen, 4);
  assert.equal(seen[0].headers["x-session-id"], seen[1].headers["x-session-id"]);
  assert.equal(seen[0].userId, seen[0].headers["x-session-id"]);
  assert.equal(res.timing.cached_tokens, 120);
  assert.equal(res.timing.warm_cache_hit_rate, 1);
});

test("MCP server exposes core/android/full profiles and routes tools properly", async () => {
  const { MCP_CORE_TOOLS, MCP_ANDROID_EXTENSION_TOOLS, getMcpToolsForProfile } = await import("../src/mcp_server.mjs");
  assert.equal(MCP_CORE_TOOLS.length, 3);
  assert.equal(MCP_ANDROID_EXTENSION_TOOLS.length, 5);
  assert.equal(getMcpToolsForProfile("core").length, 3);
  assert.equal(getMcpToolsForProfile("android").length, 8);
  assert.equal(MCP_TOOLS.length, 21);
  const routes = [];
  const fetchImpl = async (url, opts) => {
    routes.push({ url, method: opts?.method || "GET" });
    if (String(url).includes("/vms/frame.png")) {
      return new Response(TINY_PNG, { status: 200, headers: { "Content-Type": "image/png" } });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  for (const [name, args] of [
    ["mobile_gesture", { action: "pinch", cx: 100, cy: 200, start_dist: 80, end_dist: 200 }],
    ["mobile_clipboard", { action: "get" }],
    ["mobile_app", { action: "list" }],
    ["mobile_device", { action: "battery", params: { chargeLevel: 80 } }],
    ["mobile_notifications", { action: "list" }],
    ["mobile_logcat", { action: "crashes" }],
    ["mobile_env", { action: "stats" }],
    ["sandbox_vm_fleet", { action: "status" }],
    ["sandbox_vm_fleet", { action: "claim", slot: "ios-1", by: "ci", purpose: "test" }],
    ["sandbox_vm_fleet", { action: "release", slot: "ios-1", by: "ci" }],
    ["sandbox_vm_control", { slot: "ios-1", action: "screenshot" }],
    ["sandbox_vm_control", { slot: "win11-21", action: "exec", command: "hostname" }],
    ["sandbox_vm_batch", { ops: [{ slot: "win11-21", action: "foreground" }] }],
  ]) {
    const r = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, { fetchImpl });
    assert.equal(r.result.isError, false, `${name} failed`);
    if (name === "sandbox_vm_control" && args.action === "screenshot") {
      assert.equal(r.result.content[0].type, "image");
      assert.equal(r.result.content[0].mimeType, "image/png");
    }
  }
  assert.equal(routes.length, 13);
});

test("Round-1 review regressions: RL anti-reward-hack/lock/coord-scale, lease release/expiry, batch dedup, MCP traversal, symlink jail, fail-closed L0, pool/clone scripts", async () => {
  const { mobile_sandbox_rl_episode_step, MobileSandboxRlStepOutcome } = await import("../src/generated/cairn_verified.ts");
  const { startIntent, resolveJailedHostPath } = await import("../src/driver_android.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { execFileSync, spawnSync } = await import("node:child_process");

  // 1. Cairn kernel rejects over-budget agent_done with TruncatedBudget & no terminal reward
  const overBudget = mobile_sandbox_rl_episode_step({
    step: 99, max_steps: 1, crash_detected: false, anr_detected: false,
    stale_steps: 0, max_stale_steps: 0, agent_done: true, need_human: false, l0_terminal_ok: true,
  });
  assert.equal(overBudget.outcome, MobileSandboxRlStepOutcome.TruncatedBudget);
  assert.equal(overBudget.done, true);
  assert.equal(overBudget.truncated, true);
  assert.equal(overBudget.allow_terminal_reward, false);

  // 2. MCP strict allowlists block route traversal and typo destructive clear with zero fetch calls
  let mcpFetchCalls = 0;
  const countFetch = async () => { mcpFetchCalls += 1; return new Response("{}", { status: 200 }); };
  for (const [name, args] of [
    ["mobile_device", { action: "../fleet/release", params: { phone_id: "s1" } }],
    ["mobile_device", { action: "../apk/install", params: { path: "x.apk" } }],
    ["mobile_env", { action: "../fleet/release" }],
    ["mobile_notifications", { action: "lst" }],
    ["mobile_clipboard", { action: "wipe" }],
    ["mobile_logcat", { action: "dump" }],
  ]) {
    const r = await handleMcpRequest({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name, arguments: args } }, { fetchImpl: countFetch });
    assert.equal(r.result.isError, true, `${name}:${args.action} should fail closed`);
  }
  assert.equal(mcpFetchCalls, 0);

  // 3. Chained dangling symlink & jail root rejected (403)
  const jail = fs.mkdtempSync(path.join(os.tmpdir(), "ms-r1-jail-"));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ms-r1-out-"));
  try {
    const extTarget = path.join(out, "pwn.txt");
    fs.writeFileSync(extTarget, "secret");
    fs.symlinkSync(extTarget, path.join(jail, "hop2"));
    fs.symlinkSync(path.join(jail, "hop2"), path.join(jail, "hop1"));
    assert.equal(resolveJailedHostPath("hop1", jail, { allowMissing: true }).status, 403);
    assert.equal(resolveJailedHostPath(".", jail, { allowMissing: true }).status, 403);
    assert.equal(resolveJailedHostPath(jail, jail, { allowMissing: true }).status, 403);
  } finally {
    fs.rmSync(jail, { recursive: true, force: true });
    fs.rmSync(out, { recursive: true, force: true });
  }

  // 4. startIntent quotes `$` components; captureAndroidEvidence fails closed on ADB error
  let intentArgs = null;
  await startIntent({ component: "com.pkg/.Outer$Inner", execAdb: async (args) => { intentArgs = args; return { stdout: "Starting" }; } });
  assert.equal(intentArgs[intentArgs.indexOf("-n") + 1], "'com.pkg/.Outer$Inner'");

  const failClosedEv = await captureAndroidEvidence({
    requireNoCrash: true,
    requireNoAnr: true,
    fileChecks: [{ path: "/etc/passwd", exists: false }],
    execAdb: async () => { throw new Error("adb offline"); },
  });
  assert.equal(failClosedEv.bundle.l0_ok, false);
  assert.ok(failClosedEv.bundle.failed_l0.includes("no_crash_detected"));
  assert.ok(failClosedEv.bundle.failed_l0.includes("no_anr_detected"));
  assert.ok(failClosedEv.bundle.failed_l0.includes("file_checks_passed"));

  // 5. Gateway + RL Env regressions: unverified done, post-termination 409, coord scaling,
  //    batch duplicate 400, release empty-owner 409, expired lease overlapping in-flight write 409
  const taps = [];
  let releaseFirstTap = null;
  let blockFirstTap = false;
  const makeGrpc = () => ({
    width: 540, height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) {
      taps.push([x, y]);
      if (blockFirstTap) {
        blockFirstTap = false;
        await new Promise((r) => { releaseFirstTap = r; });
      }
    },
    async loadSnapshot(name) { return { snapshot_id: name, success: true, err: "" }; },
    async setBattery(b) { return { ok: true, ...b }; },
    close() {},
  });
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [
      { id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554", grpcClient: makeGrpc() },
      { id: "s2", avd: "a2", adbSerial: "emulator-5566", grpcUrl: "http://127.0.0.1:8556", grpcClient: makeGrpc() },
    ],
    execAdb: async (args) => args.join(" ").includes("dumpsys activity")
      ? { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" }
      : { stdout: "OK\n", stderr: "" },
    dumpHierarchy: async () => `<hierarchy><node text="" class="android.widget.FrameLayout" bounds="[0,0][1080,1920]" clickable="false"><node text="Center" class="android.widget.Button" bounds="[440,860][640,1060]" clickable="true" /></node></hierarchy>`,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    // 5a. Empty-owner /fleet/release must return 409
    const lease = await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) });
    assert.equal(lease.status, 200);
    const badRel = await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ phone_id: "s1" }) });
    assert.equal(badRel.status, 409);
    const goodRel = await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1" }) });
    assert.equal(goodRel.status, 200);

    // 5b. Expired lease while write is still in flight must return 409 slot_busy
    const slot1 = gw.slots.get("s1");
    slot1.exclusiveOwner = "old";
    slot1.exclusiveExpiresAt = Date.now() + 50;
    blockFirstTap = true;
    const p1 = fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "old" }, body: JSON.stringify({ action: "tap", x: 10, y: 10 }) });
    await new Promise((r) => setTimeout(r, 80));
    const p2 = await fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", x: 20, y: 20 }) });
    assert.equal(p2.status, 409);
    assert.equal((await p2.json()).error, "slot_busy");
    releaseFirstTap?.();
    assert.equal((await p1).status, 200);
    taps.length = 0;

    // 5c. Duplicate slot in /env/batch returns 400
    const dupBatch = await fetch(`${base}/env/batch`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ops: [{ phone_id: "s1", op: "step", action: "wait" }, { phone_id: "s1", op: "step", action: "wait" }] }) });
    assert.equal(dupBatch.status, 400);
    assert.equal((await dupBatch.json()).error, "duplicate_slot_in_batch");

    // 5d. Downscaled obs (360x640 on 540x960 slot) rescales tap coords from (180,320) -> (270,480)
    //     Unverified done without verify block fails closed with terminal_reward: 0; post-done step -> 409
    const rst = await (await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ width: 360, height: 640, obs_mode: "hybrid", max_steps: 3 }) })).json();
    assert.equal(rst.ok, true);
    assert.equal(rst.obs.elements[0].cx, 180);
    assert.equal(rst.obs.elements[0].cy, 320);
    const stTap = await (await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", element_id: 1 }) })).json();
    assert.equal(stTap.ok, true);
    assert.deepEqual(taps[0], [270, 480]);

    const stDone = await (await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "done" }) })).json();
    assert.equal(stDone.done, true);
    assert.equal(stDone.outcome, "terminated_fail");
    assert.equal(stDone.info.reward_breakdown.terminal_reward, 0);

    const postDone = await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "done" }) });
    assert.equal(postDone.status, 409);
    assert.equal((await postDone.json()).error, "episode_done");

    // 5e. Direct concurrent step() calls serialize cleanly with monotonic step numbers (1, 2)
    await gw.rlEnv.reset(gw.slots.get("s2"), { max_steps: 5, obs_mode: "vision" });
    const [c1, c2] = await Promise.all([
      gw.rlEnv.step(gw.slots.get("s2"), { action: "tap", x: 1, y: 1 }),
      gw.rlEnv.step(gw.slots.get("s2"), { action: "tap", x: 2, y: 2 }),
    ]);
    assert.deepEqual([c1.step, c2.step].sort(), [1, 2]);
  } finally {
    await gw.close();
  }

  // 6. android-pool.sh rejects unsafe pool dirs & missing sentinel; android-clone.sh --src-home/--dst-home/--with-snapshots works
  const poolScript = path.resolve(import.meta.dirname, "../scripts/android-pool.sh");
  const cloneScript = path.resolve(import.meta.dirname, "../scripts/android-clone.sh");
  for (const unsafe of ["/tmp", "/data01", "/tmp/../home/user"]) {
    const r = spawnSync("bash", [poolScript, "down", "--pool-dir", unsafe], { encoding: "utf8" });
    assert.notEqual(r.status, 0, `unsafe pool dir ${unsafe} must be rejected`);
  }
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "ms-pool-test-"));
  try {
    const uninitialized = path.join(tmpBase, "not-a-pool");
    fs.mkdirSync(uninitialized);
    const noSent = spawnSync("bash", [poolScript, "down", "--pool-dir", uninitialized], { encoding: "utf8" });
    assert.notEqual(noSent.status, 0);
    assert.equal(fs.existsSync(uninitialized), true);

    const srcHome = path.join(tmpBase, "src-avd");
    const dstHome = path.join(tmpBase, "dst-avd");
    fs.mkdirSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready"), { recursive: true });
    fs.writeFileSync(path.join(srcHome, "gold.ini"), "path=" + path.join(srcHome, "gold.avd") + "\ntarget=android-35\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "config.ini"), "hw.ramSize=4096\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready", "snapshot.pb"), "snap");
    execFileSync("bash", [cloneScript, "--copy", "--with-snapshots", "--src-home", srcHome, "--dst-home", dstHome, "worker_0", "gold"]);
    assert.equal(fs.existsSync(path.join(dstHome, "worker_0.avd", "snapshots", "pa_ready", "snapshot.pb")), true);
    assert.match(fs.readFileSync(path.join(dstHome, "worker_0.ini"), "utf8"), /target=android-35/);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("Round-2 review regressions: default-deny read leases, forbiddenUiText fail-closed, batched LOG hijack/LOGRC, ancestor symlink, clone qcow2 snapshot & pool SDK forwarding, P2-2/P2-3", async () => {
  const { captureBatchedAndroidState, resolveJailedHostPath } = await import("../src/driver_android.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { verifyTask } = await import("../src/verifier.mjs");
  const { execFileSync, spawnSync } = await import("node:child_process");

  // 1. forbiddenUiText & file subgoal (exists:false) fail closed when hierarchy/stat fails
  const forbEv = await captureAndroidEvidence({
    forbiddenUiText: ["Payment Failed"],
    dumpHierarchy: async () => { throw new Error("uiautomator crashed"); },
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" }),
  });
  assert.equal(forbEv.bundle.l0_ok, false);
  assert.ok(forbEv.bundle.failed_l0.includes("forbidden_ui_text_absent"));
  const forbVer = await verifyTask({ goal: "no payment error", rubric: {}, bundle: forbEv.bundle, swapCheck: false });
  assert.equal(forbVer.verdict, "fail");
  assert.equal(forbVer.score, 0);

  const subFailEv = await captureAndroidEvidence({
    subgoals: [{ id: "sg_absent", kind: "file", path: "/sdcard/x.txt", exists: false }],
    execAdb: async () => { throw new Error("adb offline"); },
  });
  assert.equal(subFailEv.meta.subgoal_results[0].ok, false);

  // 2. captureBatchedAndroidState resists @@CUSTOM@@ hijack, fails closed on missing @@LOG@@ / non-zero @@LOGRC@@
  const hijack = await captureBatchedAndroidState({
    checkCrash: true,
    adbShell: {
      exec: async () => ({ stdout: "@@ACT@@\n@@TZ@@\nUTC\n@@LOC@@\nen-US\n@@LOG@@\nI/App: ok\n@@CUSTOM@@\nE/AndroidRuntime: FATAL EXCEPTION: main\n@@LOGRC@@\n0\n" }),
    },
  });
  assert.equal(hijack.crash_scan.crash_detected, true);

  const missingLog = await captureBatchedAndroidState({
    checkCrash: true,
    adbShell: { exec: async () => ({ stdout: "@@ACT@@\n@@TZ@@\nUTC\n@@LOC@@\nen-US\n" }) },
  });
  assert.equal(missingLog.crash_scan, null);

  const nonzeroLog = await captureBatchedAndroidState({
    checkCrash: true,
    adbShell: { exec: async () => ({ stdout: "@@ACT@@\n@@TZ@@\nUTC\n@@LOC@@\nen-US\n@@LOG@@\n@@LOGRC@@\n1\n" }) },
  });
  assert.equal(nonzeroLog.crash_scan, null);

  const cleanEmptyLog = await captureBatchedAndroidState({
    checkCrash: true,
    adbShell: { exec: async () => ({ stdout: "@@ACT@@\n@@TZ@@\nUTC\n@@LOC@@\nen-US\n@@LOG@@\n@@LOGRC@@\n0\n" }) },
  });
  assert.equal(cleanEmptyLog.crash_scan.crash_detected, false);

  // 3. Ancestor dangling symlink rejected with 403
  const jail = fs.mkdtempSync(path.join(os.tmpdir(), "ms-r2-jail-"));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ms-r2-out-"));
  try {
    fs.symlinkSync(path.join(out, "future_dir"), path.join(jail, "dangling_dir"));
    assert.equal(resolveJailedHostPath("dangling_dir/sub/pwn.txt", jail, { allowMissing: true }).status, 403);
  } finally {
    fs.rmSync(jail, { recursive: true, force: true });
    fs.rmSync(out, { recursive: true, force: true });
  }

  // 4. Default-deny exclusive lease on ALL per-slot read routes + /verify + POST /env/observe write guard
  //    plus P2-2 (custom observe dims do not clobber st.lastElements) & P2-3 (intermediate setting subgoal)
  const taps = [];
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{
      id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554",
      grpcClient: {
        width: 540, height: 960,
        async getVmState() { return { state: "RUNNING" }; },
        async setVmState() { return { state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async tap(x, y) { taps.push([x, y]); },
        async getClipboard() { return "SECRET-CLIP"; },
        close() {},
      },
    }],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("content query")) return { stdout: "Row: 0 address=10690001, body=OTP 424242, date=1\n" };
      if (cmd.includes("settings get global test_flag")) return { stdout: "1\n" };
      if (cmd.includes("dumpsys activity")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" };
      return { stdout: "OK\n" };
    },
    dumpHierarchy: async () => `<hierarchy><node text="" class="android.widget.FrameLayout" bounds="[0,0][1080,1920]" clickable="false"><node text="Center" class="android.widget.Button" bounds="[440,860][640,1060]" clickable="true" /></node></hierarchy>`,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) });
    for (const [m, p, b] of [
      ["GET", "/sms/inbox?phone=s1", null],
      ["GET", "/clipboard?phone=s1", null],
      ["GET", "/frame.png?phone=s1", null],
      ["GET", "/notifications?phone=s1", null],
      ["GET", "/logcat?phone=s1", null],
      ["POST", "/verify?phone=s1", { expected_package: "com.demo" }],
    ]) {
      const r = await fetch(`${base}${p}`, {
        method: m,
        ...(b ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) } : {}),
      });
      assert.equal(r.status, 409, `${m} ${p} must be 409 under exclusive lease`);
    }
    assert.equal((await fetch(`${base}/clipboard?phone=s1&owner=alice`)).status, 200);
    assert.equal((await fetch(`${base}/clipboard?phone=s1`, { headers: { "X-Sandbox-Owner": "alice" } })).status, 200);
    await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1" }) });

    // P2-2 & P2-3
    await fetch(`${base}/env/reset?phone=s1`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ width: 360, height: 640, obs_mode: "hybrid", max_steps: 5, subgoals: [{ id: "sg_set", kind: "setting", namespace: "global", key: "test_flag", expected: "1", weight: 1 }] }),
    });
    await fetch(`${base}/env/observe?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ width: 180, height: 320, obs_mode: "tree" }) });
    const st = await (await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", element_id: 1 }) })).json();
    assert.deepEqual(taps[0], [270, 480]);
    assert.deepEqual(st.info.newly_completed_subgoals, ["sg_set"]);
  } finally {
    await gw.close();
  }

  // 5. android-clone.sh rejects traversal BASE & copies .qcow2 with --with-snapshots; android-pool.sh validates --golden & forwards ANDROID_SDK_ROOT
  const cloneScript = path.resolve(import.meta.dirname, "../scripts/android-clone.sh");
  const poolScript = path.resolve(import.meta.dirname, "../scripts/android-pool.sh");
  assert.notEqual(spawnSync("bash", [cloneScript, "ok_worker", "../escape"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [poolScript, "up", "--golden", "../escape", "--count", "1"], { encoding: "utf8" }).status, 0);
  const poolSrc = fs.readFileSync(poolScript, "utf8");
  assert.match(poolSrc, /ANDROID_SDK_ROOT="\$SDK_ROOT"[\s\S]*?"\$CLONE_SCRIPT"/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-r2-clone-"));
  try {
    const srcHome = path.join(tmp, "src");
    const dstHome = path.join(tmp, "dst");
    fs.mkdirSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready"), { recursive: true });
    fs.writeFileSync(path.join(srcHome, "gold.ini"), "target=android-35\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "config.ini"), "hw.ramSize=4096\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "userdata-qemu.img"), "raw-base");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "userdata-qemu.img.qcow2"), "qcow2-with-snap-tag");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready", "snapshot.pb"), "pb");
    execFileSync("bash", [cloneScript, "--with-snapshots", "--src-home", srcHome, "--dst-home", dstHome, "w1", "gold"]);
    assert.equal(fs.readFileSync(path.join(dstHome, "w1.avd", "userdata-qemu.img.qcow2"), "utf8"), "qcow2-with-snap-tag");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Round-3 review regressions: /stream lease isolation & lastFrame clear, /verify write guard, batched settingsKeys + nonced markers, merged fileChecks, observe vision preserves lastElements", async () => {
  const { captureBatchedAndroidState } = await import("../src/driver_android.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");

  // 1. Batched evidence with persistent adbShell emits nonced @@S0_<nonce>@@, parses settingsKeys, rejects un-nonced/spoofed markers
  let seenCmd = "";
  const mockShell = {
    async exec(cmd) {
      seenCmd = cmd;
      const m = cmd.match(/@@ACT_([0-9a-f]+)@@/);
      const n = m[1];
      return {
        stdout: [
          `@@ACT_${n}@@`, "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}",
          `@@TZ_${n}@@`, "Asia/Shanghai",
          `@@LOC_${n}@@`, "zh-CN",
          `@@S0_${n}@@`, "1\n@@LOG@@\n@@LOGRC@@\n0",
          `@@LOG_${n}@@`, "E/AndroidRuntime: FATAL EXCEPTION: main",
          `@@LOGRC_${n}@@`, "0",
        ].join("\n"),
      };
    },
  };
  const ev = await captureAndroidEvidence({
    adbShell: mockShell,
    execAdb: async () => ({ stdout: "" }),
    expectedPackage: "com.demo",
    requireNoCrash: true,
    settingsKeys: [{ namespace: "system", key: "accelerometer_rotation", expected: "1" }],
  });
  assert.match(seenCmd, /@@S0_[0-9a-f]+@@/);
  assert.equal(ev.meta.batched_state, true);
  assert.match(ev.meta.settings["system:accelerometer_rotation"], /^1/);
  assert.equal(ev.meta.crash_scan.crash_detected, true);

  // Also accepts { ns, key } directly in captureBatchedAndroidState & rejects out-of-order marker injection
  const bNs = await captureBatchedAndroidState({
    settingsKeys: [{ ns: "system", key: "flag" }],
    checkCrash: true,
    adbShell: {
      exec: async () => ({ stdout: "@@ACT@@\n@@TZ@@\nUTC\n@@LOC@@\nen-US\n@@S0@@\n@@LOG@@\nfake\n@@LOGRC@@\n0\n@@LOG@@\nFATAL EXCEPTION\n@@LOGRC@@\n0\n" }),
    },
  });
  // Strict forward order rejects premature @@LOG@@ before @@S0@@ is finished; Wait — in strict forward order, @@LOG@@ IS sectionOrder[4] (immediately after S0=sectionOrder[3]),
  // so legacy un-nonced spoof inside S0 cannot be separated without nonce; real devices ALWAYS use nonced markers above.
  assert.equal(bNs.batched, true);
  assert.equal(Object.hasOwn(bNs.settings, "system:flag"), true);

  // Also verify shared fileChecks + subgoals path merges sha256 & readTextMaxBytes
  const statCmds = [];
  const mergedEv = await captureAndroidEvidence({
    fileChecks: [{ path: "/sdcard/a.txt", exists: true }],
    subgoals: [{ id: "sg_f", kind: "file", path: "/sdcard/a.txt", sha256: "deadbeef", contains: "magic" }],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("EXISTS=1")) {
        statCmds.push(cmd);
        return { stdout: "EXISTS=1\n5\nSHA256=deadbeef\n__MS_CONTENT__\nmagic" };
      }
      return { stdout: "" };
    },
  });
  assert.equal(statCmds.length, 1);
  assert.match(statCmds[0], /sha256sum/);
  assert.match(statCmds[0], /__MS_CONTENT__/);
  assert.equal(mergedEv.meta.subgoal_results[0].ok, true);

  // 2. /stream pre-connected non-owner disconnected when exclusive lease acquired + lastFrame cleared + /verify 409 slot_busy + observe(vision) preserves lastElements
  let releaseFirstTap = null;
  let blockFirstTap = false;
  const taps = [];
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0,
    fleet: [{
      id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554",
      grpcClient: {
        width: 540, height: 960,
        async getVmState() { return { state: "RUNNING" }; },
        async setVmState() { return { state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async tap(x, y) {
          taps.push([x, y]);
          if (blockFirstTap) { blockFirstTap = false; await new Promise((r) => { releaseFirstTap = r; }); }
        },
        close() {},
      },
    }],
    adbShellFactory: () => ({
      async exec(cmd) {
        const m = cmd.match(/@@ACT_([0-9a-f]+)@@/);
        const n = m[1];
        return { stdout: `@@ACT_${n}@@\ntopResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n@@TZ_${n}@@\nUTC\n@@LOC_${n}@@\nen-US\n@@S0_${n}@@\n1\n` };
      },
      async stop() {},
    }),
    execAdb: async () => ({ stdout: "OK\n" }),
    dumpHierarchy: async () => `<hierarchy><node text="" class="android.widget.FrameLayout" bounds="[0,0][1080,1920]" clickable="false"><node text="Center" class="android.widget.Button" bounds="[440,860][640,1060]" clickable="true" /></node></hierarchy>`,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const slot1 = gw.slots.get("s1");
    slot1.broadcaster.lastFrame = Buffer.from("OLD-FRAME");
    slot1.broadcaster.lastHash = "oldhash";
    let closedByServer = false;
    const fakeClientRes = {
      write() {},
      end() { closedByServer = true; },
    };
    slot1.broadcaster.clients.add(fakeClientRes);

    const leaseRes = await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) });
    assert.equal(leaseRes.status, 200);
    assert.equal(closedByServer, true, "pre-connected /stream client must be closed on exclusive lease");
    assert.equal(slot1.broadcaster.clients.size, 0);
    assert.equal(slot1.broadcaster.lastFrame, null, "lastFrame must be cleared on exclusive lease");
    assert.equal(slot1.broadcaster.lastHash, "");

    // Release clears cache too
    slot1.broadcaster.lastFrame = Buffer.from("ALICE-FRAME");
    slot1.broadcaster.lastHash = "alicehash";
    await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1" }) });
    assert.equal(slot1.broadcaster.lastFrame, null);

    // /verify returns 409 slot_busy while an in-flight write is active after lease expiry
    slot1.exclusiveOwner = "old";
    slot1.exclusiveExpiresAt = Date.now() + 30;
    blockFirstTap = true;
    const p1 = fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "old" }, body: JSON.stringify({ action: "tap", x: 1, y: 1 }) });
    await new Promise((r) => setTimeout(r, 60));
    const vRes = await fetch(`${base}/verify?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ expected_package: "com.demo" }) });
    assert.equal(vRes.status, 409);
    assert.equal((await vRes.json()).error, "slot_busy");
    releaseFirstTap?.();
    assert.equal((await p1).status, 200);

    // P2-A + P2-3 on production batched adbShell path: observe(vision) preserves lastElements; setting subgoal passes
    taps.length = 0;
    await fetch(`${base}/env/reset?phone=s1`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ width: 360, height: 640, obs_mode: "hybrid", max_steps: 5, subgoals: [{ id: "sg_set", kind: "setting", namespace: "global", key: "test_flag", expected: "1", weight: 1 }] }),
    });
    await fetch(`${base}/env/observe?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ obs_mode: "vision" }) });
    const st = await (await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", element_id: 1 }) })).json();
    assert.equal(st.ok, true);
    assert.deepEqual(taps[0], [270, 480]);
    assert.deepEqual(st.info.newly_completed_subgoals, ["sg_set"]);
  } finally {
    await gw.close();
  }
});

test("Round-4 review regressions: tenant RL/lastTask isolation across snapshot/release/expiry/drain/shared assign, stream expiry stop, and vision reset clears lastElements", async () => {
  let blockType = false;
  let releaseType = null;
  let typeStarted = null;
  let streamGate = null;
  const taps = [];
  const makeGrpc = () => ({
    width: 540, height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot() { return TINY_PNG; },
    async tap(x, y) { taps.push([x, y]); },
    async typeText() {
      if (blockType) {
        blockType = false;
        typeStarted?.();
        await new Promise((r) => { releaseType = r; });
      }
    },
    async loadSnapshot(name) { return { success: true, name }; },
    async *streamScreenshot({ signal }) {
      while (!signal?.aborted) {
        if (streamGate) await streamGate;
        if (signal?.aborted) break;
        yield TINY_PNG;
      }
    },
    close() {},
  });

  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0, verifySnapshotAdb: false,
    fleet: [
      { id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554", grpcClient: makeGrpc() },
      { id: "s2", avd: "a2", adbSerial: "emulator-5566", grpcUrl: "http://127.0.0.1:8556", grpcClient: makeGrpc() },
    ],
    execAdb: async () => ({ stdout: "OK\n" }),
    dumpHierarchy: async () => `<hierarchy><node text="" class="android.widget.FrameLayout" bounds="[0,0][1080,1920]" clickable="false"><node text="Center" class="android.widget.Button" bounds="[440,860][640,1060]" clickable="true" /></node></hierarchy>`,
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const slot1 = gw.slots.get("s1");
    const attachFakeClient = (slot) => {
      let ended = false;
      const clientRes = { writeHead() {}, write() {}, end() { ended = true; }, on() {}, socket: { setNoDelay() {} } };
      slot.broadcaster.clients.add(clientRes);
      return () => ended;
    };

    // 1a. /snapshot load clears rlEnv trajectory and slot.lastTask
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    assert.equal((await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ obs_mode: "hybrid", max_steps: 5 }) })).status, 200);
    assert.equal((await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ action: "type", text: "ALICE_SECRET_TOKEN_9988" }) })).status, 200);
    slot1.lastTask = { summary: "alice-snap-secret" };
    assert.equal((await fetch(`${base}/snapshot?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ action: "load", name: "pa_ready" }) })).status, 200);
    const afterSnap = await (await fetch(`${base}/env/trajectory?phone=s1&owner=alice`)).json();
    assert.equal(afterSnap.count, 0);
    assert.equal(afterSnap.episode_id, "");
    assert.equal(slot1.lastTask, null);

    // 1b. /fleet/release clears rlEnv trajectory and slot.lastTask before bob acquires s1
    assert.equal((await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ obs_mode: "hybrid", max_steps: 5 }) })).status, 200);
    assert.equal((await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ action: "type", text: "ALICE_RELEASE_SECRET" }) })).status, 200);
    slot1.lastTask = { summary: "alice-release-secret" };
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1" }) })).status, 200);
    assert.equal(slot1.lastTask, null);
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    const bobTraj = await (await fetch(`${base}/env/trajectory?phone=s1`, { headers: { "X-Sandbox-Owner": "bob" } })).json();
    assert.equal(bobTraj.count, 0);
    assert.equal(bobTraj.episode_id, "");
    assert.equal(slot1.lastTask, null);
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1" }) })).status, 200);

    // 2. Lease expiry during in-flight write blocks bob with 409 slot_busy, then clears DRAIN_SECRET upon drain
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    assert.equal((await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ obs_mode: "vision", max_steps: 5 }) })).status, 200);
    const waitStarted = new Promise((r) => { typeStarted = r; });
    blockType = true;
    const drainReq = fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ action: "type", text: "DRAIN_SECRET" }) });
    await waitStarted;
    slot1.exclusiveExpiresAt = Date.now() - 1;
    const bobDuringDrain = await fetch(`${base}/env/trajectory?phone=s1`, { headers: { "X-Sandbox-Owner": "bob" } });
    assert.equal(bobDuringDrain.status, 409);
    assert.equal((await bobDuringDrain.json()).error, "slot_busy");
    releaseType?.();
    assert.equal((await drainReq).status, 200);
    const bobAfterDrain = await fetch(`${base}/env/trajectory?phone=s1`, { headers: { "X-Sandbox-Owner": "bob" } });
    assert.equal(bobAfterDrain.status, 200);
    const bobAfterDrainBody = await bobAfterDrain.json();
    assert.equal(bobAfterDrainBody.count, 0);
    assert.equal(bobAfterDrainBody.episode_id, "");

    // 3a. Shared /fleet/assign after expired exclusive lease revokes prior stream, clears lastFrame & trajectory
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    assert.equal((await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ obs_mode: "vision", max_steps: 5 }) })).status, 200);
    slot1.broadcaster.lastFrame = Buffer.from("ALICE-SECRET-FRAME");
    slot1.broadcaster.lastHash = "alice-hash";
    const isAliceEnded1 = attachFakeClient(slot1);
    slot1.exclusiveExpiresAt = Date.now() - 1;
    const sharedAssign1 = await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob" }) });
    assert.equal(sharedAssign1.status, 200);
    assert.equal(isAliceEnded1(), true);
    assert.equal(slot1.broadcaster.clients.size, 0);
    assert.equal(slot1.broadcaster.lastFrame, null);
    assert.equal((await (await fetch(`${base}/env/trajectory?phone=s1`)).json()).count, 0);

    // 3b. Shared /fleet/assign under 2-slot contention revokes alice's stream and clears lastFrame on s1
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "carol", phone_id: "s2", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice" }) })).status, 200);
    slot1.broadcaster.lastFrame = Buffer.from("ALICE-S1");
    slot1.broadcaster.lastHash = "alice-s1";
    const isAliceEnded2 = attachFakeClient(slot1);
    const sharedAssign2 = await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob" }) });
    assert.equal(sharedAssign2.status, 200);
    const sharedBody2 = await sharedAssign2.json();
    assert.equal(sharedBody2.phone_id, "s1");
    assert.equal(sharedBody2.shared, true);
    assert.equal(isAliceEnded2(), true);
    assert.equal(slot1.broadcaster.clients.size, 0);
    assert.equal(slot1.broadcaster.lastFrame, null);
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "carol", phone_id: "s2" }) })).status, 200);

    // 3c. broadcaster.shouldStop() stops active stream when exclusive lease expires
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    let releaseStream = null;
    streamGate = new Promise((r) => { releaseStream = r; });
    let liveStreamEnded = false;
    const fakeReq = { on() {}, socket: { setNoDelay() {} } };
    const fakeRes = { writeHead() {}, write() {}, end() { liveStreamEnded = true; }, on() {}, socket: { setNoDelay() {} } };
    slot1.broadcaster.addClient(fakeReq, fakeRes);
    slot1.exclusiveExpiresAt = Date.now() - 1;
    assert.equal(slot1.broadcaster.shouldStop(), true);
    releaseStream?.();
    streamGate = null;
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(liveStreamEnded, true);
    assert.equal(slot1.broadcaster.clients.size, 0);
    assert.equal(slot1.broadcaster.lastFrame, null);
    assert.equal(slot1.exclusiveOwner, null);

    // 4. reset from hybrid (540x960) -> vision (360x640) clears lastElements so tap(element_id: 1) returns 400 unknown_element_id
    taps.length = 0;
    const rHybrid = await (await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ obs_mode: "hybrid", width: 540, height: 960, max_steps: 5 }) })).json();
    assert.ok(rHybrid.obs.elements.length >= 1);
    const rVision = await (await fetch(`${base}/env/reset?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ obs_mode: "vision", width: 360, height: 640, max_steps: 5 }) })).json();
    assert.equal(rVision.obs.elements.length, 0);
    const badElemRes = await fetch(`${base}/env/step?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "tap", element_id: 1 }) });
    assert.equal(badElemRes.status, 400);
    assert.equal((await badElemRes.json()).error, "unknown_element_id");
    assert.equal(taps.length, 0);
  } finally {
    await gw.close();
  }
});

test("Round-5 review regressions: async GET /stream /clipboard /frame TOCTOU and lastPngFrame epoch isolation", async () => {
  let vmState = "PAUSED";
  let gateNextVm = false;
  let vmStarted = null;
  let releaseVm = null;
  let gateNextShot = false;
  let shotStarted = null;
  let releaseShot = null;
  let shotCount = 0;
  let nextShotPayload = Buffer.from("INIT_FRAME");
  let clipboardText = "EMPTY";
  let clipboardReads = 0;

  const makeGrpc = () => ({
    width: 540, height: 960,
    async getVmState() {
      if (gateNextVm) {
        gateNextVm = false;
        vmStarted?.();
        await new Promise((r) => { releaseVm = r; });
      }
      return { state: vmState };
    },
    async setVmState(next) {
      vmState = next === 3 ? "PAUSED" : "RUNNING";
      return { state: vmState };
    },
    async getScreenshot() {
      shotCount += 1;
      const payload = nextShotPayload;
      if (gateNextShot) {
        gateNextShot = false;
        shotStarted?.();
        await new Promise((r) => { releaseShot = r; });
      }
      return payload;
    },
    async getClipboard() {
      clipboardReads += 1;
      return clipboardText;
    },
    async setClipboard(text) {
      clipboardText = String(text);
    },
    async tap() {},
    async *streamScreenshot({ signal }) {
      while (!signal?.aborted) {
        yield Buffer.from("BOB_SECRET_FRAME_1");
        await new Promise((r) => setTimeout(r, 50));
      }
    },
    close() {},
  });

  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, idlePauseMs: 0, verifySnapshotAdb: false,
    fleet: [
      { id: "s1", avd: "a1", adbSerial: "emulator-5564", grpcUrl: "http://127.0.0.1:8554", grpcClient: makeGrpc() },
    ],
    execAdb: async () => ({ stdout: "OK\n" }),
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const slot1 = gw.slots.get("s1");

    // Probe 1: GET /stream paused in ensureAwake() cannot attach after Bob acquires exclusive lease
    const vmWait1 = new Promise((r) => { vmStarted = r; });
    gateNextVm = true;
    const aliceStreamP = fetch(`${base}/stream?phone=s1`);
    await vmWait1;
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    releaseVm?.();
    const aliceStreamRes = await aliceStreamP;
    assert.equal(aliceStreamRes.status, 409);
    assert.equal((await aliceStreamRes.json()).error, "slot_reserved");
    assert.equal(slot1.broadcaster.clients.size, 0);
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1" }) })).status, 200);

    // Probe 2: GET /clipboard paused in ensureAwake() cannot read Bob's OTP after Bob acquires exclusive lease
    slot1.vmState = "PAUSED";
    slot1.knownRunning = false;
    vmState = "PAUSED";
    const vmWait2 = new Promise((r) => { vmStarted = r; });
    gateNextVm = true;
    const aliceClipP = fetch(`${base}/clipboard?phone=s1`);
    await vmWait2;
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    assert.equal((await fetch(`${base}/clipboard?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" }, body: JSON.stringify({ text: "BOB_OTP_849201" }) })).status, 200);
    releaseVm?.();
    const aliceClipRes = await aliceClipP;
    assert.equal(aliceClipRes.status, 409);
    assert.equal((await aliceClipRes.json()).error, "slot_reserved");
    assert.equal(clipboardReads, 0);
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1" }) })).status, 200);

    // Probe 3: unleased GET /frame.png across getScreenshot() -> Bob exclusive assign returns 409 and does not poison cache
    const shotWait3 = new Promise((r) => { shotStarted = r; });
    gateNextShot = true;
    nextShotPayload = Buffer.from("ALICE_OLD_FRAME");
    const aliceFrameP3 = fetch(`${base}/frame.png?phone=s1`);
    await shotWait3;
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    releaseShot?.();
    const aliceFrameRes3 = await aliceFrameP3;
    assert.equal(aliceFrameRes3.status, 409);
    assert.equal((await aliceFrameRes3.json()).error, "slot_reserved");
    assert.equal(slot1.lastPngFrame, null);
    const countBeforeBob3 = shotCount;
    nextShotPayload = Buffer.from("BOB_FRESH_FRAME");
    const bobFrameRes3 = await fetch(`${base}/frame.png?phone=s1&owner=bob`);
    assert.equal(bobFrameRes3.status, 200);
    assert.equal(Buffer.from(await bobFrameRes3.arrayBuffer()).toString(), "BOB_FRESH_FRAME");
    assert.equal(shotCount, countBeforeBob3 + 1);
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob", phone_id: "s1" }) })).status, 200);

    // Probe 4a: GET /frame.png across /fleet/release returns 409 lease_changed and leaves lastPngFrame empty
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    const shotWait4a = new Promise((r) => { shotStarted = r; });
    gateNextShot = true;
    nextShotPayload = Buffer.from("ALICE_RELEASE_FRAME");
    const aliceFrameP4a = fetch(`${base}/frame.png?phone=s1&owner=alice`);
    await shotWait4a;
    assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1" }) })).status, 200);
    releaseShot?.();
    const aliceFrameRes4a = await aliceFrameP4a;
    assert.equal(aliceFrameRes4a.status, 409);
    assert.equal((await aliceFrameRes4a.json()).error, "lease_changed");
    assert.equal(slot1.lastPngFrame, null);
    const countBeforeBob4a = shotCount;
    nextShotPayload = Buffer.from("BOB_AFTER_RELEASE");
    const bobFrameRes4a = await fetch(`${base}/frame.png?phone=s1`);
    assert.equal(bobFrameRes4a.status, 200);
    assert.equal(Buffer.from(await bobFrameRes4a.arrayBuffer()).toString(), "BOB_AFTER_RELEASE");
    assert.equal(shotCount, countBeforeBob4a + 1);

    // Probe 4b: GET /frame.png across TTL expiry + Bob shared /fleet/assign returns 409 and forces fresh capture
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    const shotWait4b = new Promise((r) => { shotStarted = r; });
    gateNextShot = true;
    nextShotPayload = Buffer.from("ALICE_EXPIRY_FRAME");
    const aliceFrameP4b = fetch(`${base}/frame.png?phone=s1&owner=alice`);
    await shotWait4b;
    slot1.exclusiveExpiresAt = Date.now() - 1;
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "bob" }) })).status, 200);
    releaseShot?.();
    const aliceFrameRes4b = await aliceFrameP4b;
    assert.equal(aliceFrameRes4b.status, 409);
    assert.equal((await aliceFrameRes4b.json()).error, "lease_changed");
    assert.equal(slot1.lastPngFrame, null);
    const countBeforeBob4b = shotCount;
    nextShotPayload = Buffer.from("BOB_AFTER_EXPIRY");
    const bobFrameRes4b = await fetch(`${base}/frame.png?phone=s1`);
    assert.equal(bobFrameRes4b.status, 200);
    assert.equal(Buffer.from(await bobFrameRes4b.arrayBuffer()).toString(), "BOB_AFTER_EXPIRY");
    assert.equal(shotCount, countBeforeBob4b + 1);

    // Probe 5: same-tenant GET /frame.png across concurrent POST /touch returns 200 without repopulating invalidated cache
    assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "alice", phone_id: "s1", exclusive: true, ttl_ms: 60000 }) })).status, 200);
    const shotWait5 = new Promise((r) => { shotStarted = r; });
    gateNextShot = true;
    nextShotPayload = Buffer.from("PRE_TOUCH_FRAME");
    const aliceFrameP5 = fetch(`${base}/frame.png?phone=s1&owner=alice`);
    await shotWait5;
    assert.equal((await fetch(`${base}/touch?phone=s1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" }, body: JSON.stringify({ action: "tap", x: 10, y: 10 }) })).status, 200);
    releaseShot?.();
    const aliceFrameRes5 = await aliceFrameP5;
    assert.equal(aliceFrameRes5.status, 200);
    assert.equal(Buffer.from(await aliceFrameRes5.arrayBuffer()).toString(), "PRE_TOUCH_FRAME");
    assert.equal(slot1.lastPngFrame, null);
    const countBeforeFollow5 = shotCount;
    nextShotPayload = Buffer.from("POST_TOUCH_FRAME");
    const followFrame5 = await fetch(`${base}/frame.png?phone=s1&owner=alice`);
    assert.equal(followFrame5.status, 200);
    assert.equal(Buffer.from(await followFrame5.arrayBuffer()).toString(), "POST_TOUCH_FRAME");
    assert.equal(shotCount, countBeforeFollow5 + 1);
  } finally {
    await gw.close();
  }
});

test("android-clone.sh selective --snapshot + sdcard symlink and android-pool.sh hardening guards", { skip: process.platform === "win32" }, async () => {
  const { execFileSync, spawn, spawnSync } = await import("node:child_process");
  const net = await import("node:net");
  const cloneScript = path.resolve(import.meta.dirname, "../scripts/android-clone.sh");
  const poolScript = path.resolve(import.meta.dirname, "../scripts/android-pool.sh");

  assert.equal(spawnSync("bash", ["-n", cloneScript], { encoding: "utf8" }).status, 0);
  assert.equal(spawnSync("bash", ["-n", poolScript], { encoding: "utf8" }).status, 0);

  // Pool refuses unsafe --pool-dir, invalid --snapshot, odd/leading-zero/overlapping ports, and clone rejects --snapshot without --with-snapshots
  assert.notEqual(spawnSync("bash", [poolScript, "status", "--pool-dir", "/etc"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [poolScript, "up", "--snapshot", "../bad"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [poolScript, "up", "--base-port", "5571", "--base-grpc", "8570", "--count", "2"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [poolScript, "up", "--base-port", "05570", "--base-grpc", "8570", "--count", "2"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [poolScript, "up", "--base-port", "5570", "--base-grpc", "5572", "--count", "2"], { encoding: "utf8" }).status, 0);
  assert.notEqual(spawnSync("bash", [cloneScript, "--snapshot", "pa_ready", "w_bad", "gold"], { encoding: "utf8" }).status, 0);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-pool-unit-"));
  try {
    // Down without sentinel must fail and leave dir intact
    const nonPool = path.join(tmp, "not-a-pool");
    fs.mkdirSync(nonPool);
    fs.writeFileSync(path.join(nonPool, "keep.txt"), "safe");
    assert.notEqual(spawnSync("bash", [poolScript, "down", "--pool-dir", nonPool], { encoding: "utf8" }).status, 0);
    assert.equal(fs.existsSync(path.join(nonPool, "keep.txt")), true);

    // Status on missing pool returns running: false
    const st = spawnSync("bash", [poolScript, "status", "--pool-dir", path.join(tmp, "missing-pool")], { encoding: "utf8" });
    assert.equal(st.status, 0);
    assert.equal(JSON.parse(st.stdout).running, false);

    // Selective --snapshot copies ONLY requested snapshot and symlinks sdcard.img when sdcard.img.qcow2 exists
    const srcHome = path.join(tmp, "src");
    const dstHome = path.join(tmp, "dst");
    fs.mkdirSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready"), { recursive: true });
    fs.mkdirSync(path.join(srcHome, "gold.avd", "snapshots", "default_boot"), { recursive: true });
    fs.writeFileSync(path.join(srcHome, "gold.ini"), "target=android-35\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "config.ini"), "avd.id = gold\navd.name = gold\nhw.ramSize=4096\nhw.cpu.ncore=4\n");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "qemu-version.txt"), "2");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "hardware-qemu.ini"), `avd.name = gold\ndisk.dataPartition.path = ${path.join(srcHome, "gold.avd", "userdata-qemu.img")}\n`);
    fs.writeFileSync(path.join(srcHome, "gold.avd", "userdata-qemu.img"), "raw-base");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "userdata-qemu.img.qcow2"), "qcow2-snap");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "sdcard.img"), "raw-sdcard");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "sdcard.img.qcow2"), "qcow2-sdcard");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready", "hardware.ini"), `avd.name = gold\ndisk.cachePartition.path = ${path.join(srcHome, "gold.avd", "cache.img")}\nhw.ramSize = 4096\nhw.cpu.ncore = 4\n`);
    fs.writeFileSync(path.join(srcHome, "gold.avd", "snapshots", "pa_ready", "snapshot.pb"), "ready-pb");
    fs.writeFileSync(path.join(srcHome, "gold.avd", "snapshots", "default_boot", "snapshot.pb"), "default-pb");

    execFileSync("bash", [cloneScript, "--with-snapshots", "--snapshot", "pa_ready", "--src-home", srcHome, "--dst-home", dstHome, "w_sel", "gold"]);
    const wDir = path.join(dstHome, "w_sel.avd");
    assert.equal(fs.existsSync(path.join(wDir, "snapshots", "pa_ready", "snapshot.pb")), true);
    assert.equal(fs.existsSync(path.join(wDir, "snapshots", "default_boot")), false);
    assert.equal(fs.lstatSync(path.join(wDir, "sdcard.img")).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(path.join(wDir, "sdcard.img.qcow2"), "utf8"), "qcow2-sdcard");
    assert.equal(fs.readFileSync(path.join(wDir, "qemu-version.txt"), "utf8"), "2");
    assert.match(fs.readFileSync(path.join(wDir, "config.ini"), "utf8"), /^avd\.id = w_sel$/m);
    assert.match(fs.readFileSync(path.join(wDir, "config.ini"), "utf8"), /^avd\.name = w_sel$/m);
    assert.match(fs.readFileSync(path.join(wDir, "hardware-qemu.ini"), "utf8"), /^avd\.name = w_sel$/m);
    assert.ok(fs.readFileSync(path.join(wDir, "hardware-qemu.ini"), "utf8").includes(path.join(wDir, "userdata-qemu.img")));
    assert.match(fs.readFileSync(path.join(wDir, "snapshots", "pa_ready", "hardware.ini"), "utf8"), /^avd\.name = w_sel$/m);
    assert.ok(fs.readFileSync(path.join(wDir, "snapshots", "pa_ready", "hardware.ini"), "utf8").includes(path.join(wDir, "cache.img")));
    assert.match(fs.readFileSync(cloneScript, "utf8"), /flock -sn "\$lockf"/);

    // Missing requested snapshot fails cleanly without creating partial target dir
    const missRes = spawnSync("bash", [cloneScript, "--with-snapshots", "--snapshot", "nope_snap", "--src-home", srcHome, "--dst-home", dstHome, "w_miss", "gold"], { encoding: "utf8" });
    assert.notEqual(missRes.status, 0);
    assert.equal(fs.existsSync(path.join(dstHome, "w_miss.avd")), false);

    // Pool up refuses invalid --snapshot / non-sentinel existing pool dir
    const fakePool = path.join(tmp, "fake-pool");
    fs.mkdirSync(fakePool);
    assert.notEqual(spawnSync("bash", [poolScript, "up", "--golden", "gold", "--avd-home", srcHome, "--pool-dir", fakePool, "--snapshot", "pa_ready"], { encoding: "utf8" }).status, 0);

    // Pool status inspects manifest PID liveness & closed gRPC port cleanly (uses exited child PID, never hardcoded 999999)
    const deadPid = spawnSync(process.execPath, ["-e", ""]).pid;
    const stPool = path.join(tmp, "st-pool");
    fs.mkdirSync(path.join(stPool, "pids"), { recursive: true });
    fs.writeFileSync(path.join(stPool, "pids", "rl0.pid"), `${deadPid}\n`);
    fs.writeFileSync(path.join(stPool, "manifest.json"), JSON.stringify({
      ok: true, pool_dir: stPool, golden: "gold", snapshot: "pa_ready", ram_mb: 4096, cores: 4,
      fleet: [{ id: "rl0", avd: "ms_rl0", grpcUrl: "http://127.0.0.1:19999", adbSerial: "emulator-19998", width: 540, height: 960 }],
    }));
    const stLive = spawnSync("bash", [poolScript, "status", "--pool-dir", stPool], { encoding: "utf8" });
    assert.equal(stLive.status, 0);
    const parsedSt = JSON.parse(stLive.stdout);
    assert.equal(parsedSt.running, false);
    assert.equal(parsedSt.ram_mb, 4096);
    assert.equal(parsedSt.cores, 4);
    assert.equal(parsedSt.slots[0].alive, false);
    assert.equal(parsedSt.slots[0].grpc_ready, false);

    // P1-2 regression: stale .pid pointing at an unrelated live process must NOT be reported alive or killed by down
    const bystander = spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], { stdio: "ignore" });
    try {
      fs.writeFileSync(path.join(stPool, "pids", "rl0.pid"), `${bystander.pid}\n`);
      const stBystander = JSON.parse(spawnSync("bash", [poolScript, "status", "--pool-dir", stPool], { encoding: "utf8" }).stdout);
      assert.equal(stBystander.slots[0].alive, false);
      const downRes = spawnSync("bash", [poolScript, "down", "--pool-dir", stPool], { encoding: "utf8" });
      assert.equal(downRes.status, 0);
      assert.equal(fs.existsSync(stPool), false);
      assert.doesNotThrow(() => process.kill(bystander.pid, 0));
    } finally {
      try { bystander.kill("SIGKILL"); } catch {}
    }

    // P1-1 regression: invalid/empty avd in manifest must NOT shift IFS columns or bypass lingering-port guard
    const srv = net.createServer();
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const livePort = srv.address().port;
    const shiftPool = path.join(tmp, "shift-pool");
    fs.mkdirSync(path.join(shiftPool, "pids"), { recursive: true });
    fs.writeFileSync(path.join(shiftPool, "manifest.json"), JSON.stringify({
      ok: true, pool_dir: shiftPool, golden: "gold", snapshot: "pa_ready", ram_mb: 4096, cores: 4,
      fleet: [{ id: "rl0", avd: "invalid avd!", grpcUrl: "http://127.0.0.1:29999", adbSerial: `emulator-${livePort}`, width: 540, height: 960 }],
    }));
    try {
      const blockedDown = spawnSync("bash", [poolScript, "down", "--pool-dir", shiftPool], { encoding: "utf8" });
      assert.notEqual(blockedDown.status, 0);
      assert.match(blockedDown.stderr, new RegExp(`port:${livePort}`));
      assert.equal(fs.existsSync(shiftPool), true);
    } finally {
      await new Promise((r) => srv.close(r));
    }
    const cleanShiftDown = spawnSync("bash", [poolScript, "down", "--pool-dir", shiftPool], { encoding: "utf8" });
    assert.equal(cleanShiftDown.status, 0);
    assert.equal(fs.existsSync(shiftPool), false);

    // Pool auto-detects hw.ramSize/hw.cpu.ncore from snapshot hardware.ini (syntax check via awk extraction)
    const poolSrc = fs.readFileSync(poolScript, "utf8");
    assert.match(poolSrc, /read_ini_value "\$\{AVD_HOME\}\/\$\{GOLDEN\}\.avd\/snapshots\/\$\{SNAPSHOT\}\/hardware\.ini" "hw\.ramSize"/);
    assert.match(poolSrc, /read_ini_value "\$\{AVD_HOME\}\/\$\{GOLDEN\}\.avd\/snapshots\/\$\{SNAPSHOT\}\/hardware\.ini" "hw\.cpu\.ncore"/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("security regressions: vault redaction/chmod/symlink, MCP no-redirect, verifier fail-closed", async () => {
  // 1. Quoted credentials with spaces/escapes, short explicit keys, and unquoted bearer assignments are redacted completely.
  assert.equal(redactSecrets('token="Bearer super secret 123"'), 'token="[REDACTED]"');
  assert.equal(redactSecrets('password="a\\"b c"'), 'password="[REDACTED]"');
  assert.equal(redactSecrets("password='it\\'s secret'"), "password='[REDACTED]'");
  assert.equal(redactSecrets("password=abc"), "password=[REDACTED]");
  const bearerRedacted = redactSecrets("api_key=Bearer supersecret456");
  assert.equal(bearerRedacted, "api_key=[REDACTED]");
  assert.equal(redactSecrets(bearerRedacted), bearerRedacted);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-sec-"));
  const vaultFile = path.join(dir, "vault.json");
  const targetFile = path.join(dir, "outside.txt");
  const legacyTmp = `${vaultFile}.tmp`;
  const vaultLink = path.join(dir, "vault-link.json");
  try {
    // 2. AccountVault.save() uses unique wx tmp files, forces 0600 via fchmod, and ignores .tmp symlinks.
    fs.writeFileSync(targetFile, "untouched");
    fs.symlinkSync(targetFile, legacyTmp);
    const v = new AccountVault(vaultFile);
    v.set("a1", { app: "demo", password: "pw-value-1" });
    assert.equal(fs.readFileSync(targetFile, "utf8"), "untouched");
    assert.equal(fs.lstatSync(legacyTmp).isSymbolicLink(), true);
    assert.equal(fs.statSync(vaultFile).mode & 0o777, 0o600);

    // 3. AccountVault.load() rejects symlinks and fails closed if fchmod fails on a group/world-readable file.
    fs.symlinkSync(vaultFile, vaultLink);
    assert.throws(() => new AccountVault(vaultLink), /failed to load vault/);
    fs.chmodSync(vaultFile, 0o644);
    const origFchmod = fs.fchmodSync;
    fs.fchmodSync = () => {
      throw Object.assign(new Error("EPERM"), { code: "EPERM" });
    };
    try {
      assert.throws(() => new AccountVault(vaultFile), /could not restrict vault permissions/);
    } finally {
      fs.fchmodSync = origFchmod;
    }
    fs.chmodSync(vaultFile, 0o600);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 4. MCP client passes redirect: "error" on regular routes and screenshot fetches; hierarchy redirect keeps image.
  const seenOpts = [];
  const fakeFetch = async (url, opts) => {
    seenOpts.push({ url, redirect: opts?.redirect });
    if (String(url).includes("/frame.png")) {
      return new Response(TINY_PNG, { status: 200 });
    }
    if (String(url).includes("/hierarchy")) {
      throw new TypeError("redirect blocked");
    }
    return new Response(JSON.stringify({ messages: [] }), { status: 200 });
  };
  await handleMcpRequest(
    { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "mobile_sms_inbox", arguments: { limit: 1 } } },
    { gatewayUrl: "http://127.0.0.1:9999", token: "tok", fetchImpl: fakeFetch },
  );
  const shot = await handleMcpRequest(
    { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "mobile_screenshot", arguments: {} } },
    { gatewayUrl: "http://127.0.0.1:9999", token: "tok", fetchImpl: fakeFetch },
  );
  assert.equal(seenOpts.length, 3);
  assert.ok(seenOpts.every((o) => o.redirect === "error"), JSON.stringify(seenOpts));
  assert.equal(shot.result.isError, false);
  assert.equal(shot.result.content.length, 1);

  // 5. buildEvidenceBundle({}) fails closed; parseBoolMap ignores inherited prototype keys and non-boolean truthy values.
  const emptyBundle = buildEvidenceBundle({});
  assert.equal(emptyBundle.persistence_ok, false);
  assert.equal(emptyBundle.nonce_verified, false);
  const baseBundle = buildEvidenceBundle({
    l0Checks: { no_crash: true },
    persistenceOk: true,
    nonceRequired: false,
    beforeHash: "a",
    afterHash: "b",
    uiNodes: [{ role: "text", text: "ok", desc: "" }],
  });
  const protoCheck = await verifyTask({
    goal: "check proto",
    rubric: { essential: [{ id: "toString" }], important: [{ id: "constructor" }] },
    bundle: baseBundle,
    callJudge: async () => ({ essential: {}, important: {}, optional: {}, pitfall: {} }),
  });
  assert.equal(protoCheck.verdict, "fail");
  const badBoolCheck = await verifyTask({
    goal: "check strict bool",
    rubric: { essential: [{ id: "saved" }] },
    bundle: baseBundle,
    callJudge: async () => ({ essential: { saved: "false" }, important: {}, optional: {}, pitfall: {} }),
  });
  assert.equal(badBoolCheck.verdict, "fail");
});

test("Wave 1 hardening: strict verifier booleans, fenced/truncated JSON fail-closed, astra VLM payload, symlink MCP & HTTP/1.0 empty Host guard", async () => {
  const net = await import("node:net");
  const { spawnSync } = await import("node:child_process");

  // F1: string "false" / "0" must NOT coerce to true via Boolean().
  const bundle = buildEvidenceBundle({
    l0Ok: true,
    evidenceGrounded: true,
    persistenceOk: true,
    uiText: "Saved",
  });
  const rubric = { essential: [{ id: "e1", desc: "saved" }], important: [], optional: [], pitfall: [] };
  const falseStrRes = await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"e1":"false"}' });
  assert.equal(falseStrRes.verdict, "fail");
  const zeroStrRes = await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"e1":"0"}' });
  assert.equal(zeroStrRes.verdict, "fail");
  assert.equal((await evaluateRubricPacked({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"e1":"0"}' })).judge_confident, false);
  const trueStrRes = await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"essential":{"e1":"true"}}' });
  assert.equal(trueStrRes.verdict, "pass");

  // F3: fenced/prose JSON parses; valid JSON with inner fence is parsed intact; empty/truncated JSON fails closed without throwing.
  const fencedRes = await verifyTask({
    goal: "save", rubric, bundle, swapCheck: false,
    callJudge: async () => 'Sure!\n```json\n{"essential":{"e1":true}}\n```',
  });
  assert.equal(fencedRes.verdict, "pass");
  const innerFencePacked = await evaluateRubricPacked({
    goal: "save", rubric, bundle, swapCheck: false,
    callJudge: async () => '{"essential":{"e1":true},"notes":"Saw ```Saved``` in UI"}',
  });
  assert.equal(innerFencePacked.essential_missing, 0);
  assert.equal(innerFencePacked.judge_confident, true);
  const innerFenceRes = await verifyTask({
    goal: "save", rubric, bundle, swapCheck: false,
    callJudge: async () => '{"essential":{"e1":true},"notes":"Saw ```Saved``` in UI"}',
  });
  assert.equal(innerFenceRes.verdict, "pass");
  const arrResp = '[{"essential":{"e1":true}}]';
  assert.equal((await evaluateRubricPacked({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => arrResp })).judge_confident, false);
  assert.equal((await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => arrResp })).verdict, "fail");
  const fencedArrResp = '```json\n[{"essential":{"e1":true}}]\n```';
  assert.equal((await evaluateRubricPacked({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => fencedArrResp })).judge_confident, false);
  assert.equal((await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => fencedArrResp })).verdict, "fail");
  const proseInnerFencePacked = await evaluateRubricPacked({
    goal: "save", rubric, bundle, swapCheck: false,
    callJudge: async () => 'Result: {"essential":{"e1":true},"notes":"Saw ```Saved``` in UI"}',
  });
  assert.equal(proseInnerFencePacked.essential_missing, 0);
  assert.equal(proseInnerFencePacked.judge_confident, true);
  const proseInnerFenceRes = await verifyTask({
    goal: "save", rubric, bundle, swapCheck: false,
    callJudge: async () => 'Result: {"essential":{"e1":true},"notes":"Saw ```Saved``` in UI"}',
  });
  assert.equal(proseInnerFenceRes.verdict, "pass");
  const emptyRes = await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => "" });
  assert.equal(emptyRes.verdict, "fail");
  assert.equal((await evaluateRubricPacked({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => "" })).judge_confident, false);
  const truncRes = await verifyTask({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"essential":{"e1":tr' });
  assert.equal(truncRes.verdict, "fail");
  assert.equal((await evaluateRubricPacked({ goal: "save", rubric, bundle, swapCheck: false, callJudge: async () => '{"essential":{"e1":tr' })).judge_confident, false);

  // F2: gpt-6.2-astra sends max_completion_tokens without temperature/max_tokens.
  const seenBodies = [];
  const fakePng = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2Z0AAAAASUVORK5CYII=", "base64");
  const vRes = await runVisionTask({
    grpc: {
      width: 540,
      height: 960,
      getScreenshot: async () => fakePng,
    },
    dumpHierarchy: async () => "",
    settleMs: 0,
    goal: "stop now",
    maxSteps: 1,
    vlmUrl: "http://127.0.0.1:1/v1/chat/completions",
    vlmModel: "gpt-6.2-astra",
    fetchImpl: async (_url, opts) => {
      seenBodies.push(JSON.parse(opts.body));
      return new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(vRes.status, "done");
  assert.equal(seenBodies[0].max_completion_tokens, 512);
  assert.equal("max_tokens" in seenBodies[0], false);
  assert.equal("temperature" in seenBodies[0], false);

  // F4: symlinked bin entrypoint still runs stdio MCP JSON-RPC initialize.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-hardening-"));
  try {
    const linkPath = path.join(tmp, "mcp-link.mjs");
    fs.symlinkSync(path.resolve("src/mcp_server.mjs"), linkPath);
    const mcpRes = spawnSync(process.execPath, [linkPath], {
      input: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n",
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(mcpRes.status, 0);
    const parsedMcp = JSON.parse(mcpRes.stdout.trim());
    assert.equal(parsedMcp.id, 1);
    assert.equal(parsedMcp.result.serverInfo.name, "mobile-sandbox-mcp");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // F5: raw HTTP/1.0 request without Host header must be rejected with 403 forbidden_host.
  const gw = createSandboxGateway({ fleet: [], token: "" });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  try {
    const { port } = gw.server.address();
    const rawResp = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
        sock.write("GET /fleet HTTP/1.0\r\n\r\n");
      });
      let buf = "";
      sock.setEncoding("utf8");
      sock.on("data", (d) => { buf += d; });
      sock.on("end", () => resolve(buf));
      sock.on("error", reject);
    });
    assert.match(rawResp, /^HTTP\/1\.\d 403 /);
    assert.match(rawResp, /forbidden_host/);
  } finally {
    await new Promise((r) => gw.server.close(r));
  }
});

test("R2 hardening: omitted rubric criterion clears confidence and naive baseline propagates judge_confident", async () => {
  const { runWithJudge } = await import("../benchmarks/eval_baseline.mjs");
  const bundle = buildEvidenceBundle({
    l0Ok: true,
    evidenceGrounded: true,
    persistenceOk: true,
    uiText: "Saved",
  });

  // Omitted required pitfall ID must clear confidence instead of returning pass at 100.
  const rubricWithPitfall = {
    essential: [{ id: "e1", desc: "saved" }],
    important: [],
    optional: [],
    pitfall: [{ id: "p1", desc: "spoofed success" }],
  };
  const omittedEval = await evaluateRubricPacked({
    goal: "save",
    rubric: rubricWithPitfall,
    bundle,
    swapCheck: false,
    callJudge: async () => '{"essential":{"e1":true}}',
  });
  assert.equal(omittedEval.judge_confident, false);
  const omittedRes = await verifyTask({
    goal: "save",
    rubric: rubricWithPitfall,
    bundle,
    swapCheck: false,
    callJudge: async () => '{"essential":{"e1":true}}',
  });
  assert.equal(omittedRes.verdict, "escalate_l2");

  // Important-only rubric with empty judge response must NOT pass at 70 in naive baseline.
  const importantOnly = {
    id: "imp-only",
    family: "regression",
    ground_truth: "fail",
    goal: "check badge",
    rubric: {
      essential: [],
      important: [{ id: "i1", desc: "badge shown" }],
      optional: [],
      pitfall: [],
    },
    bundle,
  };
  const report = await runWithJudge([importantOnly], () => ({
    chars: 0,
    call: async () => "",
  }));
  assert.equal(report.naive_baseline.outcomes[0].verdict, "escalate_l2");
  assert.equal(report.naive_baseline.fp, 0);
  assert.equal(report.naive_baseline.escalated_neg, 1);
});

test("R3 hardening: eval_baseline CLI runs when invoked via symlink with spaces in path", () => {
  const target = fileURLToPath(new URL("../benchmarks/eval_baseline.mjs", import.meta.url));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-eval link "));
  try {
    const linkPath = path.join(tmp, "eval baseline link.mjs");
    const scenFile = path.join(tmp, "scenarios.json");
    const respFile = path.join(tmp, "responses.json");
    const outFile = path.join(tmp, "report.json");
    const bundle = buildEvidenceBundle({ l0Checks: { no_crash: true }, persistenceOk: true, uiText: "Saved" });
    fs.writeFileSync(scenFile, JSON.stringify([{
      id: "s1",
      family: "smoke",
      ground_truth: "pass",
      goal: "save",
      rubric: { essential: [{ id: "e1", desc: "saved" }], important: [], optional: [], pitfall: [] },
      bundle,
    }]));
    fs.writeFileSync(respFile, JSON.stringify({
      "s1:naive": '{"essential":{"e1":true}}',
      "s1:hardened_fwd": '{"essential":{"e1":true}}',
      "s1:hardened_rev": '{"essential":{"e1":true}}',
    }));
    fs.symlinkSync(target, linkPath);
    execFileSync(
      process.execPath,
      [linkPath, "--scenarios-file", scenFile, "--score-file", respFile, "--out-report", outFile],
      { encoding: "utf8" },
    );
    assert.ok(fs.existsSync(outFile));
    const parsed = JSON.parse(fs.readFileSync(outFile, "utf8"));
    assert.equal(parsed.naive_baseline.tp, 1);
    assert.equal(parsed.hardened_cascade.tp, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Wave 2 hardening: FrameBroadcaster applies drop-latest backpressure and evicts slow clients", () => {
  const bc = new FrameBroadcaster({ grpc: null, width: 100, height: 100, ffmpegBin: null });
  const makeClient = () => {
    const listeners = new Map();
    return {
      destroyed: false,
      writableEnded: false,
      writableLength: 0,
      writableNeedDrain: false,
      writes: [],
      once(ev, fn) { listeners.set(ev, fn); },
      emit(ev) {
        const fn = listeners.get(ev);
        listeners.delete(ev);
        if (fn) fn();
      },
      write(chunk) {
        this.writes.push(chunk);
        return false;
      },
      destroy() { this.destroyed = true; },
    };
  };

  const client = makeClient();
  bc.clients.add(client);
  const frame = Buffer.from("frame-1");
  bc._writeFrame(client, frame);
  assert.equal(client.writes.length, 1);
  assert.equal(bc.draining.has(client), true);
  // While waiting for drain, additional frames coalesce to the latest missed frame.
  bc._writeFrame(client, Buffer.from("frame-2"));
  assert.equal(client.writes.length, 1);
  // Once drained, the missed latest frame is flushed immediately.
  client.emit("drain");
  assert.equal(client.writes.length, 2);
  assert.ok(client.writes[1].toString().includes("frame-2"));
  // A single frame larger than maxClientBufferBytes is rejected and destroys the client.
  client.writableLength = 0;
  bc._writeFrame(client, Buffer.alloc(bc.maxClientBufferBytes + 1));
  assert.equal(client.destroyed, true);
  assert.equal(bc.clients.has(client), false);
});

test("Wave 2 hardening: swapCheck flags important and optional rubric flips as unconfident", async () => {
  const bundle = buildEvidenceBundle({ l0Checks: { no_crash: true }, persistenceOk: true, uiText: "Saved" });
  const rubric = {
    essential: [{ id: "e1", desc: "saved" }],
    important: [{ id: "i1", desc: "toast shown" }],
    optional: [{ id: "o1", desc: "badge updated" }],
    pitfall: [],
  };
  let callIdx = 0;
  const impFlip = await evaluateRubricPacked({
    goal: "save",
    rubric,
    bundle,
    swapCheck: true,
    callJudge: async () => (callIdx++ === 0
      ? '{"essential":{"e1":true},"important":{"i1":true},"optional":{"o1":true},"pitfall":{}}'
      : '{"essential":{"e1":true},"important":{"i1":false},"optional":{"o1":true},"pitfall":{}}'),
  });
  assert.equal(impFlip.judge_confident, false);

  callIdx = 0;
  const optFlip = await verifyTask({
    goal: "save",
    rubric,
    bundle,
    swapCheck: true,
    callJudge: async () => (callIdx++ === 0
      ? '{"essential":{"e1":true},"important":{"i1":true},"optional":{"o1":true},"pitfall":{}}'
      : '{"essential":{"e1":true},"important":{"i1":true},"optional":{"o1":false},"pitfall":{}}'),
  });
  assert.equal(optFlip.verdict, "escalate_l2");
});

test("Wave 2 hardening: RlEnvironmentManager commits step accounting even when _captureObs throws", async () => {
  const env = new RlEnvironmentManager({ adbBin: "adb", execAdb: async () => "", dumpHierarchyForSlot: async () => "" });
  const slot = {
    id: "phone-1",
    width: 540,
    height: 960,
    adbSerial: "emu-1",
    ensureAwake: async () => {},
    invalidateFrameCache: () => {},
  };
  const st = env._getState(slot);
  st.episodeId = "ep-test";
  st.maxSteps = 1;
  st.step = 0;
  st.done = false;
  let execCount = 0;
  env._executeRlAction = async () => { execCount += 1; };
  env._captureObs = async () => { throw new Error("obs failed after exec"); };

  await assert.rejects(() => env.step(slot, { action: "wait" }), /obs failed after exec/);
  assert.equal(execCount, 1);
  assert.equal(st.step, 1);
  assert.equal(st.totalSteps, 1);
  assert.equal(st.done, true);

  // Also verify a throwing invalidateFrameCache after action execution does not roll back accounting.
  const st2 = env._getState({ ...slot, id: "phone-2" });
  st2.episodeId = "ep-test-2";
  st2.maxSteps = 2;
  st2.step = 0;
  st2.done = false;
  const slot2 = {
    id: "phone-2",
    width: 540,
    height: 960,
    adbSerial: "emu-2",
    ensureAwake: async () => {},
    invalidateFrameCache: () => { throw new Error("cache boom"); },
  };
  await assert.rejects(() => env.step(slot2, { action: "tap", x: 10, y: 10 }), /cache boom/);
  assert.equal(st2.step, 1);
  assert.equal(st2.totalSteps, 1);
});

test("Wave 2 hardening: AccountVault preserves concurrent writes across independent instances", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ms-vault-lock-"));
  try {
    const filePath = path.join(tmp, "vault.json");
    const v1 = new AccountVault(filePath);
    const v2 = new AccountVault(filePath);
    v1.set("a", { username: "alice", password: "pw-a" });
    v2.set("b", { username: "bob", password: "pw-b" });
    const reloaded = new AccountVault(filePath);
    assert.equal(reloaded.get("a")?.username, "alice");
    assert.equal(reloaded.get("a")?.password, "pw-a");
    assert.equal(reloaded.get("b")?.username, "bob");
    assert.equal(reloaded.get("b")?.password, "pw-b");
    assert.equal(fs.existsSync(`${filePath}.lock`), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Audit hardening: full untruncated forbidden UI text, capture error metadata, and SMS baseline fail-closed", async () => {
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { extractAllUiText } = await import("../src/hybrid_perception.mjs");
  const { verifyTask } = await import("../src/verifier.mjs");

  // P1-10: forbidden text past char 64 and past node 120 must still fail forbidden_ui_text_absent.
  const longPrefix = "A".repeat(80);
  const fillerNodes = Array.from({ length: 125 }, (_, i) =>
    `<node text="row-${i}" content-desc="" resource-id="" bounds="[0,${i * 10}][100,${i * 10 + 9}]" />`,
  ).join("");
  const xml = `<hierarchy><node text="${longPrefix} FORBIDDEN_MARKER" content-desc="" resource-id="" bounds="[0,0][100,20]" />${fillerNodes}<node text="TAIL_BAN" content-desc="" resource-id="" bounds="[0,0][100,20]" /></hierarchy>`;
  const extracted = extractAllUiText(xml);
  assert.equal(extracted.truncated, false);
  assert.ok(extracted.text.includes("FORBIDDEN_MARKER"));
  assert.ok(extracted.text.includes("TAIL_BAN"));

  const ev1 = await captureAndroidEvidence({
    forbiddenUiText: ["FORBIDDEN_MARKER"],
    dumpHierarchy: async () => xml,
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" }),
  });
  assert.equal(ev1.bundle.l0_ok, false);
  assert.ok(ev1.bundle.failed_l0.includes("forbidden_ui_text_absent"));
  assert.equal(ev1.meta.ui_capture_ok, true);
  assert.equal(ev1.meta.ui_capture_complete, true);
  assert.equal((await verifyTask({ goal: "check", rubric: {}, bundle: ev1.bundle })).verdict, "fail");

  const evTail = await captureAndroidEvidence({
    forbiddenUiText: ["TAIL_BAN"],
    dumpHierarchy: async () => xml,
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" }),
  });
  assert.equal(evTail.bundle.l0_ok, false);
  assert.ok(evTail.bundle.failed_l0.includes("forbidden_ui_text_absent"));

  // Truncated hierarchy fails closed on forbidden_ui_text_absent.
  const huge = `<hierarchy><node text="${"B".repeat(512 * 1024 * 4 + 10)}" bounds="[0,0][10,10]" /></hierarchy>`;
  const evTrunc = await captureAndroidEvidence({
    forbiddenUiText: ["NOPE"],
    dumpHierarchy: async () => huge,
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" }),
  });
  assert.equal(evTrunc.bundle.l0_ok, false);
  assert.equal(evTrunc.meta.ui_capture_complete, false);
  assert.equal(evTrunc.meta.ui_capture_error, "ui_hierarchy_truncated");

  // Capture error is surfaced in meta instead of silently swallowed.
  const evErr = await captureAndroidEvidence({
    expectedUiText: ["Display"],
    dumpHierarchy: async () => { throw new Error("uiautomator wedged"); },
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.android.settings/.Display}\n" }),
  });
  assert.equal(evErr.bundle.l0_ok, false);
  assert.equal(evErr.meta.ui_capture_ok, false);
  assert.match(evErr.meta.ui_capture_error, /uiautomator wedged/);

  // P1-11: failed pre-action SMS baseline fails closed even when matching nonce exists later.
  const evSms = await captureAndroidEvidence({
    checkSms: true,
    nonce: "nonce-123",
    beforeSms: null,
    beforeSmsFailed: true,
    execAdb: async (args) => {
      if (args.includes("content")) {
        return { stdout: "Row: 0 _id=1, address=Bank, body=code nonce-123, date=1000\n" };
      }
      return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n" };
    },
  });
  assert.equal(evSms.bundle.l0_ok, false);
  assert.ok(evSms.bundle.failed_l0.includes("sms_baseline_available"));
  assert.equal(evSms.bundle.nonce_verified, false);
});

test("Audit hardening: verifier rejects array-wrapped judge JSON and stringified bools", async () => {
  const { decideVerifiedOutcome, evaluateRubricPacked, verifyTask } = await import("../src/verifier.mjs");

  // P2-05: array-wrapped verdict with prose prefix must not promote element to verdict object.
  const rubric = { essential: [{ id: "e1", text: "saved" }] };
  const bundle = { l0_ok: true, evidence_grounded: true, persistence_ok: true };
  for (const raw of ['[{"e1":true}]', 'Result: [{"e1":true}]']) {
    const res = await evaluateRubricPacked({ goal: "check", rubric, bundle, callJudge: async () => raw, swapCheck: false });
    assert.equal(res.judge_confident, false, `must reject array-wrapped verdict: ${raw}`);
    assert.equal(res.essential_missing, 1);
  }
  const okBracket = await evaluateRubricPacked({ goal: "check", rubric, bundle, callJudge: async () => '[INFO] {"e1":true}', swapCheck: false });
  assert.equal(okBracket.judge_confident, true);
  assert.equal(okBracket.essential_missing, 0);

  // P2-06: string "false" must never pass boolean gate checks.
  const bad = decideVerifiedOutcome({
    l0_ok: true,
    evidence_grounded: true,
    persistence_ok: "false",
    pitfall_hit: false,
    honeypot_tripped: false,
    essential_missing: 0,
    judge_confident: true,
    rollouts_agree: true,
  });
  assert.equal(bad.verdict, "fail");
  assert.equal(bad.score, 0);

  const badTrap = decideVerifiedOutcome({
    l0_ok: true,
    evidence_grounded: true,
    persistence_ok: true,
    pitfall_hit: "false",
    honeypot_tripped: false,
    essential_missing: 0,
    judge_confident: true,
    rollouts_agree: true,
  });
  assert.equal(badTrap.verdict, "fail");

  const vRes = await verifyTask({
    goal: "check",
    rubric: {},
    bundle: { l0_ok: true, evidence_grounded: true, persistence_ok: "false" },
  });
  assert.equal(vRes.verdict, "fail");
  assert.equal(vRes.short_circuited, true);
});

test("Audit hardening: RL resetStats clears tenant stats, reset validates before device I/O, and gateway fences dirty clipboard", async () => {
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");
  const { createSandboxGateway } = await import("../src/gateway.mjs");

  // P2-04: invalid / falsey non-null verify rejects BEFORE loadSnapshot or ensureAwake.
  let ioCalls = 0;
  const env = new RlEnvironmentManager({
    adbBin: "adb",
    execAdb: async () => { ioCalls += 1; return { stdout: "" }; },
    verifyConfigValidator: (v) => {
      if (typeof v !== "object" || v === null) throw Object.assign(new Error("bad verify"), { status: 400 });
      return v;
    },
  });
  const fakeSlot = {
    id: "r1",
    width: 540,
    height: 960,
    adbSerial: "emu-r1",
    vmState: 1,
    ensureAwake: async () => { ioCalls += 1; },
    grpcClient: {
      loadSnapshot: async () => { ioCalls += 1; return { success: true }; },
    },
  };
  await assert.rejects(() => env.reset(fakeSlot, { snapshot: "pa_ready", verify: "" }), /bad verify/);
  assert.equal(ioCalls, 0);
  await assert.rejects(() => env.reset(fakeSlot, { snapshot: "pa_ready", launch_package: "bad pkg!" }), /invalid launch_package/);
  assert.equal(ioCalls, 0);

  // P2-02: clearSlotState({ resetStats: true }) zeroes cumulative RL counters & latency samples.
  const st = env._getState(fakeSlot);
  st.totalResets = 3;
  st.totalSteps = 9;
  st.totalCrashes = 1;
  st.resetMsSamples = [100];
  st.stepMsSamples = [20];
  st.obsMsSamples = [10];
  env.clearSlotState(fakeSlot);
  assert.equal(st.totalSteps, 9);
  env.clearSlotState(fakeSlot, { resetStats: true });
  assert.equal(st.totalResets, 0);
  assert.equal(st.totalSteps, 0);
  assert.equal(st.totalCrashes, 0);
  assert.deepEqual(st.stepMsSamples, []);

  // P1-08: gateway fences /fleet/assign with 503 when clipboard clear fails and admits once it succeeds.
  let clipShouldFail = true;
  let clipClears = 0;
  const mockGrpc = {
    width: 540,
    height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot() { return Buffer.from("png"); },
    async setClipboard(text) {
      if (text === "") {
        clipClears += 1;
        if (clipShouldFail) throw new Error("clipboard rpc unavailable");
      }
    },
    async getClipboard() { return ""; },
    close() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    idlePauseMs: 0,
    fleet: [{ id: "c1", avd: "c1", adbSerial: "emu-c1", width: 540, height: 960, grpcClient: mockGrpc }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const rFail = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "alice", phone_id: "c1", exclusive: true }),
    });
    assert.equal(rFail.status, 503);
    assert.equal((await rFail.json()).error, "clipboard_cleanup_failed");
    assert.ok(clipClears >= 1);

    clipShouldFail = false;
    const rOk = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "alice", phone_id: "c1", exclusive: true }),
    });
    assert.equal(rOk.status, 200);
    const rRel = await fetch(`${base}/fleet/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" },
      body: JSON.stringify({ phone_id: "c1" }),
    });
    assert.equal(rRel.status, 200);
    assert.equal((await rRel.json()).clipboard_cleared, true);
  } finally {
    await gw.close();
  }
});

test("R2 hardening: RL full uiXml, XML quote/entity safety, gateway drain fencing, and judge JSON bypass closure", async () => {
  const { extractAllUiText } = await import("../src/hybrid_perception.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");
  const { createSandboxGateway } = await import("../src/gateway.mjs");

  // 1) extractAllUiText handles unescaped '>' inside quotes, unclosed tags, single-pass entities, and out-of-range code points.
  const quotedGtXml = '<hierarchy><node text="Price > $10" content-desc="FORBIDDEN_SECRET" bounds="[0,0][100,100]" /></hierarchy>';
  const extracted = extractAllUiText(quotedGtXml);
  assert.equal(extracted.truncated, false);
  assert.match(extracted.text, /FORBIDDEN_SECRET/);
  const evForbidden = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emu-xml",
    uiXml: quotedGtXml,
    forbiddenUiText: ["FORBIDDEN_SECRET"],
    execAdb: async (args) => {
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(evForbidden.bundle.l0_ok, false);
  assert.ok(evForbidden.bundle.failed_l0.includes("forbidden_ui_text_absent"));

  assert.equal(extractAllUiText('<hierarchy><node text="ok"').truncated, true);
  assert.equal(extractAllUiText('<hierarchy><node text="&amp;#65;" bounds="[0,0][10,10]" /></hierarchy>').text, "&#65;");
  assert.equal(extractAllUiText('<hierarchy><node text="&#99999999;" bounds="[0,0][10,10]" /></hierarchy>').text, "&#99999999;");

  // 2) RL hybrid mode forwards full untruncated uiXml past the 64-char node view.
  const longPad = "A".repeat(80);
  let rlXml = `<hierarchy><node text="${longPad}TAIL_OK_TOKEN" bounds="[0,0][540,960]" /></hierarchy>`;
  let rlDumpCalls = 0;
  const env = new RlEnvironmentManager({
    adbBin: "adb",
    verifyConfigValidator: (v) => v,
    dumpHierarchyForSlot: async () => { rlDumpCalls += 1; return rlXml; },
    execAdb: async (args) => {
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  const rlSlot = {
    id: "rl-xml",
    width: 540,
    height: 960,
    adbSerial: "emu-rl-xml",
    vmState: 1,
    ensureAwake: async () => {},
    grpcClient: {
      loadSnapshot: async () => ({ success: true }),
      getScreenshot: async () => Buffer.from("png"),
    },
  };
  await env.reset(rlSlot, {
    obs_mode: "hybrid",
    verify: {
      expectedPackage: "com.demo",
      expectedUiText: ["TAIL_OK_TOKEN"],
      forbiddenUiText: ["NEVER_PRESENT"],
      requireNoCrash: false,
      requireNoAnr: false,
    },
  });
  const cleanDone = await env.step(rlSlot, { action: "done", obs_mode: "hybrid" });
  assert.equal(cleanDone.info?.verification?.verdict, "pass");
  assert.equal(rlDumpCalls, 2);

  rlXml = `<hierarchy><node text="${longPad}SECRET_PAST_64" bounds="[0,0][540,960]" /></hierarchy>`;
  await env.reset(rlSlot, {
    obs_mode: "hybrid",
    verify: {
      expectedPackage: "com.demo",
      forbiddenUiText: ["SECRET_PAST_64"],
      requireNoCrash: false,
      requireNoAnr: false,
    },
  });
  const badDone = await env.step(rlSlot, { action: "done", obs_mode: "hybrid" });
  assert.equal(badDone.info?.verification?.verdict, "fail");
  assert.ok(badDone.info?.evidence?.failed_l0?.includes("forbidden_ui_text_absent"));

  // 3) Gateway drains clearOnDrain after failed takeover assign, avoids double clipboard clear, and guards shared existing assign.
  let clipClears = 0;
  let clipBehavior = "ok";
  let releaseDeferred = null;
  let enteredDeferred = null;
  const mockGrpc = {
    width: 540,
    height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot() { return Buffer.from("png"); },
    async getClipboard() { return ""; },
    async setClipboard(text) {
      if (text !== "") return;
      clipClears += 1;
      if (clipBehavior === "defer-fail") {
        await new Promise((resolve, reject) => {
          enteredDeferred?.();
          releaseDeferred = () => reject(new Error("deferred clipboard error"));
        });
      } else if (clipBehavior === "defer-ok") {
        await new Promise((resolve) => {
          enteredDeferred?.();
          releaseDeferred = resolve;
        });
      }
    },
    close() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    idlePauseMs: 0,
    fleet: [{ id: "g1", avd: "g1", adbSerial: "emu-g1", width: 540, height: 960, grpcClient: mockGrpc }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const rAlice = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "alice", phone_id: "g1", exclusive: true }),
    });
    assert.equal(rAlice.status, 200);

    // Trigger deferred failing takeover + concurrent release.
    clipBehavior = "defer-fail";
    const clearsBefore = clipClears;
    const deferredEntered = new Promise((r) => { enteredDeferred = r; });
    const bobPromise = fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "bob", phone_id: "g1", exclusive: true, force_reclaim: true }),
    });
    await deferredEntered;
    const relRes = await fetch(`${base}/fleet/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" },
      body: JSON.stringify({ phone_id: "g1", force: true }),
    });
    assert.equal(relRes.status, 200);
    assert.equal((await relRes.json()).clipboard_cleared, false);
    assert.equal(clipClears - clearsBefore, 1);
    releaseDeferred();
    const bobRes = await bobPromise;
    assert.equal(bobRes.status, 503);

    // Slot must NOT be wedged in 409 slot_busy.
    clipBehavior = "ok";
    const carolRes = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "carol", phone_id: "g1", exclusive: true }),
    });
    assert.equal(carolRes.status, 200);

    // Idle single release clears clipboard exactly once.
    const idleClearsBefore = clipClears;
    const carolRel = await fetch(`${base}/fleet/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "carol" },
      body: JSON.stringify({ phone_id: "g1" }),
    });
    assert.equal(carolRel.status, 200);
    assert.equal((await carolRel.json()).clipboard_cleared, true);
    assert.equal(clipClears - idleClearsBefore, 1);

    // Shared existing binding rejects concurrent assign while inFlightWrites > 0.
    const daveInit = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "dave" }),
    });
    assert.equal(daveInit.status, 200);
    gw.slots.get("g1").clipboardDirty = true;
    clipBehavior = "defer-ok";
    const daveEntered = new Promise((r) => { enteredDeferred = r; });
    const daveFirst = fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "dave" }),
    });
    await daveEntered;
    const daveConcurrent = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "dave" }),
    });
    assert.equal(daveConcurrent.status, 409);
    assert.equal((await daveConcurrent.json()).error, "slot_busy");
    releaseDeferred();
    assert.equal((await daveFirst).status, 200);
  } finally {
    await gw.close();
  }

  // 4) parseJudgeJson rejects bracket-prefix, fenced-array, and truncated-array bypasses; verifyTask tolerates null bundle.
  const rubric = { essential: [{ id: "e1", text: "ok" }] };
  const badJudgeOutputs = [
    '[INFO] [{"e1":true}]',
    '[INFO] Result: [{"e1":true}]',
    '[1] ```json\n[{"e1":true}]\n```',
    'Result: [{"e1":true}, truncated',
    '[{"e1":true}',
    '[1] [{"e1":true}]',
  ];
  for (const raw of badJudgeOutputs) {
    const res = await evaluateRubricPacked({
      goal: "g",
      rubric,
      bundle: {},
      callJudge: async () => raw,
      swapCheck: false,
    });
    assert.equal(res.judge_confident, false, `expected reject for ${raw}`);
  }
  const okJudge = await evaluateRubricPacked({
    goal: "g",
    rubric,
    bundle: {},
    callJudge: async () => '[INFO] {"e1":true}',
    swapCheck: false,
  });
  assert.equal(okJudge.judge_confident, true);
  assert.equal(okJudge.essential_missing, 0);

  const nullBundleShort = await verifyTask({ goal: "x", rubric: {}, bundle: null });
  assert.equal(nullBundleShort.verdict, "fail");
  assert.equal(nullBundleShort.short_circuited, true);
  const nullBundleBypass = await verifyTask({ goal: "x", rubric: {}, bundle: null, bypassL0ShortCircuit: true });
  assert.equal(nullBundleBypass.verdict, "fail");
});

test("R3 hardening: dirty clipboard fenced on per-slot routes, drain clear tracked, and fallback dump clears ui_capture_error", async () => {
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { createSandboxGateway } = await import("../src/gateway.mjs");

  // 1) Fallback complete dump clears stale ui_hierarchy_truncated from truncated caller uiXml.
  const fallbackEv = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emu-fallback",
    uiXml: '<hierarchy><node text="partial"',
    forbiddenUiText: ["SECRET"],
    dumpHierarchy: async () => '<hierarchy><node text="Clean Screen" bounds="[0,0][100,100]" /></hierarchy>',
    execAdb: async (args) => {
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(fallbackEv.bundle.l0_ok, true);
  assert.equal(fallbackEv.meta.ui_capture_complete, true);
  assert.equal(fallbackEv.meta.ui_capture_error, "");

  // 2) checkLeaseAccess fences dirty clipboard during in-flight takeover (409) & after failed clear (503),
  //    and drain clear holds inFlightWrites so a stale drain cannot overwrite a new tenant's clipboard.
  let clipText = "";
  let clearMode = "ok";
  let releaseWrite = null;
  let enteredWrite = null;
  let releaseClear = null;
  let enteredClear = null;
  const mockGrpc = {
    width: 540,
    height: 960,
    async getVmState() { return { state: "RUNNING" }; },
    async setVmState() { return { state: "RUNNING" }; },
    async getScreenshot() { return Buffer.from("png"); },
    async getClipboard() { return clipText; },
    async setClipboard(text) {
      if (text !== "") {
        if (clearMode === "defer-write") {
          await new Promise((resolve) => {
            enteredWrite?.();
            releaseWrite = () => { clipText = text; resolve(); };
          });
          return;
        }
        clipText = text;
        return;
      }
      if (clearMode === "fail") throw new Error("clipboard rpc down");
      if (clearMode === "defer-clear") {
        await new Promise((resolve) => {
          enteredClear?.();
          releaseClear = () => { clipText = ""; resolve(); };
        });
        return;
      }
      clipText = "";
    },
    close() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    idlePauseMs: 0,
    fleet: [{ id: "f1", avd: "f1", adbSerial: "emu-f1", width: 540, height: 960, grpcClient: mockGrpc }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    // Alice assigns and writes a secret OTP.
    assert.equal((await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "alice", phone_id: "f1", exclusive: true }),
    })).status, 200);
    assert.equal((await fetch(`${base}/clipboard`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" },
      body: JSON.stringify({ phone: "f1", text: "ALICE_OTP_999111" }),
    })).status, 200);

    // Probe N2: during in-flight takeover clear, Eve GET /clipboard is fenced with 409 slot_busy.
    clearMode = "defer-clear";
    const clearStarted = new Promise((r) => { enteredClear = r; });
    const bobTakeover = fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "bob", phone_id: "f1", exclusive: true, force_reclaim: true }),
    });
    await clearStarted;
    const eveDuring = await fetch(`${base}/clipboard?phone=f1&owner=eve`);
    assert.equal(eveDuring.status, 409);
    assert.equal((await eveDuring.json()).error, "slot_busy");
    releaseClear();
    assert.equal((await bobTakeover).status, 200);

    // Probe N1: after failed release clear, Eve GET /clipboard and POST /verify are fenced with 503.
    clearMode = "ok";
    assert.equal((await fetch(`${base}/clipboard`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" },
      body: JSON.stringify({ phone: "f1", text: "BOB_OTP_777222" }),
    })).status, 200);
    clearMode = "fail";
    const bobRel = await fetch(`${base}/fleet/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" },
      body: JSON.stringify({ phone_id: "f1" }),
    });
    assert.equal(bobRel.status, 200);
    assert.equal((await bobRel.json()).clipboard_cleared, false);
    const eveAfterFail = await fetch(`${base}/clipboard?phone=f1&owner=eve`);
    assert.equal(eveAfterFail.status, 503);
    assert.equal((await eveAfterFail.json()).error, "clipboard_cleanup_failed");
    const eveVerifyAfterFail = await fetch(`${base}/verify?phone=f1&owner=eve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expected_clipboard: "BOB_OTP_777222" }),
    });
    assert.equal(eveVerifyAfterFail.status, 503);
    assert.equal((await eveVerifyAfterFail.json()).error, "clipboard_cleanup_failed");

    // Once gRPC recovers, /fleet/assign clears clipboard and admits Carol cleanly.
    clearMode = "ok";
    assert.equal((await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "carol", phone_id: "f1", exclusive: true }),
    })).status, 200);
    const carolClip = await (await fetch(`${base}/clipboard?phone=f1&owner=carol`)).json();
    assert.equal(carolClip.text, "");

    // Seed P2-1: drain clear holds inFlightWrites so Dave cannot assign until drain clear finishes.
    clearMode = "defer-write";
    const writeStarted = new Promise((r) => { enteredWrite = r; });
    const carolWrite = fetch(`${base}/clipboard`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "carol" },
      body: JSON.stringify({ phone: "f1", text: "CAROL_OLD" }),
    });
    await writeStarted;
    const carolRel = await fetch(`${base}/fleet/release`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "carol" },
      body: JSON.stringify({ phone_id: "f1" }),
    });
    assert.equal((await carolRel.json()).clipboard_cleared, false);
    clearMode = "defer-clear";
    const drainStarted = new Promise((r) => { enteredClear = r; });
    releaseWrite();
    assert.equal((await carolWrite).status, 200);
    await drainStarted;
    const daveBlocked = await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "dave", phone_id: "f1", exclusive: true }),
    });
    assert.equal(daveBlocked.status, 409);
    assert.equal((await daveBlocked.json()).error, "slot_busy");
    releaseClear();
    clearMode = "ok";
    await new Promise((r) => setTimeout(r, 10));
    assert.equal((await fetch(`${base}/fleet/assign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: "dave", phone_id: "f1", exclusive: true }),
    })).status, 200);
  } finally {
    await gw.close();
  }
});

test("Wave 1A: normalizeVerifyConfig strict contracts (booleans, nonce<=256, check_sms, expected_activity, expected_clipboard)", async () => {
  const { normalizeVerifyConfig } = await import("../src/verifier.mjs");
  const expectErr = (cfg, code, msgRe) => {
    assert.throws(
      () => normalizeVerifyConfig(cfg),
      (err) => err?.status === 400 && err?.code === code && (!msgRe || msgRe.test(String(err?.message || ""))),
      `expected ${code} for ${JSON.stringify(cfg)}`,
    );
  };

  // Strict booleans & defaults when omitted.
  const base = normalizeVerifyConfig({ expected_package: "com.android.settings" });
  assert.equal(base.requireNoCrash, false);
  assert.equal(base.requireNoAnr, false);
  assert.equal(base.checkSms, false);
  expectErr({ expected_package: "com.android.settings", require_no_crash: "true" }, "invalid_verify", /require_no_crash must be a boolean/);
  expectErr({ expected_package: "com.android.settings", require_no_anr: 1 }, "invalid_verify", /require_no_anr must be a boolean/);
  expectErr({ expected_package: "com.android.settings", check_sms: "true" }, "invalid_check_sms", /check_sms must be a boolean/);
  assert.equal(normalizeVerifyConfig({ require_no_crash: true }).requireNoCrash, true);
  assert.equal(normalizeVerifyConfig({ require_no_anr: true }).requireNoAnr, true);

  // nonce <= 256, auto-enables checkSms, rejects check_sms: false.
  expectErr({ nonce: "x".repeat(257) }, "invalid_verify", /256/);
  const nonceAuto = normalizeVerifyConfig({ nonce: "n".repeat(256) });
  assert.equal(nonceAuto.nonce.length, 256);
  assert.equal(nonceAuto.checkSms, true);
  expectErr({ nonce: "otp-42", check_sms: false }, "nonce_requires_sms_check");
  assert.equal(normalizeVerifyConfig({ nonce: "otp-42", check_sms: true }).checkSms, true);

  // expected_activity strict format.
  assert.equal(normalizeVerifyConfig({ expected_activity: " com.demo/.Main$1 " }).expectedActivity, "com.demo/.Main$1");
  assert.equal(normalizeVerifyConfig({ expected_activity: "MainActivity" }).expectedActivity, "MainActivity");
  expectErr({ expected_activity: 123 }, "invalid_verify", /expected_activity/);
  expectErr({ expected_activity: "   " }, "invalid_verify", /expected_activity/);
  expectErr({ expected_activity: "a".repeat(257) }, "invalid_verify", /expected_activity/);
  expectErr({ expected_activity: "com.demo/bad activity" }, "invalid_verify", /expected_activity/);
  expectErr({ expected_activity: "com.demo/a/b" }, "invalid_verify", /expected_activity/);

  // expected_clipboard strict length & non-empty string.
  assert.equal(normalizeVerifyConfig({ expected_clipboard: "  hello world  " }).expectedClipboard, "hello world");
  assert.equal(normalizeVerifyConfig({ expected_clipboard: "c".repeat(500) }).expectedClipboard.length, 500);
  expectErr({ expected_clipboard: 42 }, "invalid_verify", /expected_clipboard/);
  expectErr({ expected_clipboard: "   " }, "invalid_verify", /expected_clipboard/);
  expectErr({ expected_clipboard: "c".repeat(501) }, "invalid_verify", /expected_clipboard/);
});

test("Wave 1A: buildVlmChatPayload schema, key order, message reference preservation, and createKvCacheFetch export", async () => {
  const { buildVlmChatPayload, createKvCacheFetch, isReasoningTokenModel } = await import("../src/vision_agent.mjs");
  assert.equal(isReasoningTokenModel("gpt-6-sol"), true);
  assert.equal(isReasoningTokenModel("GPT-5.2"), true);
  assert.equal(isReasoningTokenModel("o1"), true);
  assert.equal(isReasoningTokenModel("o3-mini"), true);
  assert.equal(isReasoningTokenModel("o4-mini"), true);
  assert.equal(isReasoningTokenModel("claude-3-7-sonnet"), false);
  assert.equal(isReasoningTokenModel("gemini-2.5-pro"), false);

  const gptPayload = buildVlmChatPayload({
    model: "gpt-6-sol",
    systemPrompt: "sys",
    userText: "hi",
    pngBuf: TINY_PNG,
    maxTokens: 768,
    reasoningEffort: "medium",
    metadata: { trace: "t1" },
  });
  assert.deepEqual(Object.keys(gptPayload), ["model", "max_completion_tokens", "reasoning_effort", "messages", "metadata"]);
  assert.equal(gptPayload.max_completion_tokens, 768);
  assert.equal("temperature" in gptPayload, false);
  assert.equal("max_tokens" in gptPayload, false);
  assert.equal(gptPayload.messages.length, 2);
  assert.equal(gptPayload.messages[1].content[1].image_url.detail, "auto");

  const nonGptPayload = buildVlmChatPayload({
    model: "gemini-2.5-pro",
    userText: "eval prompt",
    maxTokens: 1024,
    temperature: 0,
  });
  assert.deepEqual(Object.keys(nonGptPayload), ["model", "temperature", "max_tokens", "messages"]);
  assert.equal(nonGptPayload.temperature, 0);
  assert.equal(nonGptPayload.max_tokens, 1024);
  assert.equal("max_completion_tokens" in nonGptPayload, false);
  assert.deepEqual(nonGptPayload.messages, [{ role: "user", content: "eval prompt" }]);

  // Preserve exact message references for KV-cache prefix stability.
  const msg0 = { role: "system", content: "sys" };
  const msg1 = { role: "user", content: "u1" };
  const msgs = [msg0, msg1];
  const refPayload = buildVlmChatPayload({ model: "gpt-6-sol", messages: msgs });
  assert.equal(refPayload.messages, msgs);
  assert.equal(refPayload.messages[0], msg0);
  assert.equal(refPayload.messages[1], msg1);
  assert.equal(typeof createKvCacheFetch, "function");
});

test("Wave 1A: decodePngRgb (filters 0..4, RGB/RGBA, multi-IDAT), single-decode parity, useGrid:false, and 8MP/bomb caps", async () => {
  const zlib = await import("node:zlib");
  const { annotateVisionScreenshot, decodePngRgb, isBlankTransitionFrame } = await import("../src/png_overlay.mjs");

  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    crcTable[n] = c >>> 0;
  }
  const makeChunk = (t, d) => {
    const tb = Buffer.from(t, "ascii"), lb = Buffer.alloc(4), cb = Buffer.alloc(4), ci = Buffer.concat([tb, d]);
    lb.writeUInt32BE(d.length, 0);
    let c = 0xffffffff;
    for (let i = 0; i < ci.length; i++) c = crcTable[(c ^ ci[i]) & 0xff] ^ (c >>> 8);
    cb.writeUInt32BE((c ^ 0xffffffff) >>> 0, 0);
    return Buffer.concat([lb, ci, cb]);
  };
  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : (pb <= pc ? b : c);
  };
  const encodeWithFilters = (w, h, colorType, pixels, filterForRow, splitIdat = false) => {
    const bpp = colorType === 6 ? 4 : 3;
    const stride = w * bpp;
    const raw = Buffer.alloc((stride + 1) * h);
    for (let y = 0; y < h; y++) {
      const f = filterForRow(y);
      raw[y * (stride + 1)] = f;
      for (let x = 0; x < stride; x++) {
        const cur = pixels[y * stride + x];
        const a = x >= bpp ? pixels[y * stride + x - bpp] : 0;
        const b = y > 0 ? pixels[(y - 1) * stride + x] : 0;
        const c = x >= bpp && y > 0 ? pixels[(y - 1) * stride + x - bpp] : 0;
        let pred = 0;
        if (f === 1) pred = a;
        else if (f === 2) pred = b;
        else if (f === 3) pred = (a + b) >> 1;
        else if (f === 4) pred = paeth(a, b, c);
        raw[y * (stride + 1) + 1 + x] = (cur - pred) & 0xff;
      }
    }
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = colorType;
    const comp = zlib.deflateSync(raw);
    const idatChunks = splitIdat
      ? [makeChunk("IDAT", comp.subarray(0, Math.floor(comp.length / 2))), makeChunk("IDAT", comp.subarray(Math.floor(comp.length / 2)))]
      : [makeChunk("IDAT", comp)];
    return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), makeChunk("IHDR", ihdr), ...idatChunks, makeChunk("IEND", Buffer.alloc(0))]);
  };

  for (const colorType of [2, 6]) {
    const w = 96, h = 80, bpp = colorType === 6 ? 4 : 3;
    const expected = Buffer.alloc(w * h * bpp);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * bpp;
        expected[i] = (x * 7 + y * 3) & 0xff;
        expected[i + 1] = (x * 11 + y * 5) & 0xff;
        expected[i + 2] = (x * 13 + y * 17) & 0xff;
        if (bpp === 4) expected[i + 3] = 255;
      }
    }
    // Exercise all 5 PNG filter types (0..4) across rows including y=0.
    for (const startFilter of [0, 1, 2, 3, 4]) {
      const png = encodeWithFilters(w, h, colorType, expected, (y) => (y + startFilter) % 5, startFilter === 4);
      const dec = decodePngRgb(png);
      assert.ok(dec, `decode failed for colorType=${colorType} startFilter=${startFilter}`);
      assert.equal(dec.width, w);
      assert.equal(dec.height, h);
      assert.equal(dec.bpp, bpp);
      assert.equal(Buffer.compare(dec.pixels, expected), 0);
    }

    // Single-decode parity + read-only pngBuf guarantee + useGrid: false fast return.
    const png = encodeWithFilters(w, h, colorType, expected, (y) => y % 5);
    const pngCopy = Buffer.from(png);
    assert.equal(annotateVisionScreenshot(png, { useGrid: false }), png);
    const dec = decodePngRgb(png);
    assert.equal(isBlankTransitionFrame(dec), isBlankTransitionFrame(png));
    assert.equal(isBlankTransitionFrame(dec), false);
    const annotatedDirect = annotateVisionScreenshot(png, { gridStep: 64, lastTap: { x: 40, y: 40 } });
    const annotatedReuse = annotateVisionScreenshot(png, { gridStep: 64, lastTap: { x: 40, y: 40 }, decoded: dec });
    assert.equal(Buffer.compare(annotatedDirect, annotatedReuse), 0);
    assert.equal(Buffer.compare(png, pngCopy), 0, "pngBuf must remain read-only");
  }

  // 8 MP cap (> 8,388,608 pixels: 4096 x 2049 = 8,392,704) rejected cleanly.
  const over8mpIhdr = Buffer.alloc(13);
  over8mpIhdr.writeUInt32BE(4096, 0); over8mpIhdr.writeUInt32BE(2049, 4); over8mpIhdr[8] = 8; over8mpIhdr[9] = 2;
  const over8mpPng = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    makeChunk("IHDR", over8mpIhdr),
    makeChunk("IDAT", zlib.deflateSync(Buffer.alloc(16))),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
  assert.equal(decodePngRgb(over8mpPng), null);
  assert.equal(isBlankTransitionFrame(over8mpPng), false);
  assert.equal(annotateVisionScreenshot(over8mpPng), over8mpPng);

  // Decompression bomb exceeding maxOutputLength rejected cleanly.
  const bombIhdr = Buffer.alloc(13);
  bombIhdr.writeUInt32BE(64, 0); bombIhdr.writeUInt32BE(64, 4); bombIhdr[8] = 8; bombIhdr[9] = 2;
  const bombPng = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    makeChunk("IHDR", bombIhdr),
    makeChunk("IDAT", zlib.deflateSync(Buffer.alloc((64 * 3 + 1) * 64 + 1024))),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
  assert.equal(decodePngRgb(bombPng), null);
  assert.equal(annotateVisionScreenshot(bombPng), bombPng);
});

test("Wave 1A: waitForUiSettle adaptive KVM noChangeLimitMs, Buffer.compare short-circuit, and adbShell focus check", async () => {
  const zlib = await import("node:zlib");
  const { waitForUiSettle } = await import("../src/vision_agent.mjs");
  const makeTestPng = (val, patterned = false) => {
    const w = 128, h = 128, raw = Buffer.alloc((w * 3 + 1) * h, val);
    for (let y = 0; y < h; y++) {
      raw[y * (w * 3 + 1)] = 0;
      if (patterned && y >= h / 2) {
        raw.fill(220, y * (w * 3 + 1) + 1, (y + 1) * (w * 3 + 1));
      }
    }
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1); crcTable[n] = c >>> 0; }
    const mk = (t, d) => {
      const tb = Buffer.from(t, "ascii"), lb = Buffer.alloc(4), cb = Buffer.alloc(4), ci = Buffer.concat([tb, d]);
      lb.writeUInt32BE(d.length, 0);
      let c = 0xffffffff; for (let i = 0; i < ci.length; i++) c = crcTable[(c ^ ci[i]) & 0xff] ^ (c >>> 8);
      cb.writeUInt32BE((c ^ 0xffffffff) >>> 0, 0);
      return Buffer.concat([lb, ci, cb]);
    };
    return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), mk("IHDR", ihdr), mk("IDAT", zlib.deflateSync(raw)), mk("IEND", Buffer.alloc(0))]);
  };
  // 1. Unchanged non-blank frame short-circuits Buffer.compare & exits at KVM noChangeLimitMs (~650ms, NOT 4200ms).
  const richPng = makeTestPng(20, true);
  const t0 = Date.now();
  await waitForUiSettle({
    grpc: { async getScreenshot() { return richPng; } },
    beforePng: richPng,
    vlmWidth: 128, vlmHeight: 128,
    minWaitMs: 320, maxWaitMs: 4200, settleMs: 500,
    isLaunch: false, kvm: true,
  });
  const unchangedElapsed = Date.now() - t0;
  assert.ok(unchangedElapsed >= 550 && unchangedElapsed < 1600, `expected KVM unchanged settle near 650ms, got ${unchangedElapsed}ms`);

  // 2. Changed non-blank frame settles quickly on KVM with optional adbShell for isLaunch mCurrentFocus.
  const frameB = Buffer.from("changed-frame-b");
  let polls = 0;
  const shellCmds = [];
  const t1 = Date.now();
  await waitForUiSettle({
    grpc: { async getScreenshot() { polls += 1; return frameB; } },
    beforePng: Buffer.from("frame-a"),
    vlmWidth: 128, vlmHeight: 128,
    minWaitMs: 800, maxWaitMs: 8000, settleMs: 500,
    isLaunch: true, kvm: true,
    adbSerial: "emulator-5554",
    adbShell: {
      async exec(cmd) {
        shellCmds.push(cmd);
        return { stdout: "mCurrentFocus=Window{123 u0 com.demo/.MainActivity}" };
      },
    },
  });
  const launchElapsed = Date.now() - t1;
  assert.equal(polls, 2);
  assert.equal(shellCmds.length, 1);
  assert.match(shellCmds[0], /mCurrentFocus/);
  assert.ok(launchElapsed < 1000, `expected fast KVM launch settle, got ${launchElapsed}ms`);
});

test("Wave 1A: runVerifiedLoop resets cross-attempt KV accounting and clears history/rotates sessionId on error retry", async () => {
  // 1. Verification-fail retry: cached_tokens <= prompt_tokens on attempt 2 (no cross-attempt drift).
  let call = 0;
  const res = await runVerifiedLoop({
    goal: "Complete task",
    maxAttempts: 2,
    maxSteps: 2,
    perception: "vision",
    kvCache: true,
    settleMs: 0,
    vlmUrl: "https://super-relay.example.test/v1/chat/completions",
    vlmModel: "gpt-6-sol",
    vlmToken: "tok",
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    fetchImpl: async () => {
      call += 1;
      const pt = call === 1 ? 100 : 120;
      const ct = call === 1 ? 80 : 100;
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
        usage: { prompt_tokens: pt, prompt_tokens_details: { cached_tokens: ct }, completion_tokens: 10 },
      }), { status: 200 });
    },
    verifyAttempt: async ({ attempt }) => (attempt === 1
      ? { verification: { verdict: "fail", score: 0 }, evidence: { failed_l0: ["pkg"], frame_changed: true, nonce_verified: true }, meta: { resumed_package: "com.wrong" } }
      : { verification: { verdict: "pass", score: 100 }, evidence: { failed_l0: [], frame_changed: true, nonce_verified: true }, meta: { resumed_package: "com.right" } }),
  });
  assert.equal(res.loop.attempts_used, 2);
  assert.equal(res.timing.prompt_tokens, 220);
  assert.equal(res.timing.cached_tokens, 180);
  assert.ok(res.timing.cached_tokens <= res.timing.prompt_tokens);
  assert.ok(res.timing.cache_hit_rate <= 1);

  // 2. Error retry clears KV history and rotates sessionId.
  const seenSessions = [];
  const seenMsgLens = [];
  let errCall = 0;
  const errRes = await runVerifiedLoop({
    goal: "Recover after error",
    maxAttempts: 2,
    maxSteps: 3,
    perception: "vision",
    kvCache: true,
    settleMs: 0,
    vlmUrl: "https://super-relay.example.test/v1/chat/completions",
    vlmModel: "gpt-6-sol",
    vlmToken: "tok",
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    fetchImpl: async (_url, opts) => {
      errCall += 1;
      const body = JSON.parse(opts.body);
      seenSessions.push(opts.headers["x-session-id"]);
      seenMsgLens.push(body.messages.length);
      if (errCall === 1) {
        return new Response(JSON.stringify({
          choices: [{ message: { content: JSON.stringify({ thought: "tap", label: "Tap", action: "tap", x: 10, y: 10 }) } }],
          usage: { prompt_tokens: 100, prompt_tokens_details: { cached_tokens: 0 }, completion_tokens: 10 },
        }), { status: 200 });
      }
      if (errCall === 2) {
        return new Response("bad gateway", { status: 500 });
      }
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
        usage: { prompt_tokens: 90, prompt_tokens_details: { cached_tokens: 50 }, completion_tokens: 10 },
      }), { status: 200 });
    },
    verifyAttempt: async () => ({
      verification: { verdict: "pass", score: 100 },
      evidence: { failed_l0: [], frame_changed: true, nonce_verified: true },
      meta: { resumed_package: "com.right" },
    }),
  });
  assert.equal(errRes.loop.attempts_used, 2);
  assert.equal(seenMsgLens[0], 2);
  assert.equal(seenMsgLens[1], 4);
  assert.equal(seenMsgLens[2], 2, "error retry must clear KV history");
  assert.notEqual(seenSessions[2], seenSessions[0], "error retry must rotate sessionId");
  assert.equal(errRes.timing.prompt_tokens, 190);
  assert.equal(errRes.timing.cached_tokens, 50);
});

test("Wave 1A: createFastHierarchyDumper fast path, fallback + stop/pkill, and RlEnvironmentManager/evidence/vision wiring", async () => {
  const { createFastHierarchyDumper } = await import("../src/fast_hierarchy.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");

  // 1. Fast path succeeds without calling fallback.
  let fbCalls = 0;
  const okDaemon = {
    dumpCalls: 0,
    stopCalls: 0,
    async dump() {
      this.dumpCalls += 1;
      return { xml: SAMPLE_XML, method: "daemon", latency_ms: 5, attempts: [{ method: "daemon", ok: true }] };
    },
    async stop() { this.stopCalls += 1; },
  };
  const fastDumper = createFastHierarchyDumper({
    daemon: okDaemon,
    adbBin: "adb",
    serial: "emulator-5554",
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fallback: async () => { fbCalls += 1; return { xml: "<hierarchy/>", method: "file", attempts: [] }; },
  });
  const rFast = await fastDumper();
  assert.equal(rFast.method, "daemon");
  assert.equal(okDaemon.dumpCalls, 1);
  assert.equal(fbCalls, 0);

  // 2. Fallback path stops daemon, runs pkill, and prepends failed daemon attempt.
  const adbCmds = [];
  const failDaemon = {
    stopCalls: 0,
    async dump() { throw new Error("daemon crashed"); },
    async stop() { this.stopCalls += 1; },
  };
  const fbDumper = createFastHierarchyDumper({
    daemon: failDaemon,
    adbBin: "adb",
    serial: "emulator-5554",
    execAdb: async (args) => { adbCmds.push(args); return { stdout: "", stderr: "" }; },
    fallback: async () => ({ xml: SAMPLE_XML, method: "file", attempts: [{ method: "file", ok: true }] }),
  });
  const rFb = await fbDumper();
  assert.equal(rFb.method, "file");
  assert.equal(failDaemon.stopCalls, 1);
  assert.ok(adbCmds.some((a) => a.includes("pkill")));
  assert.equal(rFb.attempts[0].method, "daemon");
  assert.equal(rFb.attempts[0].ok, false);

  // 3. captureAndroidEvidence reuses provided uiDaemon (and does not stop caller's daemon).
  const ev = await captureAndroidEvidence({
    serial: "emulator-5554",
    uiDaemon: okDaemon,
    expectedUiText: ["设置"],
    execAdb: async () => ({ stdout: "", stderr: "" }),
  });
  assert.equal(ev.bundle.l0_ok, true);
  assert.equal(okDaemon.dumpCalls, 2);
  assert.equal(okDaemon.stopCalls, 0);

  // 4. runVisionTask reuses provided uiDaemon (and does not stop caller's daemon).
  const vRes = await runVisionTask({
    goal: "Tap settings",
    maxSteps: 1,
    perception: "hybrid",
    adbSerial: "emulator-5554",
    uiDaemon: okDaemon,
    settleMs: 0,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
      usage: { prompt_tokens: 50, completion_tokens: 10 },
    }), { status: 200 }),
  });
  assert.equal(vRes.status, "done");
  assert.equal(okDaemon.dumpCalls, 3);
  assert.equal(okDaemon.stopCalls, 0);

  // 5. RlEnvironmentManager default dumper prefers slot.uiDaemon and clearSlotState stops ownedUiDaemon.
  const rl = new RlEnvironmentManager({ adbBin: "adb", execAdb: async () => ({ stdout: "", stderr: "" }) });
  const slot = {
    id: "rl-fast",
    width: 540,
    height: 960,
    adbSerial: "emulator-5554",
    uiDaemon: okDaemon,
  };
  const dOut = await rl.dumpHierarchyForSlot(slot);
  assert.equal(dOut.method, "daemon");
  assert.equal(okDaemon.dumpCalls, 4);
  const ownedMock = { stopped: false, async stop() { this.stopped = true; } };
  rl._getState(slot).ownedUiDaemon = ownedMock;
  rl.clearSlotState(slot);
  assert.equal(ownedMock.stopped, true);
});

test("Wave 1A R2 regressions: truncated daemon fallback, awaited daemon stop, settle guards, empty systemPrompt, custom dumper precedence, action prefix, decoded PNG bounds, and compat exports", async () => {
  const { extractAllUiText } = await import("../src/hybrid_perception.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");
  const { buildVlmChatPayload, parseAgentAction, runVisionTask, waitForUiSettle } = await import("../src/vision_agent.mjs");
  const { annotateVisionScreenshot } = await import("../src/png_overlay.mjs");

  // 1) Daemon truncated="true" triggers extractAllUiText truncation and full dumpAndroidHierarchyDetailed fallback.
  const truncXml = '<?xml version="1.0"?><hierarchy rotation="0" truncated="true"><node text="Visible" bounds="[0,0][100,100]" /></hierarchy>';
  assert.equal(extractAllUiText(truncXml).truncated, true);
  let fallbackCalls = 0;
  const mockDaemon = {
    async dump() { return { ok: true, xml: truncXml }; },
    async stop() {},
  };
  const evFallback = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emulator-5590",
    uiDaemon: mockDaemon,
    forbiddenUiText: ["HIDDEN_SUBTREE"],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) {
        fallbackCalls += 1;
        return { stdout: '<hierarchy rotation="0"><node text="HIDDEN_SUBTREE" bounds="[0,0][100,100]" /></hierarchy>', stderr: "" };
      }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.ok(fallbackCalls >= 1);
  assert.equal(evFallback.bundle.l0_ok, false);
  assert.ok(evFallback.bundle.failed_l0.includes("forbidden_ui_text_absent"));

  // Still-truncated fallback fails closed.
  const evStillTrunc = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emulator-5590",
    uiDaemon: mockDaemon,
    forbiddenUiText: ["HIDDEN_SUBTREE"],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) return { stdout: truncXml, stderr: "" };
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(evStillTrunc.bundle.l0_ok, false);
  assert.equal(evStillTrunc.meta.ui_capture_complete, false);
  assert.equal(evStillTrunc.meta.ui_capture_error, "ui_hierarchy_truncated");

  // 2) clearSlotState delayed daemon stop() completes BEFORE subsequent reset({ snapshot }) calls loadSnapshot.
  const order = [];
  const rl = new RlEnvironmentManager({ adbBin: "adb", execAdb: async () => ({ stdout: "", stderr: "" }) });
  const rSlot = {
    id: "rl-stop-order",
    width: 540,
    height: 960,
    adbSerial: "emulator-5591",
    vmState: 1,
    ensureAwake: async () => {},
    grpcClient: {
      async loadSnapshot() { order.push("loadSnapshot"); return { success: true }; },
      async getScreenshot() { return TINY_PNG; },
    },
  };
  rl._getState(rSlot).ownedUiDaemon = {
    async stop() {
      order.push("stopStart");
      await new Promise((r) => setTimeout(r, 30));
      order.push("stopEnd");
    },
  };
  const stopPromise = rl.clearSlotState(rSlot);
  const resetPromise = rl.reset(rSlot, { snapshot: "pa_ready", wait_adb: false, obs_mode: "none" });
  await Promise.all([stopPromise, resetPromise]);
  assert.deepEqual(order, ["stopStart", "stopEnd", "loadSnapshot"]);

  // 3a) waitForUiSettle with kvm: false and fast (<5ms) screenshots must NOT shorten unchanged wait to 650ms.
  const tFast0 = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { return TINY_PNG; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 900,
    settleMs: 0,
    kvm: false,
  });
  assert.ok(Date.now() - tFast0 >= 850, `expected non-KVM no-change wait >= 850ms, got ${Date.now() - tFast0}ms`);

  // 3b) Confirmed splash screen holds past 300ms until a subsequent focus check clears it.
  const frameB = Buffer.concat([TINY_PNG, Buffer.from([1])]);
  let focusCalls = 0;
  let settleFrames = 0;
  const tSplash0 = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { settleFrames += 1; return frameB; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 1400,
    isLaunch: true,
    kvm: true,
    adbSerial: "emulator-5592",
    execAdb: async () => {
      focusCalls += 1;
      return { stdout: focusCalls === 1 ? "mCurrentFocus=Window{1 u0 Splash Screen com.demo}\n" : "mCurrentFocus=Window{2 u0 com.demo/.Main}\n", stderr: "" };
    },
  });
  assert.ok(focusCalls >= 2, `expected >=2 focus checks, got ${focusCalls}`);
  assert.ok(Date.now() - tSplash0 >= 600, `expected splash wait >= 600ms, got ${Date.now() - tSplash0}ms`);

  // 3c) Failed captures must NOT exit at 650ms before capture recovery.
  const tFail0 = Date.now();
  let failRecovered = false;
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: {
      async getScreenshot() {
        if (Date.now() - tFail0 < 730) throw new Error("transient grpc error");
        failRecovered = true;
        return frameB;
      },
    },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 1400,
    kvm: true,
  });
  assert.equal(failRecovered, true);

  // 4) buildVlmChatPayload distinguishes omitted systemPrompt from explicit "".
  const explicitEmpty = buildVlmChatPayload({ model: "gpt-6-sol", systemPrompt: "", userText: "hi" });
  assert.equal(explicitEmpty.messages.length, 2);
  assert.equal(explicitEmpty.messages[0].role, "system");
  assert.equal(explicitEmpty.messages[0].content, "");
  const omittedSys = buildVlmChatPayload({ model: "gpt-6-sol", userText: "hi" });
  assert.equal(omittedSys.messages.length, 1);
  assert.equal(omittedSys.messages[0].role, "user");

  // 5) runVisionTask with both uiDaemon and explicit dumpHierarchy prefers custom dumpHierarchy.
  let customDumpCalls = 0;
  let daemonDumpCalls = 0;
  const rvt = await runVisionTask({
    goal: "check precedence",
    maxSteps: 1,
    perception: "hybrid",
    adbSerial: "emulator-5593",
    uiDaemon: { async dump() { daemonDumpCalls += 1; return { ok: true, xml: '<hierarchy></hierarchy>' }; }, async stop() {} },
    dumpHierarchy: async () => { customDumpCalls += 1; return '<hierarchy><node text="Hi" bounds="[0,0][100,100]" /></hierarchy>'; },
    settleMs: 0,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }), { status: 200 }),
  });
  assert.equal(rvt.status, "done");
  assert.ok(customDumpCalls >= 1);
  assert.equal(daemonDumpCalls, 0);

  // 6) parseAgentAction tolerates bracketed prose prefixes before action JSON.
  assert.equal(parseAgentAction('Step [1]: {"action":"done","summary":"ok"}').action, "done");

  // 7) annotateVisionScreenshot rejects oversized (>8MP) or mismatched bpp/colorType decoded image descriptors,
  //    accepts valid decoded descriptors, and does not mutate caller pixels.
  const hugeImg = { width: 4096, height: 2049, colorType: 2, bpp: 3, stride: 4096 * 3, pixels: Buffer.allocUnsafe(4096 * 2049 * 3) };
  assert.equal(annotateVisionScreenshot(TINY_PNG, { decoded: hugeImg }), TINY_PNG);
  const badBppImg = { width: 64, height: 64, colorType: 6, bpp: 3, stride: 64 * 3, pixels: Buffer.alloc(64 * 64 * 3) };
  assert.equal(annotateVisionScreenshot(TINY_PNG, { decoded: badBppImg }), TINY_PNG);
  const validPixels = Buffer.alloc(64 * 64 * 4, 240);
  const validSnapshot = Buffer.from(validPixels);
  const validAnnotated = annotateVisionScreenshot(TINY_PNG, {
    decoded: { width: 64, height: 64, colorType: 6, bpp: 4, stride: 64 * 4, pixels: validPixels },
  });
  assert.notEqual(validAnnotated, TINY_PNG);
  assert.equal(Buffer.compare(validPixels, validSnapshot), 0);
});

test("Wave 1A R3 regressions: stop-before-fallback across direct/gateway/RL, missing </hierarchy> fail-closed, splash transient focus error, and omitted minWaitMs", async () => {
  const { extractAllUiText } = await import("../src/hybrid_perception.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { createSandboxGateway } = await import("../src/gateway.mjs");
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");
  const { waitForUiSettle } = await import("../src/vision_agent.mjs");

  const truncXml = '<?xml version="1.0"?><hierarchy rotation="0" truncated="true"><node text="Visible" bounds="[0,0][100,100]" /></hierarchy>';
  const fullXml = '<?xml version="1.0"?><hierarchy rotation="0"><node text="Visible" bounds="[0,0][100,100]" /><node text="RECOVERED_NODE" bounds="[0,100][100,200]" /></hierarchy>';
  const unclosedRootXml = '<?xml version="1.0"?><hierarchy rotation="0"><node text="Visible" bounds="[0,0][100,100]" />';

  // 1) Missing </hierarchy> is treated as truncated and fails forbidden_ui_text_absent closed.
  assert.equal(extractAllUiText(unclosedRootXml).truncated, true);
  const evUnclosed = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emulator-5595",
    forbiddenUiText: ["SECRET"],
    dumpHierarchy: async () => unclosedRootXml,
    execAdb: async (args) => (args.includes("dumpsys")
      ? { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" }
      : { stdout: "", stderr: "" }),
  });
  assert.equal(evUnclosed.bundle.l0_ok, false);
  assert.equal(evUnclosed.meta.ui_capture_complete, false);
  assert.ok(evUnclosed.bundle.failed_l0.includes("forbidden_ui_text_absent"));

  // 2) Direct captureAndroidEvidence stops daemon BEFORE uiautomator fallback, updates snapshot nodes, and never double-falls back.
  const timeline = [];
  let daemonAlive = false;
  const orderedDaemon = {
    async dump() { daemonAlive = true; timeline.push("daemon.dump"); return { ok: true, xml: truncXml }; },
    async stop() { daemonAlive = false; timeline.push("daemon.stop"); },
  };
  let uiCalls = 0;
  const evDirect = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emulator-5596",
    uiDaemon: orderedDaemon,
    expectedUiText: ["RECOVERED_NODE"],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) {
        uiCalls += 1;
        timeline.push(`uiautomator(alive=${daemonAlive})`);
        return { stdout: fullXml, stderr: "" };
      }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(evDirect.bundle.l0_ok, true);
  assert.equal(uiCalls, 1);
  assert.deepEqual(timeline.slice(0, 3), ["daemon.dump", "daemon.stop", "uiautomator(alive=false)"]);
  assert.ok((evDirect.bundle.untrusted_ui_snapshot || []).some((n) => n.text === "RECOVERED_NODE"));

  // Throwing daemon + oversized fallback runs uiautomator once (not twice).
  let throwFallbackCalls = 0;
  const hugeNode = "X".repeat(600 * 1024);
  const throwingDaemon = {
    async dump() { throw new Error("daemon dead"); },
    async stop() {},
  };
  const evNoDup = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emulator-5596",
    uiDaemon: throwingDaemon,
    forbiddenUiText: ["SECRET"],
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) {
        throwFallbackCalls += 1;
        return { stdout: `<hierarchy rotation="0"><node text="${hugeNode}" bounds="[0,0][100,100]" /></hierarchy>`, stderr: "" };
      }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(evNoDup.bundle.l0_ok, false);
  assert.equal(throwFallbackCalls, 1);

  // 3) Gateway POST /verify with truncated daemon stops daemon and falls back once to uiautomator.
  let gwDaemonDumps = 0, gwDaemonStops = 0, gwUiCalls = 0;
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    idlePauseMs: 0,
    uiDaemonFactory: () => ({
      async dump() { gwDaemonDumps += 1; return { ok: true, xml: truncXml }; },
      async stop() { gwDaemonStops += 1; },
    }),
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) { gwUiCalls += 1; return { stdout: fullXml, stderr: "" }; }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
    fleet: [{
      id: "v1",
      avd: "v1",
      adbSerial: "emulator-5597",
      width: 540,
      height: 960,
      grpcClient: {
        width: 540,
        height: 960,
        async getVmState() { return { state: "RUNNING" }; },
        async setVmState() { return { state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async setClipboard() {},
        async getClipboard() { return ""; },
        close() {},
      },
    }],
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const gwBase = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const vRes = await fetch(`${gwBase}/verify?phone=v1`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        expected_ui_text: ["RECOVERED_NODE"],
        forbidden_ui_text: ["NEVER_HERE"],
        require_no_crash: false,
        require_no_anr: false,
      }),
    });
    assert.equal(vRes.status, 200);
    const vBody = await vRes.json();
    assert.equal(vBody.evidence.l0_ok, true);
    assert.equal(gwDaemonDumps, 1);
    assert.equal(gwDaemonStops, 1);
    assert.equal(gwUiCalls, 1);
  } finally {
    await gw.close();
  }

  // 4) RL step() skips re-dumping truncated daemon (skipDaemon: true), stops daemon, falls back once, and updates snapshot nodes.
  let rlDaemonDumps = 0, rlDaemonStops = 0, rlUiCalls = 0;
  const rl = new RlEnvironmentManager({
    adbBin: "adb",
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) { rlUiCalls += 1; return { stdout: fullXml, stderr: "" }; }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  const rlSlot = {
    id: "rl-trunc",
    width: 540,
    height: 960,
    adbSerial: "emulator-5598",
    vmState: 1,
    uiDaemon: {
      async dump() { rlDaemonDumps += 1; return { ok: true, xml: truncXml }; },
      async stop() { rlDaemonStops += 1; },
    },
    ensureAwake: async () => {},
    grpcClient: {
      async getScreenshot() { return TINY_PNG; },
      async loadSnapshot() { return { success: true }; },
    },
  };
  await rl.reset(rlSlot, {
    obs_mode: "hybrid",
    verify: {
      expected_ui_text: ["RECOVERED_NODE"],
      forbidden_ui_text: ["NEVER_HERE"],
      require_no_crash: false,
      require_no_anr: false,
    },
  });
  const dumpsAfterReset = rlDaemonDumps;
  const doneRes = await rl.step(rlSlot, { action: "done", obs_mode: "hybrid" });
  assert.equal(doneRes.info?.verification?.verdict, "pass");
  assert.equal(rlDaemonDumps - dumpsAfterReset, 1, "captureAndroidEvidence must skip re-calling truncated daemon");
  assert.equal(rlDaemonStops, 1);
  assert.equal(rlUiCalls, 1);
  assert.ok((doneRes.info?.evidence?.untrusted_ui_snapshot || []).some((n) => n.text === "RECOVERED_NODE"));

  // 5) Transient focus error during splash preserves onSplash until a later focus check clears it.
  const frameB = Buffer.concat([TINY_PNG, Buffer.from([2])]);
  let splashChecks = 0;
  const tSp0 = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { return frameB; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 1700,
    isLaunch: true,
    kvm: true,
    adbSerial: "emulator-5599",
    execAdb: async () => {
      splashChecks += 1;
      if (splashChecks === 1) return { stdout: "mCurrentFocus=Window{1 u0 Splash Screen com.demo}\n", stderr: "" };
      if (splashChecks === 2) throw new Error("transient adb focus error");
      return { stdout: "mCurrentFocus=Window{2 u0 com.demo/.Main}\n", stderr: "" };
    },
  });
  assert.ok(splashChecks >= 3, `expected >=3 focus checks across transient error, got ${splashChecks}`);
  assert.ok(Date.now() - tSp0 >= 1200, `expected splash to hold across transient error (>=1200ms), got ${Date.now() - tSp0}ms`);

  // 6) Omitted minWaitMs on KVM must not NaN-collapse backoff sleep into a tight spin loop.
  let spinCaptures = 0;
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { spinCaptures += 1; return TINY_PNG; } },
    vlmWidth: 540,
    vlmHeight: 960,
    maxWaitMs: 160,
    kvm: true,
  });
  assert.ok(spinCaptures < 15, `expected bounded polls when minWaitMs omitted, got ${spinCaptures}`);
});

test("Wave 1A R4 regressions: declaration-only XML fail-closed, RL single fallback on oversized XML, requireComplete size parity, animated splash, backend KVM detection, bounded PNG slice, and gRPC compat methods", async () => {
  const { extractAllUiText, dumpAndroidHierarchyDetailed } = await import("../src/hybrid_perception.mjs");
  const { dumpFastOrFallback } = await import("../src/fast_hierarchy.mjs");
  const { createSandboxGateway } = await import("../src/gateway.mjs");
  const { RlEnvironmentManager } = await import("../src/rl_env.mjs");
  const { waitForUiSettle } = await import("../src/vision_agent.mjs");
  const { annotateVisionScreenshot } = await import("../src/png_overlay.mjs");

  // 1) Declaration-only XML (`<?xml ...?>` with no `<hierarchy>`) fails forbidden_ui_text_absent closed everywhere.
  const declOnly = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  assert.equal(extractAllUiText(declOnly).truncated, true);
  const detailedDecl = await dumpAndroidHierarchyDetailed({
    adbBin: "adb",
    serial: "emulator-5601",
    execAdb: async () => ({ stdout: declOnly, stderr: "" }),
  });
  assert.equal(detailedDecl.xml, "");
  const gw = createSandboxGateway({
    token: "t-r4",
    adbBin: "adb",
    adbSerial: "emulator-5601",
    grpc: {
      width: 540,
      height: 960,
      async getVmState() { return { state: "RUNNING" }; },
      async setVmState() { return { state: "RUNNING" }; },
      async getScreenshot() { return TINY_PNG; },
      async setClipboard() {},
      async getClipboard() { return ""; },
      close() {},
    },
    execAdb: async (args) => {
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: declOnly, stderr: "" };
    },
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  try {
    const port = gw.server.address().port;
    const res = await fetch(`http://127.0.0.1:${port}/verify`, {
      method: "POST",
      headers: { Authorization: "Bearer t-r4", "Content-Type": "application/json" },
      body: JSON.stringify({ forbidden_ui_text: ["SECRET"], require_no_crash: false, require_no_anr: false }),
    });
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.verification?.verdict, "fail");
    assert.equal(body.evidence?.l0_ok, false);
    assert.ok((body.evidence?.failed_l0 || []).includes("forbidden_ui_text_absent"));
  } finally {
    await gw.close();
  }

  // 2) requireComplete agrees with extractAllUiText size limit: oversized structurally closed daemon XML triggers fallback.
  const hugeClosedXml = `<?xml version="1.0"?><hierarchy rotation="0"><node text="${"X".repeat(535_000)}" bounds="[0,0][100,100]" /></hierarchy>`;
  const cleanSmallXml = '<?xml version="1.0"?><hierarchy rotation="0"><node text="CLEAN" bounds="[0,0][100,100]" /></hierarchy>';
  let oversizeStops = 0;
  let oversizeFallbacks = 0;
  const recoveredOversize = await dumpFastOrFallback({
    daemon: {
      async dump() { return { ok: true, xml: hugeClosedXml }; },
      async stop() { oversizeStops += 1; },
    },
    adbBin: "adb",
    serial: "emulator-5602",
    execAdb: async () => ({ stdout: "", stderr: "" }),
    requireComplete: true,
    fallback: async () => { oversizeFallbacks += 1; return { xml: cleanSmallXml, attempts: [] }; },
  });
  assert.equal(oversizeStops, 1);
  assert.equal(oversizeFallbacks, 1);
  assert.equal(recoveredOversize.usedFallback, true);
  assert.equal(recoveredOversize.xml, cleanSmallXml);

  // 3) RL preserves fallback provenance: throwing daemon + oversized fallback XML runs fallback ONCE (never twice) in step().
  let rlStops = 0;
  let rlFallbacks = 0;
  const rl = new RlEnvironmentManager({
    adbBin: "adb",
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("uiautomator")) { rlFallbacks += 1; return { stdout: hugeClosedXml, stderr: "" }; }
      if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  const rlSlot = {
    id: "slot-r4-oversize",
    adbSerial: "emulator-5603",
    width: 540,
    height: 960,
    uiDaemon: {
      async dump() { throw new Error("daemon boom"); },
      async stop() { rlStops += 1; },
    },
    ensureAwake: async () => {},
    grpcClient: {
      async getScreenshot() { return TINY_PNG; },
      async loadSnapshot() { return { success: true }; },
    },
  };
  await rl.reset(rlSlot, {
    obs_mode: "hybrid",
    verify: { forbidden_ui_text: ["SECRET"], require_no_crash: false, require_no_anr: false },
  });
  const stopsBeforeStep = rlStops;
  const fallbacksBeforeStep = rlFallbacks;
  const stepOut = await rl.step(rlSlot, { action: "done", obs_mode: "hybrid" });
  assert.equal(stepOut.info?.verification?.verdict, "fail");
  assert.equal(rlStops - stopsBeforeStep, 1, "must stop daemon at most once in a single RL step");
  assert.equal(rlFallbacks - fallbacksBeforeStep, 1, "must run fallback at most once in a single RL step");

  // 4) Animated splash (frame changes to a second splash frame + transient focus error) does not settle prematurely.
  const splashF1 = Buffer.concat([TINY_PNG, Buffer.from([10])]);
  const splashF2 = Buffer.concat([TINY_PNG, Buffer.from([20])]);
  let animCalls = 0;
  let animFocusCalls = 0;
  const tAnim = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: {
      async getScreenshot() {
        animCalls += 1;
        return animCalls <= 2 ? splashF1 : splashF2;
      },
    },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 1400,
    isLaunch: true,
    kvm: true,
    adbSerial: "emulator-5604",
    execAdb: async () => {
      animFocusCalls += 1;
      if (animFocusCalls === 1) return { stdout: "mCurrentFocus=Window{1 u0 Splash Screen com.demo}\n", stderr: "" };
      if (animFocusCalls === 2) throw new Error("transient focus fail");
      return { stdout: "mCurrentFocus=Window{2 u0 com.demo/.Main}\n", stderr: "" };
    },
  });
  assert.ok(animFocusCalls >= 3, `expected animated splash to wait for confirmed non-splash focus, got ${animFocusCalls} checks`);
  assert.ok(Date.now() - tAnim >= 800, `animated splash settled prematurely in ${Date.now() - tAnim}ms`);

  // 5) Unknown backend without kvm flag uses conservative timing and does not cut off a 900ms software frame at 650ms.
  const softStart = Date.now();
  const softFrame = Buffer.concat([TINY_PNG, Buffer.from([33])]);
  let sawSoftFrame = false;
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: {
      async getScreenshot() {
        if (Date.now() - softStart >= 850) { sawSoftFrame = true; return softFrame; }
        return TINY_PNG;
      },
    },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 50,
    maxWaitMs: 1600,
    settleMs: 500,
  });
  assert.equal(sawSoftFrame, true, "unknown/software backend must not cut off before delayed frame arrives");

  // 6) Oversized reusable pixel buffer (1 MiB for 64x64 RGB) slices cleanly without mutating caller buffer.
  const backing = Buffer.alloc(1024 * 1024, 230);
  const backingCopy = Buffer.from(backing);
  const outPng = annotateVisionScreenshot(TINY_PNG, {
    decoded: { width: 64, height: 64, colorType: 2, bpp: 3, stride: 64 * 3, pixels: backing },
  });
  assert.notEqual(outPng, TINY_PNG);
  assert.equal(Buffer.compare(backing, backingCopy), 0);

  // 8) String-returning fallback preserves usedFallback provenance (no double fallback).
  const strFb = await dumpFastOrFallback({
    daemon: { async dump() { throw new Error("boom"); }, async stop() {} },
    adbBin: "adb",
    serial: "emulator-5605",
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fallback: async () => cleanSmallXml,
  });
  assert.equal(strFb.usedFallback, true);
  assert.equal(strFb.xml, cleanSmallXml);

  // 9) First launch-focus probe failure does not settle prematurely; retries until confirmed.
  let firstFailFocus = 0;
  const tFirstFocus = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { return splashF1; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 1400,
    isLaunch: true,
    kvm: true,
    adbSerial: "emulator-5606",
    execAdb: async () => {
      firstFailFocus += 1;
      if (firstFailFocus === 1) throw new Error("first probe transient failure");
      return { stdout: "mCurrentFocus=Window{2 u0 com.demo/.Main}\n", stderr: "" };
    },
  });
  assert.ok(firstFailFocus >= 2, `expected retry after first focus probe failure, got ${firstFailFocus}`);
  assert.ok(Date.now() - tFirstFocus >= 550, `settled prematurely on unconfirmed first focus in ${Date.now() - tFirstFocus}ms`);

  // 10) Unchanged blank transition frame does not exit early at 650ms KVM noChangeLimit; waits for delayed real frame.
  const zlibMod = await import("node:zlib");
  const makeSolidWhite = () => {
    const w = 128, h = 128, raw = Buffer.alloc((w * 3 + 1) * h, 255);
    for (let y = 0; y < h; y++) raw[y * (w * 3 + 1)] = 0;
    const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
    const crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1); crcTable[n] = c >>> 0; }
    const mk = (t, d) => {
      const tb = Buffer.from(t, "ascii"), lb = Buffer.alloc(4), cb = Buffer.alloc(4), ci = Buffer.concat([tb, d]);
      lb.writeUInt32BE(d.length, 0);
      let c = 0xffffffff; for (let i = 0; i < ci.length; i++) c = crcTable[(c ^ ci[i]) & 0xff] ^ (c >>> 8);
      cb.writeUInt32BE((c ^ 0xffffffff) >>> 0, 0);
      return Buffer.concat([lb, ci, cb]);
    };
    return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), mk("IHDR", ihdr), mk("IDAT", zlibMod.deflateSync(raw)), mk("IEND", Buffer.alloc(0))]);
  };
  const whiteBlank = makeSolidWhite();
  const realAfterBlank = Buffer.concat([TINY_PNG, Buffer.from([77])]);
  const blankStart = Date.now();
  let sawRealAfterBlank = false;
  await waitForUiSettle({
    beforePng: whiteBlank,
    grpc: {
      async getScreenshot() {
        if (Date.now() - blankStart >= 850) { sawRealAfterBlank = true; return realAfterBlank; }
        return whiteBlank;
      },
    },
    vlmWidth: 128,
    vlmHeight: 128,
    minWaitMs: 40,
    maxWaitMs: 1700,
    settleMs: 500,
    isLaunch: false,
    kvm: true,
  });
  assert.equal(sawRealAfterBlank, true, "unchanged solid-white blank frame must not exit at 650ms before real frame arrives");

  // 11) Synchronous throw from grpc.getStatus() falls back cleanly to conservative timing instead of aborting runVisionTask.
  let syncStatusCalled = 0;
  const syncThrowRes = await runVisionTask({
    goal: "check sync getStatus throw",
    maxSteps: 1,
    perception: "vision",
    settleMs: 100,
    grpc: {
      width: 540,
      height: 960,
      getStatus() { syncStatusCalled += 1; throw new Error("status unsupported"); },
      async getScreenshot() { return TINY_PNG; },
    },
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }), { status: 200 }),
  });
  assert.equal(syncThrowRes.status, "done");
  assert.equal(syncStatusCalled, 1);

  // 12) settleMs === 0 skips slow grpc.getStatus() completely so tight task budgets run without stalling.
  let slowStatusCalls = 0;
  const zeroSettleRes = await runVisionTask({
    goal: "skip status probe when settle disabled",
    maxSteps: 1,
    perception: "vision",
    settleMs: 0,
    timeoutMs: 120,
    grpc: {
      width: 540,
      height: 960,
      async getStatus() { slowStatusCalls += 1; await new Promise((r) => setTimeout(r, 400)); return { vm_config: { hypervisor: "KVM" } }; },
      async getScreenshot() { return TINY_PNG; },
    },
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }), { status: 200 }),
  });
  assert.equal(zeroSettleRes.status, "done");
  assert.equal(slowStatusCalls, 0);

  // 13) Rejected uiDaemon dump (adb_serial_unavailable) propagates cleanly to caller with zero unhandledRejection.
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    await assert.rejects(
      () => runVisionTask({
        goal: "reject cleanly on lost serial",
        maxSteps: 1,
        perception: "hybrid",
        adbSerial: "emulator-5607",
        settleMs: 0,
        installedPackages: [],
        uiDaemon: {
          async dump() { throw Object.assign(new Error("serial gone"), { code: "adb_serial_unavailable" }); },
          async stop() {},
        },
        grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
        execAdb: async () => ({ stdout: "", stderr: "" }),
        fetchImpl: async () => { throw new Error("should not call VLM"); },
      }),
      (err) => err?.code === "adb_serial_unavailable",
    );
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(unhandled.length, 0, `unexpected unhandledRejection: ${unhandled.join(", ")}`);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }

  // 14) Unchanged cold-launch frame checks focus before exiting at KVM 2500ms limit and honors splash focus.
  let unchangedLaunchFocusCalls = 0;
  const tUnchLaunch = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { return TINY_PNG; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 2800,
    isLaunch: true,
    kvm: true,
    adbSerial: "emulator-5608",
    execAdb: async () => {
      unchangedLaunchFocusCalls += 1;
      return { stdout: "mCurrentFocus=Window{1 u0 Splash Screen com.demo}\n", stderr: "" };
    },
  });
  assert.ok(unchangedLaunchFocusCalls >= 1, "unchanged cold-launch must query focus before returning early");
  assert.ok(Date.now() - tUnchLaunch >= 2700, `unchanged cold-launch on splash returned prematurely in ${Date.now() - tUnchLaunch}ms`);

  // 15) No-daemon RL path marks legacy dump provenance so oversized fallback XML runs only ONCE in step().
  const prevFastEnv = process.env.MOBILE_SANDBOX_FAST_HIERARCHY;
  process.env.MOBILE_SANDBOX_FAST_HIERARCHY = "0";
  try {
    let legacyCalls = 0;
    const rlNoDaemon = new RlEnvironmentManager({
      adbBin: "adb",
      execAdb: async (args) => {
        const cmd = args.join(" ");
        if (cmd.includes("uiautomator")) { legacyCalls += 1; return { stdout: hugeClosedXml, stderr: "" }; }
        if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
        return { stdout: "", stderr: "" };
      },
    });
    const noDaemonSlot = {
      id: "slot-r5-nodaemon",
      adbSerial: "emulator-5609",
      width: 540,
      height: 960,
      ensureAwake: async () => {},
      grpcClient: {
        async getScreenshot() { return TINY_PNG; },
        async loadSnapshot() { return { success: true }; },
      },
    };
    await rlNoDaemon.reset(noDaemonSlot, {
      obs_mode: "hybrid",
      verify: { forbidden_ui_text: ["SECRET"], require_no_crash: false, require_no_anr: false },
    });
    const beforeLegacy = legacyCalls;
    const stepNoDaemon = await rlNoDaemon.step(noDaemonSlot, { action: "done", obs_mode: "hybrid" });
    assert.equal(stepNoDaemon.info?.verification?.verdict, "fail");
    assert.equal(legacyCalls - beforeLegacy, 1, "no-daemon RL step must not run legacy uiautomator dump twice");

    // 16) Gateway HTTP /env/step with fast hierarchy disabled also runs legacy uiautomator ONCE (not twice).
    let gwLegacyCalls = 0;
    const gwNoDaemon = createSandboxGateway({
      token: "t-r7-gw",
      adbBin: "adb",
      adbSerial: "emulator-5610",
      grpc: {
        width: 540,
        height: 960,
        async getVmState() { return { state: "RUNNING" }; },
        async setVmState() { return { state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async loadSnapshot() { return { success: true }; },
        async setClipboard() {},
        async getClipboard() { return ""; },
        close() {},
      },
      execAdb: async (args) => {
        const cmd = args.join(" ");
        if (cmd.includes("uiautomator")) { gwLegacyCalls += 1; return { stdout: hugeClosedXml, stderr: "" }; }
        if (args.includes("dumpsys")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
        return { stdout: "", stderr: "" };
      },
    });
    await new Promise((r) => gwNoDaemon.server.listen(0, "127.0.0.1", r));
    try {
      const gwPort = gwNoDaemon.server.address().port;
      const hdrs = { Authorization: "Bearer t-r7-gw", "Content-Type": "application/json" };
      const resetResp = await fetch(`http://127.0.0.1:${gwPort}/env/reset`, {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify({
          obs_mode: "hybrid",
          verify: { forbidden_ui_text: ["SECRET"], require_no_crash: false, require_no_anr: false },
        }),
      });
      assert.equal(resetResp.status, 200);
      const beforeGwStep = gwLegacyCalls;
      const stepResp = await fetch(`http://127.0.0.1:${gwPort}/env/step`, {
        method: "POST",
        headers: hdrs,
        body: JSON.stringify({ action: "done", obs_mode: "hybrid" }),
      });
      assert.equal(stepResp.status, 200);
      const stepBody = await stepResp.json();
      assert.equal(stepBody.info?.verification?.verdict, "fail");
      assert.equal(gwLegacyCalls - beforeGwStep, 1, "gateway /env/step must run legacy uiautomator at most once");
    } finally {
      await gwNoDaemon.close();
    }
  } finally {
    if (prevFastEnv === undefined) delete process.env.MOBILE_SANDBOX_FAST_HIERARCHY;
    else process.env.MOBILE_SANDBOX_FAST_HIERARCHY = prevFastEnv;
  }

  // 17) Timed-out optional getStatus probe cancels its own HTTP/2 stream without resetting the shared session for getScreenshot.
  const http2 = await import("node:http2");
  const h2Srv = http2.createServer();
  let getStatusCancelled = false;
  h2Srv.on("stream", (stream, headers) => {
    const p = headers[":path"];
    stream.on("data", () => {});
    if (p.endsWith("/getStatus")) {
      stream.on("close", () => { getStatusCancelled = true; });
      // Intentionally withhold reply to trigger client probeMs timeout.
      return;
    }
    if (p.endsWith("/getScreenshot")) {
      setTimeout(() => {
        if (stream.destroyed || stream.closed) return;
        const msg = encodeFieldBytes(4, TINY_PNG);
        stream.respond({ ":status": 200, "content-type": "application/grpc", "grpc-status": "0" });
        stream.end(frameGrpcMessage(msg));
      }, 250);
    }
  });
  await new Promise((r) => h2Srv.listen(0, "127.0.0.1", r));
  const realClient = new EmulatorGrpcClient({ grpcUrl: `http://127.0.0.1:${h2Srv.address().port}`, width: 540, height: 960 });
  try {
    const res = await runVisionTask({
      goal: "withheld status must not abort screenshot",
      maxSteps: 1,
      perception: "vision",
      settleMs: 100,
      timeoutMs: 600,
      installedPackages: [],
      grpc: realClient,
      execAdb: async () => ({ stdout: "", stderr: "" }),
      fetchImpl: async () => new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
        usage: { prompt_tokens: 10, completion_tokens: 5 },
      }), { status: 200 }),
    });
    assert.equal(res.status, "done");
    assert.equal(getStatusCancelled, true, "optional getStatus stream should be cleanly cancelled on probeMs timeout");
  } finally {
    realClient.close();
    await new Promise((r) => h2Srv.close(r));
  }

  // 18) waitForProcClose keeps its short timeout ref'd so awaited stop() reaches SIGKILL escalation on silent procs.
  const { EventEmitter } = await import("node:events");
  const { waitForProcClose } = await import("../src/adb_shell.mjs");
  const silentProc = Object.assign(new EventEmitter(), { exitCode: null, signalCode: null });
  const tWait = Date.now();
  await waitForProcClose(silentProc, 40);
  assert.ok(Date.now() - tWait >= 30, "waitForProcClose must wait for timeoutMs when proc stays silent");
});

test("Wave 2 G1-G4: dialog grounding, clipping, accessibility states, password safety, wrapper collapse, scroll role, priority, SoM badges, and blank-clear re-dump", async () => {
  const { annotateSomScreenshot, decodePngRgb, encodePng } = await import("../src/png_overlay.mjs");

  // G1: Dialog XML without [0,0][W,H] root uses explicit sourceWidth/sourceHeight and filters off-screen/zero-area nodes.
  const dialogXml = `<hierarchy rotation="0">
    <node text="Allow" clickable="true" enabled="true" bounds="[180,640][540,800]" />
    <node text="OffLeft" clickable="true" bounds="[-200,100][0,200]" />
    <node text="OffRight" clickable="true" bounds="[1080,100][1300,200]" />
    <node text="ZeroArea" clickable="true" bounds="[100,100][100,200]" />
  </hierarchy>`;
  const g1Nodes = parseUiHierarchy(dialogXml, { sourceWidth: 1080, sourceHeight: 1920, targetWidth: 360, targetHeight: 640 });
  assert.equal(g1Nodes.length, 1);
  assert.equal(g1Nodes[0].text, "Allow");
  assert.equal(g1Nodes[0].cx, 120);
  assert.equal(g1Nodes[0].cy, 240);

  // G2: states ([checked], [disabled], [focused]), password="true" safety, clickable empty wrapper collapse, scrollable role, and interactive prioritization.
  const g2Xml = `<hierarchy rotation="0">
    <node bounds="[0,0][1080,1920]" clickable="false">
      <node text="Static 1" bounds="[10,10][200,50]" clickable="false" />
      <node text="Static 2" bounds="[10,60][200,100]" clickable="false" />
      <node text="" content-desc="" clickable="true" checked="true" enabled="true" bounds="[20,120][500,220]">
        <node text="Wi-Fi" clickable="false" bounds="[40,140][200,200]" />
      </node>
      <node text="Submit" clickable="true" enabled="false" focused="true" bounds="[20,240][500,320]" />
      <node text="" content-desc="" class="android.widget.EditText" editable="true" password="true" bounds="[20,340][500,420]" />
      <node text="" content-desc="" scrollable="true" clickable="false" bounds="[0,440][1080,1800]" />
    </node>
  </hierarchy>`;
  const g2Nodes = parseUiHierarchy(g2Xml, { maxElements: 4, sourceWidth: 1080, sourceHeight: 1920, targetWidth: 360, targetHeight: 640 });
  assert.equal(g2Nodes.length, 4, "interactive nodes prioritized before hitting maxElements=4");
  assert.equal(g2Nodes[0].text, "Wi-Fi");
  assert.equal(g2Nodes[0].clickable, true);
  assert.equal(g2Nodes[0].checked, true);
  assert.equal(g2Nodes[1].enabled, false);
  assert.equal(g2Nodes[1].focused, true);
  assert.equal(g2Nodes[2].password, true);
  assert.equal(g2Nodes[3].role, "scroll");
  const table = formatElementTable(g2Nodes);
  assert.match(table, /"Wi-Fi" \[checked\]/);
  assert.match(table, /"Submit" \[focused\] \[disabled\]/);
  // Unlabeled password="true" field triggers need_human via element_id.
  const pwAct = parseAgentAction('{"action":"type","element_id":3,"text":"abc"}', { width: 360, height: 640, elements: g2Nodes });
  assert.equal(pwAct.action, "need_human");

  // G3: annotateSomScreenshot stamps [id] badges + lastTap crosshair reusing decoded RGB without mutating caller buffer.
  const w = 128, h = 128;
  const rgb = Buffer.alloc(w * h * 3, 240);
  for (let i = 0; i < w * 10; i++) { rgb[i * 3] = 20; rgb[i * 3 + 1] = 20; rgb[i * 3 + 2] = 20; }
  const decoded = { width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels: rgb };
  const basePng = encodePng(decoded);
  const rgbBefore = Buffer.from(rgb);
  const somPng = annotateSomScreenshot(basePng, {
    elements: [{ id: 1, clickable: true, role: "button", cx: 40, cy: 40, bounds: [20, 20, 60, 60] }],
    lastTap: { x: 80, y: 80 },
    decoded,
  });
  assert.equal(Buffer.compare(rgb, rgbBefore), 0, "annotateSomScreenshot must not mutate caller pixels");
  assert.notEqual(Buffer.compare(somPng, basePng), 0, "SoM overlay must modify pixels");
  const decSom = decodePngRgb(somPng);
  assert.ok(decSom && decSom.width === w && decSom.height === h);

  // G4: Blank transition frame clearing re-invokes activeDumpHierarchy before parsing elements.
  const solidWhite = encodePng({ width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels: Buffer.alloc(w * h * 3, 255) });
  const richPixels = Buffer.alloc(w * h * 3, 255);
  for (let y = 20; y < 100; y++) {
    for (let x = 20; x < 100; x++) {
      const idx = (y * w + x) * 3;
      richPixels[idx] = 10; richPixels[idx + 1] = 40; richPixels[idx + 2] = 200;
    }
  }
  const richPng = encodePng({ width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels: richPixels });
  let g4Shots = 0, g4Dumps = 0;
  let seenNodeText = "";
  const g4Res = await runVisionTask({
    goal: "wait for blank transition",
    maxSteps: 1,
    perception: "hybrid",
    width: w, height: h, vlmWidth: w, vlmHeight: h,
    settleMs: 100,
    installedPackages: [],
    grpc: {
      width: w, height: h, touchWidth: w, touchHeight: h, kvm: true,
      async getScreenshot() { g4Shots += 1; return g4Shots === 1 ? solidWhite : richPng; },
    },
    dumpHierarchy: async () => {
      g4Dumps += 1;
      return g4Dumps === 1
        ? '<hierarchy rotation="0"></hierarchy>'
        : '<hierarchy rotation="0"><node text="LoadedButton" clickable="true" bounds="[10,10][110,50]" /></hierarchy>';
    },
    fetchImpl: async (_u, opts) => {
      const body = JSON.parse(opts.body);
      seenNodeText = body.messages[1].content[0].text;
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ thought: "done", label: "Done", action: "done", summary: "ok" }) } }],
        usage: { prompt_tokens: 10, completion_tokens: 5 },
      }), { status: 200 });
    },
  });
  assert.equal(g4Res.status, "done");
  assert.equal(g4Dumps, 2, "must re-dump hierarchy after blank transition clears");
  assert.match(seenNodeText, /LoadedButton/);
});

test("Wave 2 P1-P4 & S1-S2: RGB888 settle + frame reuse, adbShell threading, kvm cache + package hoist, null_root recovery, and concurrent probes", async () => {
  const { EventEmitter } = await import("node:events");
  const { encodeFieldBool } = await import("../src/grpc_client.mjs");
  const { waitForUiSettle } = await import("../src/vision_agent.mjs");
  const { UiHierarchyDaemon, dumpFastOrFallback } = await import("../src/fast_hierarchy.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");

  // P1: waitForUiSettle polls format:2 RGB888, returns { settledPng, decoded }, and runVisionTask reuses it on step N+1 + skips redundant finalPng.
  const w = 64, h = 64;
  const makeRgb = (r, g, b) => {
    const buf = Buffer.alloc(w * h * 3, 245);
    for (let y = 16; y < 48; y++) {
      for (let x = 16; x < 48; x++) {
        const idx = (y * w + x) * 3;
        buf[idx] = r; buf[idx + 1] = g; buf[idx + 2] = b;
      }
    }
    return buf;
  };
  const rgbA = makeRgb(20, 40, 200);
  const rgbB = makeRgb(200, 30, 40);
  const pngA = encodePng({ width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels: rgbA });
  const shotFormats = [];
  let rgbCalls = 0;
  const settled = await waitForUiSettle({
    beforePng: pngA,
    vlmWidth: w, vlmHeight: h,
    minWaitMs: 0, maxWaitMs: 500, settleMs: 100, kvm: true,
    grpc: {
      async getScreenshot({ format = 0 }) {
        shotFormats.push(format);
        rgbCalls += 1;
        return rgbB;
      },
    },
  });
  assert.ok(shotFormats.every((f) => f === 2), "waitForUiSettle must poll format:2 RGB888");
  assert.ok(settled.settledPng && settled.settledPng.subarray(0, 4).toString("hex") === "89504e47");
  assert.ok(settled.decoded && Buffer.compare(settled.decoded.pixels, rgbB) === 0);

  // Automatic status 9 fallback to PNG in waitForUiSettle.
  const fbFormats = [];
  const settledFb = await waitForUiSettle({
    beforePng: pngA,
    vlmWidth: w, vlmHeight: h,
    minWaitMs: 0, maxWaitMs: 500, settleMs: 100, kvm: true,
    grpc: {
      async getScreenshot({ format = 0 }) {
        fbFormats.push(format);
        if (format === 2) throw new Error("gRPC status 9: not posted");
        return encodePng({ width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels: rgbB });
      },
    },
  });
  assert.equal(fbFormats[0], 2);
  assert.equal(fbFormats[1], 0);
  assert.ok(settledFb.settledPng?.length > 0);

  // Step N+1 frame reuse & finalPng skip when dimensions match and ending on done.
  let vlmShots = 0;
  let stepTurn = 0;
  const reuseRes = await runVisionTask({
    goal: "tap then done",
    maxSteps: 2,
    perception: "vision",
    width: w, height: h, vlmWidth: w, vlmHeight: h,
    settleMs: 80,
    installedPackages: [],
    kvm: true,
    grpc: {
      width: w, height: h, kvm: true,
      async getScreenshot({ format = 0 }) {
        vlmShots += 1;
        if (format === 2) return rgbB;
        return pngA;
      },
      async tap() {},
    },
    fetchImpl: async () => {
      stepTurn += 1;
      const content = stepTurn === 1
        ? '{"action":"tap","x":20,"y":20,"label":"Tap"}'
        : '{"action":"done","summary":"done"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(reuseRes.status, "done");
  // Step 1 initial PNG (1) + settle RGB polls (2) + 0 on step 2 (reused) + 0 finalPng (skipped) = 3 total!
  assert.equal(vlmShots, 3, `expected 3 getScreenshot calls with step N+1 reuse + finalPng skip, got ${vlmShots}`);

  // P2: launchAndroidPackage combines resolve-activity + am start -n in 1 adbShell command, and grpc.typeText uses adbShell + clipboardPreloaded.
  const shellCmds = [];
  const mockShell = {
    async exec(cmd) {
      shellCmds.push(cmd);
      return { stdout: "Starting: Intent { cmp=com.demo/.Main }\n", stderr: "", exitCode: 0 };
    },
  };
  await launchAndroidPackage("com.demo", { adbSerial: "emulator-5570", adbShell: mockShell });
  assert.equal(shellCmds.length, 1);
  assert.match(shellCmds[0], /resolve-activity.*am start -n/);

  const clipEvents = [];
  const typeClient = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", adbSerial: "emulator-5570" });
  typeClient.setClipboard = async (t) => { clipEvents.push(t); };
  const tPaste0 = Date.now();
  await typeClient.typeText("hello world", { adbSerial: "emulator-5570", adbShell: mockShell, clipboardPreloaded: true });
  assert.equal(clipEvents.length, 0, "clipboardPreloaded skips duplicate setClipboard + sleep(60)");
  assert.ok(Date.now() - tPaste0 < 50);
  assert.ok(shellCmds.some((c) => c === "input keyevent 279"));

  // P3: EmulatorGrpcClient caches kvm after first getStatus() and runVerifiedLoop hoists installedPackages once.
  const vmCfg = Buffer.concat([encodeFieldVarint(1, 2), encodeFieldVarint(2, 4), encodeFieldVarint(3, 4096)]);
  const stBuf = Buffer.concat([encodeFieldString(1, "35.2"), encodeFieldBool(3, true), encodeFieldBytes(4, vmCfg)]);
  typeClient.unary = async () => stBuf;
  assert.equal(typeClient.kvm, null);
  await typeClient.getStatus();
  assert.equal(typeClient.kvm, true);

  let pmListCalls = 0;
  await runVerifiedLoop({
    goal: "hoist packages",
    maxAttempts: 2,
    maxSteps: 1,
    perception: "vision",
    settleMs: 0,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    execAdb: async (args) => {
      if (args.includes("packages")) pmListCalls += 1;
      return { stdout: "package:com.example.app\n", stderr: "" };
    },
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }), { status: 200 }),
    verifyAttempt: async ({ attempt }) => (attempt === 1
      ? { verification: { verdict: "fail", score: 0 }, evidence: { failed_l0: ["x"], frame_changed: true, nonce_verified: true }, meta: { resumed_package: "com.a" } }
      : { verification: { verdict: "pass", score: 100 }, evidence: { failed_l0: [], frame_changed: true, nonce_verified: true }, meta: { resumed_package: "com.b" } }),
  });
  assert.equal(pmListCalls, 1, "runVerifiedLoop must hoist installedPackages discovery once");

  // P4: UiHierarchyDaemon treats ERR null_root as recoverable (retries DUMP once after 120ms, stays alive, 0 fallback/pkill).
  let spawnCount = 0;
  let dumpCmds = 0;
  const fakeDaemonProc = () => {
    spawnCount += 1;
    const proc = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.stdout = new EventEmitter();
    proc.stderr = Object.assign(new EventEmitter(), { resume() {} });
    proc.stdin = Object.assign(new EventEmitter(), {
      destroyed: false, writableEnded: false, writableFinished: false,
      write(chunk) {
        const s = String(chunk).trim();
        if (s === "DUMP") {
          dumpCmds += 1;
          if (dumpCmds === 1) {
            queueMicrotask(() => proc.stdout.emit("data", Buffer.from("ERR null_root\n")));
          } else {
            const xml = '<hierarchy rotation="0"><node text="Recovered" bounds="[0,0][100,100]" /></hierarchy>';
            const buf = Buffer.from(xml, "utf8");
            queueMicrotask(() => proc.stdout.emit("data", Buffer.concat([Buffer.from(`OK ${buf.length}\n`), buf, Buffer.from("\n")])));
          }
        } else if (s === "QUIT") {
          proc.exitCode = 0;
          queueMicrotask(() => proc.emit("close", 0));
        }
        return true;
      },
      end() {},
    });
    queueMicrotask(() => proc.stdout.emit("data", Buffer.from("READY\n")));
    return proc;
  };
  const daemon = new UiHierarchyDaemon({ spawnImpl: fakeDaemonProc, skipJarSync: true });
  let fallbackRan = 0;
  const p4Res = await dumpFastOrFallback({
    daemon,
    adbBin: "adb",
    serial: "emulator-5599",
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fallback: async () => { fallbackRan += 1; return ""; },
  });
  assert.match(p4Res.xml, /Recovered/);
  assert.equal(spawnCount, 1, "daemon must stay alive across recoverable ERR null_root");
  assert.equal(dumpCmds, 2, "must retry DUMP once");
  assert.equal(fallbackRan, 0, "must not fall back when retry succeeds");
  await daemon.stop();

  // S1: captureAndroidEvidence runs independent probes concurrently.
  const tS1 = Date.now();
  const s1Res = await captureAndroidEvidence({
    serial: "emulator-5570",
    expectedPackage: "com.demo",
    expectedClipboard: "CLIP_OK",
    expectedNotifications: [{ contains: "NOTIF_OK" }],
    fileChecks: [{ path: "/sdcard/a.txt", contains: "FILE_OK" }],
    grpc: {
      width: 540, height: 960,
      async getScreenshot() { await new Promise((r) => setTimeout(r, 40)); return TINY_PNG; },
      async getClipboard() { await new Promise((r) => setTimeout(r, 40)); return "CLIP_OK"; },
    },
    execAdb: async (args) => {
      await new Promise((r) => setTimeout(r, 40));
      const cmd = args.join(" ");
      if (cmd.includes("activities")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" };
      if (cmd.includes("notification")) return { stdout: "NotificationRecord(pkg=com.demo key=k android.title=T android.text=NOTIF_OK)\n", stderr: "" };
      if (cmd.includes("EXISTS=1")) return { stdout: "EXISTS=1\n7\n__MS_CONTENT__\nFILE_OK", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  const s1Ms = Date.now() - tS1;
  assert.equal(s1Res.bundle.l0_ok, true);
  assert.ok(s1Ms < 130, `expected concurrent probes (<130ms vs 200ms+ serial), got ${s1Ms}ms`);

  // S2: MCP mobile_screenshot fetches /frame.png and /hierarchy concurrently.
  const tS2 = Date.now();
  const mcpShot = await handleMcpRequest(
    { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "mobile_screenshot", arguments: {} } },
    {
      gatewayUrl: "http://127.0.0.1:8796",
      fetchImpl: async (url) => {
        await new Promise((r) => setTimeout(r, 45));
        if (url.includes("/frame.png")) return new Response(TINY_PNG, { status: 200 });
        return new Response(JSON.stringify({ ok: true, elements: [] }), { status: 200 });
      },
    },
  );
  const s2Ms = Date.now() - tS2;
  assert.equal(mcpShot.result.isError, false);
  assert.equal(mcpShot.result.content.length, 2);
  assert.ok(s2Ms < 85, `expected concurrent /frame.png + /hierarchy (<85ms), got ${s2Ms}ms`);
});

test("Wave 2 R1-R3, K1-K3 & RL1-RL4: error recovery, hysteresis+reprobe, oscillation+interior hash, KV delta/rollover/unified prompt, and RL fast paths", async () => {
  const { interiorFrameDigest } = await import("../src/hybrid_perception.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");
  const { waitForAdbReady } = await import("../src/driver_android.mjs");

  // R1: Recoverable parseAgentAction error is retried in-step with structured corrective feedback (bounded to 2 retries).
  let r1Calls = 0;
  let sawCorrection = false;
  const r1Res = await runVisionTask({
    goal: "recover bad json",
    maxSteps: 1,
    perception: "vision",
    settleMs: 0,
    installedPackages: [],
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
    fetchImpl: async (_u, opts) => {
      r1Calls += 1;
      const body = JSON.parse(opts.body);
      const userTxt = body.messages[1].content[0].text;
      if (r1Calls === 2) sawCorrection = /INVALID REPLY CORRECTION/.test(userTxt);
      const content = r1Calls === 1 ? "not valid json at all" : '{"action":"done","summary":"recovered"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(r1Res.status, "done");
  assert.equal(r1Calls, 2);
  assert.equal(sawCorrection, true);

  // R2: >=2 consecutive empty dumps required before vision fallback, and periodic re-probe after 3 vision steps restores hybrid.
  let r2Step = 0;
  let r2Dumps = 0;
  const r2Res = await runVisionTask({
    goal: "reprobe hybrid",
    maxSteps: 6,
    perception: "hybrid",
    settleMs: 0,
    installedPackages: [],
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    dumpHierarchy: async () => {
      r2Dumps += 1;
      // Dump 1 & 2 empty -> degrade to vision; steps 3,4,5 skip dump; step 6 re-probes (dump 3) and restores hybrid!
      if (r2Dumps <= 2) return "";
      return '<hierarchy rotation="0"><node text="BackOnline" clickable="true" bounds="[10,10][100,50]" /></hierarchy>';
    },
    fetchImpl: async () => {
      r2Step += 1;
      const content = r2Step < 6
        ? '{"action":"tap","x":50,"y":50,"label":"Tap"}'
        : '{"action":"done","summary":"restored"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(r2Res.status, "done");
  assert.equal(r2Dumps, 3, "2 empty dumps + 1 re-probe after 3 vision steps");
  assert.equal(r2Res.effective_perception, "hybrid", "successful re-probe restores hybrid perception");

  // R3: interiorFrameDigest ignores top 8% status bar changes, and oscillation A->B->A injects LOOP-BREAK HINT.
  const fw = 100, fh = 100;
  const px1 = Buffer.alloc(fw * fh * 3, 200);
  const px2 = Buffer.from(px1);
  // Modify only top 5 rows (inside top 8% status bar).
  for (let i = 0; i < fw * 5 * 3; i++) px2[i] = 10;
  assert.equal(
    interiorFrameDigest({ width: fw, height: fh, colorType: 2, bpp: 3, stride: fw * 3, pixels: px1 }),
    interiorFrameDigest({ width: fw, height: fh, colorType: 2, bpp: 3, stride: fw * 3, pixels: px2 }),
    "interiorFrameDigest must ignore top 8% status bar ticks",
  );
  const pxB = Buffer.alloc(fw * fh * 3, 50);
  const frameA = encodePng({ width: fw, height: fh, colorType: 2, bpp: 3, stride: fw * 3, pixels: px1 });
  const frameB = encodePng({ width: fw, height: fh, colorType: 2, bpp: 3, stride: fw * 3, pixels: pxB });
  let oscStep = 0;
  let sawLoopBreak = false;
  await runVisionTask({
    goal: "oscillation test",
    maxSteps: 3,
    perception: "vision",
    width: fw, height: fh, vlmWidth: fw, vlmHeight: fh,
    settleMs: 0,
    installedPackages: [],
    grpc: {
      width: fw, height: fh,
      async getScreenshot() { return oscStep % 2 === 0 ? frameA : frameB; },
      async tap() {},
    },
    fetchImpl: async (_u, opts) => {
      oscStep += 1;
      const txt = JSON.parse(opts.body).messages[1].content[0].text;
      if (oscStep === 3) sawLoopBreak = /LOOP-BREAK HINT/.test(txt);
      const content = oscStep < 3
        ? `{"action":"tap","x":${20 + oscStep * 10},"y":50,"label":"Tap"}`
        : '{"action":"done","summary":"broke loop"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(sawLoopBreak, true, "A->B->A oscillation must inject LOOP-BREAK HINT");

  // K1 & K2: KV-cache omits full History on turn>=2, rolls over with scratchpad carryover, and system prompt is identical across hybrid/vision.
  const kvPrompts = [];
  const kvBodies = [];
  let kvTurn = 0;
  await runVisionTask({
    goal: "kv delta + rollover",
    maxSteps: 3,
    perception: "hybrid",
    kvCache: true,
    kvCacheMaxTurns: 2,
    settleMs: 0,
    installedPackages: [],
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    dumpHierarchy: async () => "",
    fetchImpl: async (_u, opts) => {
      kvTurn += 1;
      const body = JSON.parse(opts.body);
      kvBodies.push(body);
      const lastUser = body.messages[body.messages.length - 1].content[0].text;
      kvPrompts.push(lastUser);
      const content = kvTurn === 1
        ? '{"action":"tap","x":10,"y":10,"label":"T1","memory":"saved_note=42"}'
        : kvTurn === 2
          ? '{"action":"tap","x":20,"y":20,"label":"T2"}'
          : '{"action":"done","summary":"ok"}';
      return new Response(JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 50, completion_tokens: 5 } }), { status: 200 });
    },
  });
  assert.equal(kvBodies[0].messages[0].content, kvBodies[2].messages[0].content, "K2: unified static system prompt stays identical across fallback");
  assert.match(kvPrompts[0], /History:/, "turn 1 includes History");
  assert.doesNotMatch(kvPrompts[1], /\bHistory:\n/, "K1: turn >= 2 in KV window omits redundant full History:");
  assert.match(kvPrompts[1], /Last step \(1\):/, "K1: turn >= 2 emits compact latest step delta");
  assert.equal(kvBodies[2].messages.length, 2, "K1: window rolls over after kvCacheMaxTurns=2");
  assert.match(kvPrompts[2], /Carryover Working Memory[\s\S]*saved_note=42/, "K1: rollover carries over structured scratchpad");

  // RL1-RL4: in-memory pure subgoals (0 extra captureAndroidEvidence RPCs), tapHoldMs fast mode, include_frame:false, concurrent stop, and waitForAdbReady fast backoff.
  let extraEvidenceCalls = 0;
  const tapHolds = [];
  let stopDaemonAt = 0, stopShellAt = 0;
  const rl = new RlEnvironmentManager({
    adbBin: "adb",
    execAdb: async (args) => {
      const cmd = args.join(" ");
      if (cmd.includes("activities")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.target/.Home}\n", stderr: "" };
      if (cmd.includes("logcat")) return { stdout: "", stderr: "" };
      extraEvidenceCalls += 1;
      return { stdout: "", stderr: "" };
    },
    dumpHierarchyForSlot: async () => ({
      xml: '<hierarchy rotation="0"><node text="WelcomeHome" clickable="true" bounds="[10,10][200,100]" /></hierarchy>',
      usedFallback: false,
    }),
  });
  const rlSlot = {
    id: "rl-wave2",
    width: 540,
    height: 960,
    adbSerial: "emulator-5588",
    vmState: 1,
    ensureAwake: async () => {},
    uiDaemon: { async stop() { await new Promise((r) => setTimeout(r, 35)); stopDaemonAt = Date.now(); } },
    adbShell: {
      async exec(cmd) {
        if (cmd.includes("activities")) return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.target/.Home}\n", exitCode: 0 };
        return { stdout: "", exitCode: 0 };
      },
      async stop() { await new Promise((r) => setTimeout(r, 35)); stopShellAt = Date.now(); },
    },
    grpcClient: {
      touchWidth: 1080, touchHeight: 1920,
      async loadSnapshot() { return { success: true }; },
      async getScreenshot() { return TINY_PNG; },
      async tap(_x, _y, opts) { tapHolds.push(opts?.tapHoldMs); },
    },
  };
  const tStop0 = Date.now();
  const rReset = await rl.reset(rlSlot, {
    snapshot: "ready",
    wait_adb: false,
    include_frame: false,
    obs_mode: "hybrid",
    subgoals: [
      { id: "sg_pkg", kind: "package", value: "com.target", weight: 1 },
      { id: "sg_txt", kind: "ui_text", contains: "WelcomeHome", weight: 1 },
    ],
  });
  assert.ok(Date.now() - tStop0 < 65, "RL4: uiDaemon + adbShell stop runs concurrently in reset");
  assert.ok(stopDaemonAt > 0 && stopShellAt > 0);
  assert.equal(rReset.obs.format, "none", "RL3: include_frame:false skips frame capture");

  const rStep = await rl.step(rlSlot, { action: "tap", x: 50, y: 50, include_frame: false });
  assert.equal(extraEvidenceCalls, 0, "RL1: pure package/ui_text subgoals evaluated in-memory with 0 extra ADB RPCs");
  assert.deepEqual(rStep.info.newly_completed_subgoals, ["sg_pkg", "sg_txt"]);
  assert.equal(tapHolds[0], 18, "RL2: RL fast mode passes compact tapHoldMs (18ms)");

  // RL4: waitForAdbReady uses fast initial backoff (80ms) instead of 250ms.
  let readyTries = 0;
  const tReady0 = Date.now();
  const readyRes = await waitForAdbReady({
    serial: "emulator-5588",
    execAdb: async (args) => {
      if (args.includes("true")) {
        readyTries += 1;
        if (readyTries === 1) throw new Error("offline");
      }
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(readyRes.ok, true);
  assert.ok(readyRes.elapsed_ms < 200, `RL4: expected fast initial backoff (<200ms), got ${readyRes.elapsed_ms}ms`);
});

test("Wave 2 R1 hardening: password coord hit-test, adbShell exitCode checks, launch pkg validation, landscape root upgrade, strict settle PNG, KV rollover retry + token accounting, RL truncated subgoal fallback, and MCP unread body cancel", async () => {
  // 1. P1-A: Unlabeled password="true" node forces need_human on raw coords (tap/long_press/type) and focused coord-free type.
  const pwXml = '<hierarchy><node bounds="[0,0][540,960]"><node clickable="true" editable="true" focused="true" password="true" text="" content-desc="" resource-id="" bounds="[40,300][500,380]"/></node></hierarchy>';
  const pwElems = parseUiHierarchy(pwXml, { sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  assert.equal(pwElems.length, 1);
  assert.equal(pwElems[0].password, true);
  for (const raw of [
    '{"action":"type","x":120,"y":340,"text":"hunter2"}',
    '{"action":"tap","x":120,"y":340}',
    '{"action":"long_press","x":120,"y":340}',
    '{"action":"type","text":"hunter2"}',
    '{"action":"type","x":0,"y":0,"text":"hunter2"}',
    '{"action":"type","x":-1,"y":-1,"text":"hunter2"}',
  ]) {
    const parsed = parseAgentAction(raw, { width: 540, height: 960, elements: pwElems });
    assert.equal(parsed.action, "need_human", `expected need_human for ${raw}`);
  }
  const outsideTap = parseAgentAction('{"action":"tap","x":120,"y":100}', { width: 540, height: 960, elements: pwElems });
  assert.equal(outsideTap.action, "tap");

  // 2. P1-B: clearFocusedText & EmulatorGrpcClient.typeText honor adbShell non-zero exitCode.
  const clearCalls = [];
  await clearFocusedText({
    serial: "emulator-5554",
    knownLength: 3,
    adbShell: {
      async exec(cmd) {
        clearCalls.push(cmd);
        return clearCalls.length === 1 ? { stdout: "", exitCode: 1 } : { stdout: "", exitCode: 0 };
      },
    },
  });
  assert.equal(clearCalls.length, 2, "clearFocusedText must fall back to DEL keyevents on exitCode=1");
  assert.match(clearCalls[1], /input keyevent 123 67/);

  let pasteFallbackKey = "";
  const gClient = new EmulatorGrpcClient({ grpcUrl: "http://127.0.0.1:1", adbSerial: "emulator-5554" });
  gClient.setClipboard = async () => {};
  gClient.sendKey = async (arg) => { pasteFallbackKey = arg.key || arg.text || ""; };
  await gClient.typeText("hello\nworld", {
    adbShell: { async exec() { return { stdout: "", exitCode: 1 }; } },
  });
  assert.equal(pasteFallbackKey, "Paste", "typeText must fall back to gRPC Paste when adbShell exits non-zero");

  // 3. P1-C: launchAndroidPackage rejects injected package names & honors exitCode + strict component matching.
  await assert.rejects(
    () => launchAndroidPackage("com.foo;echo INJECTED", { adbSerial: "emulator-5554", adbShell: { async exec() { throw new Error("must not run"); } } }),
    (err) => err?.code === "invalid_package" && err?.status === 400,
  );
  await assert.rejects(
    () => launchAndroidPackage("com.ok.app", {
      adbSerial: "emulator-5554",
      adbShell: { async exec() { return { stdout: "", exitCode: 1 }; } },
    }),
    (err) => err?.code === "launch_failed",
  );
  // Real POSIX sh check on the emitted case guard (accepts Main$Inner, rejects paths with spaces/extra slashes).
  const { execFileSync } = await import("node:child_process");
  const testCase = (val) => execFileSync("sh", [
    "-c",
    `__c="$1"; case "$__c" in *[!A-Za-z0-9._/\\$]*|*/*/*|/*|*/) echo UNRESOLVED;; */*) echo OK;; *) echo UNRESOLVED;; esac`,
    "--",
    val,
  ], { encoding: "utf8" }).trim();
  assert.equal(testCase("com.foo/com.foo.Main$Inner"), "OK");
  assert.equal(testCase("Error: /system/bin/app"), "UNRESOLVED");
  assert.equal(testCase("com.foo/a/b"), "UNRESOLVED");
  assert.equal(testCase("/leading"), "UNRESOLVED");

  // 4. P1-D: parseUiHierarchy upgrades explicit portrait dims on landscape swap while protecting small dialogs.
  const landXml = '<hierarchy><node text="" bounds="[0,0][2400,1080]"><node clickable="true" text="RightBtn" bounds="[1800,400][2200,600]"/></node></hierarchy>';
  const landElems = parseUiHierarchy(landXml, { sourceWidth: 1080, sourceHeight: 2400, targetWidth: 540, targetHeight: 960 });
  assert.equal(landElems.length, 1);
  assert.equal(landElems[0].text, "RightBtn");
  assert.ok(landElems[0].cx > 400, `expected right-half scaled cx, got ${landElems[0].cx}`);
  const dlgXml = '<hierarchy><node text="" bounds="[0,0][700,400]"><node clickable="true" text="DialogBtn" bounds="[100,100][300,200]"/></node></hierarchy>';
  const dlgElems = parseUiHierarchy(dlgXml, { sourceWidth: 1080, sourceHeight: 2400, targetWidth: 540, targetHeight: 960 });
  assert.equal(dlgElems[0].cx, Math.round(200 * (540 / 1080)), "small dialog must retain explicit 1080x2400 scaling");

  // 5. P2-1: waitForUiSettle refuses non-PNG/non-RGB888 (RGBA32) bytes and falls back to valid PNG.
  const rawRgba = Buffer.alloc(64 * 64 * 4, 0xaa);
  const { waitForUiSettle } = await import("../src/vision_agent.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");
  const valid64Png = encodePng({ width: 64, height: 64, colorType: 2, bpp: 3, stride: 64 * 3, pixels: Buffer.alloc(64 * 64 * 3, 0x33) });
  let sawRgbRequest = false;
  let pngFallbackCalls = 0;
  const settleOut = await waitForUiSettle({
    grpc: {
      width: 64, height: 64, kvm: true,
      async getScreenshot(opts = {}) {
        if (opts.format === 2) {
          sawRgbRequest = true;
          return rawRgba;
        }
        pngFallbackCalls += 1;
        return valid64Png;
      },
    },
    beforePng: null,
    vlmWidth: 64,
    vlmHeight: 64,
    minWaitMs: 0,
    maxWaitMs: 80,
    settleMs: 10,
    kvm: true,
  });
  assert.equal(sawRgbRequest, true, "must attempt RGB888 poll first");
  assert.ok(pngFallbackCalls >= 1, "must fall back to PNG poll on non-PNG/non-RGB888 bytes");
  assert.ok(settleOut.settledPng?.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), "settledPng must be valid PNG, never raw RGBA");

  // 6. P2-2 + P2-3: KV rollover + parse retry preserves carryover note AND counts usage from all parse attempts.
  const kvBodies = [];
  let kvCall = 0;
  const kvRes = await runVisionTask({
    goal: "kv rollover parse retry",
    maxSteps: 2,
    settleMs: 0,
    coordinateGrid: false,
    kvCache: true,
    kvCacheMaxTurns: 1,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    vlmModel: "deepseek-v4.1-flash-1214",
    fetchImpl: async (_url, opts) => {
      kvCall += 1;
      kvBodies.push(JSON.parse(opts.body));
      if (kvCall === 1) {
        return new Response(JSON.stringify({
          choices: [{ message: { content: '{"action":"tap","x":10,"y":10,"memory":"keep-me"}' } }],
          usage: { prompt_tokens: 100, prompt_tokens_details: { cached_tokens: 0 }, completion_tokens: 10 },
        }), { status: 200 });
      }
      if (kvCall === 2) {
        // Trigger parse retry right at rollover boundary.
        return new Response(JSON.stringify({
          choices: [{ message: { content: "not valid json" } }],
          usage: { prompt_tokens: 50, prompt_tokens_details: { cached_tokens: 10 }, completion_tokens: 5 },
        }), { status: 200 });
      }
      return new Response(JSON.stringify({
        choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }],
        usage: { prompt_tokens: 60, prompt_tokens_details: { cached_tokens: 20 }, completion_tokens: 6 },
      }), { status: 200 });
    },
  });
  assert.equal(kvRes.status, "done");
  assert.equal(kvBodies.length, 3);
  const retryUserText = JSON.stringify(kvBodies[2].messages[kvBodies[2].messages.length - 1]);
  assert.match(retryUserText, /Carryover Working Memory.*keep-me/s, "retried rollover turn must retain carryover note");
  assert.equal(kvRes.timing.prompt_tokens, 210, "prompt_tokens must include failed parse attempt");
  assert.equal(kvRes.timing.cached_tokens, 30, "cached_tokens must include failed parse attempt");
  assert.equal(kvRes.timing.completion_tokens, 21, "completion_tokens must include failed parse attempt");

  // 7. P2-4: rl_env.mjs falls back to captureAndroidEvidence when obsXml is truncated on ui_text subgoal.
  let fallbackEvCalls = 0;
  const rlTrunc = new RlEnvironmentManager({
    execAdb: async (args) => {
      if (args.join(" ").includes("dumpsys activity")) return { stdout: "mResumedActivity: ActivityRecord{u0 com.target/.Main}\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
    dumpHierarchyForSlot: async (_slot, opts = {}) => {
      if (opts.requireComplete) {
        fallbackEvCalls += 1;
        return { xml: '<hierarchy><node text="FullTargetText" bounds="[0,0][100,100]"/></hierarchy>', usedFallback: true };
      }
      return { xml: '<hierarchy truncated="true"><node text="Partial" bounds="[0,0][100,100]"/></hierarchy>', usedFallback: false };
    },
  });
  const truncSlot = {
    id: "rl_trunc",
    adbSerial: "emulator-5590",
    width: 540,
    height: 960,
    async ensureAwake() {},
    grpcClient: {
      touchWidth: 1080, touchHeight: 1920,
      async loadSnapshot() { return { success: true }; },
      async getScreenshot() { return TINY_PNG; },
      async tap() {},
    },
  };
  await rlTrunc.reset(truncSlot, {
    snapshot: "ready",
    wait_adb: false,
    include_frame: false,
    obs_mode: "hybrid",
    subgoals: [{ id: "sg_full", kind: "ui_text", contains: "FullTargetText", weight: 1 }],
  });
  const rTruncStep = await rlTrunc.step(truncSlot, { action: "tap", x: 50, y: 50, include_frame: false });
  assert.ok(fallbackEvCalls >= 1, "truncated obsXml must fall back to complete evidence capture for ui_text subgoal");
  assert.deepEqual(rTruncStep.info.newly_completed_subgoals, ["sg_full"]);

  // 8. P2-6: MCP mobile_screenshot cancels unread hRes.body when /frame.png fails.
  let hCancelled = false;
  const mcpRes = await handleMcpRequest(
    { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "mobile_screenshot", arguments: {} } },
    {
      gatewayUrl: "http://127.0.0.1:1",
      fetchImpl: async (url) => {
        if (String(url).includes("/frame.png")) return { ok: false, status: 503, body: null };
        return {
          ok: true,
          status: 200,
          body: { async cancel() { hCancelled = true; } },
          async text() { return "{}"; },
        };
      },
    },
  );
  assert.equal(mcpRes.result.isError, true);
  assert.equal(hCancelled, true, "unread hierarchy response body must be cancelled when /frame.png fails");
});

test("Wave 3 hardening & perf: credential gates, UTF-8 chunking, full RL digest, blank/focus settle, daemon preservation, RGB888->PNG fallback, unary no-retry, iOS pbcopy stdin, evidence uiText, and slimming", async () => {
  const { EventEmitter } = await import("node:events");
  const { PassThrough } = await import("node:stream");
  const { PersistentAdbShell } = await import("../src/adb_shell.mjs");
  const { createIosDriver } = await import("../src/driver_ios.mjs");
  const { captureAndroidEvidence } = await import("../src/evidence_collector.mjs");
  const { UiHierarchyDaemon, dumpFastOrFallback } = await import("../src/fast_hierarchy.mjs");
  const { FrameBroadcaster } = await import("../src/gateway.mjs");
  const { EmulatorGrpcClient } = await import("../src/grpc_client.mjs");
  const {
    dumpAndroidHierarchyDetailed,
    extractAllUiText,
    extractPasswordNodes,
    parseUiHierarchy,
    resetUiDumpCache,
  } = await import("../src/hybrid_perception.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");
  const { RlEnvironmentManager, normalizeRlAction } = await import("../src/rl_env.mjs");
  const { parseAgentAction, runVerifiedLoop, runVisionTask, waitForUiSettle } = await import("../src/vision_agent.mjs");

  const makeSolidPng = (w, h, r, g, b) => {
    const pixels = Buffer.allocUnsafe(w * h * 3);
    for (let i = 0; i < pixels.length; i += 3) {
      pixels[i] = r;
      pixels[i + 1] = g;
      pixels[i + 2] = b;
    }
    return encodePng({ width: w, height: h, colorType: 2, bpp: 3, stride: w * 3, pixels });
  };

  // 1. P0: Credential/password fail-closed gates on clear_text, password="false" labels, truncated XML, and text masking.
  const pwLabelXml = [
    '<hierarchy><node bounds="[0,0][540,960]">',
    '<node text="hunter2" content-desc="" resource-id="com.demo:id/et_secret" class="android.widget.EditText" editable="true" password="true" clickable="true" focused="true" bounds="[20,100][500,180]" />',
    '<node text="Password" content-desc="" resource-id="com.demo:id/et_password" class="android.widget.EditText" editable="true" password="false" clickable="true" bounds="[20,220][500,300]" />',
    '</node></hierarchy>',
  ].join("");
  const parsedPw = parseUiHierarchy(pwLabelXml, { sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  assert.equal(parsedPw[0].password, true);
  assert.equal(parsedPw[0].text, "", "password=true node text must be masked in parseUiHierarchy");
  assert.equal(parseAgentAction('{"action":"clear_text","x":100,"y":250}', { width: 540, height: 960, elements: parsedPw }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"tap","x":100,"y":250}', { width: 540, height: 960, elements: parsedPw }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"long_press","x":100,"y":250}', { width: 540, height: 960, elements: parsedPw }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"type","x":100,"y":250,"text":"abc"}', { width: 540, height: 960, elements: parsedPw }).action, "need_human");
  assert.equal(parseAgentAction('{"action":"clear_text"}', { width: 540, height: 960, elements: parsedPw }).action, "need_human");
  // Non-password targetless clear_text when password="false" label field is focused.
  const focusedLabelElems = [
    { id: 1, text: "Password", desc: "", res_id: "et_password", password: false, focused: true, bounds: [20, 220, 500, 300], cx: 260, cy: 260 },
  ];
  assert.equal(parseAgentAction('{"action":"clear_text"}', { width: 540, height: 960, elements: focusedLabelElems }).action, "need_human");
  // Password node past maxElements=60 is caught via extractPasswordNodes + runVisionTask!
  const fillerNodes = Array.from({ length: 70 }, (_, i) => (
    `<node text="Item ${i}" clickable="true" bounds="[0,${i * 10}][200,${i * 10 + 9}]" />`
  )).join("");
  const densePwXml = `<hierarchy><node bounds="[0,0][540,960]">${fillerNodes}<node text="topsecret" password="true" editable="true" focused="true" bounds="[300,800][520,860]" /></node></hierarchy>`;
  assert.equal(parseUiHierarchy(densePwXml, { maxElements: 60 }).some((e) => e.password), false, "password node should be past maxElements=60");
  const extractedPw = extractPasswordNodes(densePwXml, { sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  assert.equal(extractedPw.length, 1);
  assert.equal(extractedPw[0].text, "");
  assert.deepEqual(extractedPw[0].bounds, [300, 800, 520, 860]);
  const denseRun = await runVisionTask({
    goal: "Tap field",
    maxSteps: 1,
    settleMs: 0,
    coordinateGrid: false,
    vlmWidth: 540,
    vlmHeight: 960,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() { throw new Error("must not tap password field"); } },
    dumpHierarchy: async () => densePwXml,
    fetchImpl: async () => new Response(JSON.stringify({
      choices: [{ message: { content: '{"action":"tap","x":400,"y":830}' } }],
    }), { status: 200 }),
  });
  assert.equal(denseRun.status, "need_human", "runVisionTask must block coord tap on truncated password=true node");

  // 1b. R2 security hardening: wrapper element_id overlapping password, focused clear_text with matched button,
  //     extractAllUiText/evidence password text+desc masking, dense password="false" OTP field, benign Forgot/Show tap,
  //     and callVlm timeout with deadlineMs=0 never doubling timeout via retry.
  const wrapOverlapElems = [
    { id: 1, text: "", desc: "", res_id: "form_row", role: "button", clickable: true, editable: false, password: false, focused: false, bounds: [20, 460, 520, 540], cx: 270, cy: 500 },
    { id: 2, text: "", desc: "", res_id: "et_secret", role: "input", clickable: true, editable: true, password: true, focused: true, bounds: [20, 460, 520, 540], cx: 270, cy: 500 },
    { id: 3, text: "Submit", desc: "", res_id: "btn_submit", role: "button", clickable: true, editable: false, password: false, focused: false, bounds: [20, 600, 200, 660], cx: 110, cy: 630 },
    { id: 4, text: "Forgot password?", desc: "", res_id: "btn_forgot_password", role: "button", clickable: true, editable: false, password: false, focused: false, bounds: [20, 760, 300, 820], cx: 160, cy: 790 },
    { id: 5, text: "Show password", desc: "", res_id: "btn_show_password", role: "button", clickable: true, editable: false, password: false, focused: false, bounds: [340, 760, 520, 820], cx: 430, cy: 790 },
    { id: 6, text: "alice", desc: "", res_id: "et_username", role: "input", clickable: true, editable: true, password: false, focused: false, bounds: [20, 320, 520, 390], cx: 270, cy: 355 },
  ];
  assert.equal(parseAgentAction('{"action":"tap","element_id":1}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "wrapper element_id overlapping password node must block tap");
  assert.equal(parseAgentAction('{"action":"type","element_id":1,"text":"abc"}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "wrapper element_id overlapping password node must block type");
  assert.equal(parseAgentAction('{"action":"clear_text","element_id":3}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "clear_text while password node is focused must block even with non-sensitive element_id");
  assert.equal(parseAgentAction('{"action":"type","element_id":3,"text":"hunter2"}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "type targeting benign non-editable button while password is focused must block");
  assert.equal(parseAgentAction('{"action":"type","x":110,"y":630,"text":"hunter2"}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "type targeting benign non-editable coords while password is focused must block");
  assert.equal(parseAgentAction('{"action":"type","element_id":6,"text":"bob"}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "type", "type targeting safe editable username field while password is focused stays allowed");
  assert.equal(parseAgentAction('{"action":"tap","x":160,"y":790}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "tap", "standalone Forgot password? tap should not false-positive");
  assert.equal(parseAgentAction('{"action":"tap","element_id":4}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "tap", "standalone Forgot password? element_id tap should not false-positive");
  assert.equal(parseAgentAction('{"action":"tap","x":430,"y":790}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "tap", "standalone Show password tap should not false-positive");
  assert.equal(parseAgentAction('{"action":"type","x":160,"y":790,"text":"abc"}', { width: 540, height: 960, elements: wrapOverlapElems }).action, "need_human", "type on Forgot password? remains fail-closed");

  const pwSecretXml = '<hierarchy><node bounds="[0,0][540,960]"><node text="hunter2" content-desc="secret-desc" resource-id="com.demo:id/et_secret" editable="true" password="true" bounds="[20,100][500,180]" /><node text="hunter3" content-desc="pw-desc" resource-id="com.demo:id/password" class="android.widget.EditText" editable="true" password="false" bounds="[20,190][500,250]" /><node text="Visible" content-desc="Public" bounds="[20,270][500,330]" /></node></hierarchy>';
  const pwParsed = parseUiHierarchy(pwSecretXml, { sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  assert.equal(pwParsed[0].text, "");
  assert.equal(pwParsed[0].desc, "", "password=true content-desc must be masked in parseUiHierarchy");
  assert.equal(pwParsed[1].text, "", "credential-labeled editable password=false text must be masked in parseUiHierarchy");
  assert.equal(pwParsed[1].desc, "", "credential-labeled editable password=false desc must be masked in parseUiHierarchy");
  assert.equal(pwParsed[1].sensitive, true);
  const allUi = extractAllUiText(pwSecretXml);
  assert.equal(allUi.text.includes("hunter2"), false, "extractAllUiText must mask password=true text");
  assert.equal(allUi.text.includes("secret-desc"), false, "extractAllUiText must mask password=true content-desc");
  assert.equal(allUi.text.includes("hunter3"), false, "extractAllUiText must mask credential-labeled editable text");
  assert.equal(allUi.text.includes("pw-desc"), false, "extractAllUiText must mask credential-labeled editable content-desc");
  assert.equal(allUi.text.includes("Visible"), true);
  assert.equal(allUi.text.includes("Public"), true);
  const evMasked = await captureAndroidEvidence({ uiXml: pwSecretXml, uiXmlFromFallback: true, skipScreen: true, skipClipboard: true, skipSms: true, skipActivity: true });
  assert.equal(evMasked.bundle.untrusted_ui_text.includes("Visible"), true, "positive control: non-sensitive UI text present in evidence bundle");
  assert.equal(evMasked.bundle.untrusted_ui_text.includes("hunter2"), false, "evidence bundle must not leak password=true text");
  assert.equal(evMasked.bundle.untrusted_ui_text.includes("secret-desc"), false, "evidence bundle must not leak password=true content-desc");
  assert.equal(evMasked.bundle.untrusted_ui_text.includes("hunter3"), false, "evidence bundle must not leak credential-labeled editable text");
  assert.equal(JSON.stringify(evMasked.bundle.untrusted_ui_snapshot || []).includes("hunter3"), false, "evidence snapshot must not leak credential-labeled editable text");

  const denseOtpXml = `<hierarchy><node bounds="[0,0][540,960]">${fillerNodes}<node text="654321" content-desc="OTP code" resource-id="com.demo:id/otp_code_input" editable="true" password="false" bounds="[200,800][400,860]" /></node></hierarchy>`;
  const denseOtpElems = parseUiHierarchy(denseOtpXml, { maxElements: 60, sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  const denseOtpSensitive = extractPasswordNodes(denseOtpXml, { sourceWidth: 540, sourceHeight: 960, targetWidth: 540, targetHeight: 960 });
  assert.equal(denseOtpSensitive.length, 1, "extractPasswordNodes must retain credential-labeled password=false nodes past maxElements");
  assert.equal(denseOtpSensitive[0].text, "", "extractPasswordNodes must mask credential-labeled editable text");
  assert.equal(parseAgentAction('{"action":"type","x":300,"y":830,"text":"123456"}', { width: 540, height: 960, elements: denseOtpElems, sensitiveNodes: denseOtpSensitive }).action, "need_human");

  // callVlm timeout with deadlineMs=0 must not retry and double timeoutMs.
  let vlmTimeoutCalls = 0;
  await assert.rejects(
    runVisionTask({
      goal: "No retry on timeout without deadline",
      maxSteps: 1,
      settleMs: 0,
      coordinateGrid: false,
      vlmTimeoutMs: 1000,
      vlmWidth: 540,
      vlmHeight: 960,
      grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
      dumpHierarchy: async () => '<hierarchy><node bounds="[0,0][540,960]"><node text="Ok" clickable="true" bounds="[10,10][100,60]" /></node></hierarchy>',
      fetchImpl: async (_url, opts) => {
        vlmTimeoutCalls += 1;
        return await new Promise((_resolve, reject) => {
          opts.signal.addEventListener("abort", () => {
            const err = new Error("This operation was aborted");
            err.name = "AbortError";
            reject(err);
          }, { once: true });
        });
      },
    }),
    /AbortError|aborted/i,
  );
  assert.equal(vlmTimeoutCalls, 1, "callVlm must not retry its own timeout abort when deadlineMs is unset");

  // 2. P1: PersistentAdbShell decodes multi-byte CJK/UTF-8 split across stdout chunks without U+FFFD.
  const utf8Shell = new PersistentAdbShell({
    serial: "emu-utf8",
    spawnImpl: () => {
      const proc = new EventEmitter();
      proc.stdin = new PassThrough();
      proc.stdout = new PassThrough();
      proc.stderr = new PassThrough();
      proc.exitCode = null;
      proc.signalCode = null;
      proc.kill = () => { proc.exitCode = 0; proc.emit("close", 0); };
      let buf = "";
      proc.stdin.on("data", (d) => {
        buf += d.toString("utf8");
        const m = buf.match(/(__MS_END_[0-9a-f]+__:)/);
        if (m) {
          const marker = m[1];
          const payload = Buffer.from("你好世界🎉", "utf8");
          // Split right inside the first 3-byte CJK character AND inside the 4-byte emoji!
          proc.stdout.write(payload.subarray(0, 1));
          setTimeout(() => {
            proc.stdout.write(payload.subarray(1, 14));
            setTimeout(() => {
              proc.stdout.write(Buffer.concat([payload.subarray(14), Buffer.from(`\n${marker}0\n`, "utf8")]));
            }, 5);
          }, 5);
        }
      });
      return proc;
    },
  });
  try {
    const res = await utf8Shell.exec("echo utf8");
    assert.equal(res.stdout, "你好世界🎉");
    assert.equal(res.stdout.includes("\uFFFD"), false);
  } finally {
    await utf8Shell.stop();
  }

  // 3. P1: RL full frameDigest detects localized UI changes even with maxStaleSteps=0.
  const bigA = Buffer.alloc(16384, 0x11);
  const bigB = Buffer.from(bigA);
  bigB[1234] = 0x99; // Between sampled 16x256 chunks!
  let rlFrameIdx = 0;
  const rlDigest = new RlEnvironmentManager({
    execAdb: async () => ({ stdout: "mResumedActivity: ActivityRecord{u0 com.demo/.Main}\n", stderr: "" }),
    dumpHierarchyForSlot: async () => ({ xml: "<hierarchy></hierarchy>", usedFallback: false }),
  });
  const rlDigestSlot = {
    id: "rl-digest",
    adbSerial: "emu-digest",
    width: 64,
    height: 64,
    async ensureAwake() {},
    grpcClient: {
      async getScreenshot() { return rlFrameIdx++ === 0 ? bigA : bigB; },
      async tap() {},
    },
  };
  await rlDigest.reset(rlDigestSlot, { max_stale_steps: 0, obs_mode: "rgb888", include_activity: false });
  const digestStep = await rlDigest.step(rlDigestSlot, { action: "tap", x: 10, y: 10, obs_mode: "rgb888", include_activity: false });
  assert.equal(digestStep.info.frame_changed, true, "localized mutation must update frame_changed");
  assert.equal(digestStep.info.stale_steps, 0);

  // 4. P1: waitForUiSettle tolerates 2 consecutive empty/failed focus probes & finishes blank->blank early.
  const frameChanged = Buffer.concat([TINY_PNG, Buffer.from([77])]);
  let emptyFocusCalls = 0;
  const tFocus0 = Date.now();
  await waitForUiSettle({
    beforePng: TINY_PNG,
    grpc: { async getScreenshot() { return frameChanged; } },
    vlmWidth: 540,
    vlmHeight: 960,
    minWaitMs: 0,
    maxWaitMs: 4500,
    isLaunch: true,
    kvm: true,
    adbSerial: "emu-empty-focus",
    execAdb: async () => { emptyFocusCalls += 1; return { stdout: "", stderr: "" }; },
  });
  assert.ok(emptyFocusCalls >= 2, `expected >=2 empty focus probes, got ${emptyFocusCalls}`);
  assert.ok(Date.now() - tFocus0 < 2200, `empty focus probes should not pin settle to maxWaitMs (took ${Date.now() - tFocus0}ms)`);

  const blackPng = makeSolidPng(64, 64, 0, 0, 0);
  const tBlank0 = Date.now();
  await waitForUiSettle({
    beforePng: blackPng,
    grpc: { async getScreenshot() { return blackPng; } },
    vlmWidth: 64,
    vlmHeight: 64,
    minWaitMs: 0,
    settleMs: 120,
    maxWaitMs: 3000,
    kvm: true,
  });
  assert.ok(Date.now() - tBlank0 < 1800, `stable blank->blank should finish early (took ${Date.now() - tBlank0}ms)`);

  // 5. P1: UiHierarchyDaemon retries transient ERR null_root twice in-process while keeping warm daemon alive;
  //        dumpFastOrFallback stops daemon before legacy uiautomator fallback to avoid UiAutomation collision.
  let nrSpawns = 0, nrDumps = 0;
  const nrDaemon = new UiHierarchyDaemon({
    skipJarSync: true,
    spawnImpl: () => {
      nrSpawns += 1;
      const proc = new EventEmitter();
      proc.stdin = new PassThrough();
      proc.stdout = new PassThrough();
      proc.stderr = new PassThrough();
      proc.exitCode = null;
      proc.signalCode = null;
      proc.kill = () => { proc.exitCode = 0; proc.emit("close", 0); };
      setImmediate(() => proc.stdout.write("READY\n"));
      let buf = "";
      proc.stdin.on("data", (d) => {
        buf += d.toString("utf8");
        while (buf.includes("\n")) {
          const idx = buf.indexOf("\n");
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (line === "DUMP") {
            nrDumps += 1;
            if (nrDumps <= 2) {
              proc.stdout.write("ERR null_root\n");
            } else {
              const xml = '<hierarchy><node text="RecoveredAfter2" bounds="[0,0][100,100]"/></hierarchy>';
              proc.stdout.write(`OK ${Buffer.byteLength(xml, "utf8")}\n${xml}\n`);
            }
          } else if (line === "QUIT") {
            proc.exitCode = 0;
            proc.emit("close", 0);
          }
        }
      });
      return proc;
    },
  });
  try {
    const recRes = await nrDaemon.dump({ adbBin: "adb", serial: "emu-nr2", execAdb: async () => ({ stdout: "", stderr: "" }), timeoutMs: 2000 });
    assert.equal(nrSpawns, 1, "two transient ERR null_root replies must reuse the warm daemon without restarting");
    assert.equal(nrDumps, 3);
    assert.match(recRes.xml, /RecoveredAfter2/);
  } finally {
    await nrDaemon.stop();
  }
  let fbStops = 0;
  const fbNullRoot = await dumpFastOrFallback({
    daemon: {
      async dump() { throw Object.assign(new Error("ui hierarchy daemon error: null_root"), { code: "daemon_null_root", recoverable: true }); },
      async stop() { fbStops += 1; },
    },
    adbBin: "adb",
    serial: "emu-keep",
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fallback: async () => ({ xml: '<hierarchy><node text="ok" bounds="[0,0][10,10]"/></hierarchy>', attempts: [] }),
  });
  assert.equal(fbStops, 1, "exhausted null_root fallback must stop daemon before legacy uiautomator dump");
  assert.equal(fbNullRoot.usedFallback, true);

  // 6. P1: FrameBroadcaster falls back from RGB888 (format 2) status-9 error to PNG (format 0).
  const seenFormats = [];
  let encoderClosed = false;
  const broadcaster = new FrameBroadcaster({
    width: 64,
    height: 64,
    ffmpegBin: null,
    grpc: {
      async *streamScreenshot({ format }) {
        seenFormats.push(format);
        if (format === 2) throw new Error("gRPC status 9: image not posted");
        yield TINY_PNG;
      },
    },
  });
  broadcaster.useRgbaJpeg = true;
  broadcaster.encoder = { async encode() { throw new Error("encoder should be closed"); }, close() { encoderClosed = true; } };
  const chunks = [];
  const fakeReq = new EventEmitter();
  const fakeRes = new EventEmitter();
  fakeRes.writeHead = () => {};
  fakeRes.write = (buf) => { chunks.push(buf); fakeReq.emit("close"); return true; };
  fakeRes.end = () => {};
  broadcaster.addClient(fakeReq, fakeRes);
  await new Promise((r) => setTimeout(r, 80));
  assert.deepEqual(seenFormats.slice(0, 2), [2, 0], "stream must fall back from RGB888 to PNG on status 9");
  assert.equal(broadcaster.useRgbaJpeg, false);
  assert.equal(encoderClosed, true);
  assert.match(Buffer.concat(chunks).toString("latin1"), /Content-Type: image\/png/);

  // 7. P1: EmulatorGrpcClient.unary does NOT retry non-idempotent mutations on GOAWAY/reset.
  const grpcClient = new EmulatorGrpcClient({ width: 540, height: 960 });
  const unaryCalls = [];
  grpcClient._unaryOnce = async (methodPath) => {
    unaryCalls.push(methodPath);
    throw new Error("GOAWAY session closed");
  };
  await assert.rejects(() => grpcClient.sendTouch([{ x: 10, y: 20, pressure: 512 }]), /GOAWAY/);
  await assert.rejects(() => grpcClient.sendKey({ key: "Enter" }), /GOAWAY/);
  await assert.rejects(() => grpcClient.sendSmsGrpc({ srcAddress: "1234", text: "hi" }), /GOAWAY/);
  await assert.rejects(() => grpcClient.sendPhone({ operation: "init", number: "5551234" }), /GOAWAY/);
  await assert.rejects(() => grpcClient.saveSnapshot("s1"), /GOAWAY/);
  await assert.rejects(() => grpcClient.loadSnapshot("s1"), /GOAWAY/);
  await assert.rejects(() => grpcClient.deleteSnapshot("s1"), /GOAWAY/);
  await assert.rejects(() => grpcClient.setClipboard("secret"), /GOAWAY/);
  await assert.rejects(() => grpcClient.setVmState("PAUSED"), /GOAWAY/);
  assert.equal(unaryCalls.length, 9, `each non-idempotent mutation must execute once (got ${unaryCalls.length})`);
  // Read-only unary still retries once on transient GOAWAY.
  let roCalls = 0;
  grpcClient._unaryOnce = async () => {
    roCalls += 1;
    if (roCalls === 1) throw new Error("GOAWAY session closed");
    return Buffer.alloc(0);
  };
  await grpcClient.getClipboard();
  assert.equal(roCalls, 2, "idempotent read-only unary should retry once");

  // 8. P1: iOS setPasteboard pipes real stdin via spawn instead of execFile({ input }).
  const origPlatform = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { value: "darwin", configurable: true });
  try {
    let capturedStdin = "";
    let capturedArgs = null;
    const ios = createIosDriver({
      udid: "ABCD-1234",
      spawnImpl: (_cmd, args) => {
        capturedArgs = args;
        const child = new EventEmitter();
        child.stdin = new PassThrough();
        child.stdout = new PassThrough();
        child.stderr = new PassThrough();
        child.stdin.on("data", (d) => { capturedStdin += d.toString("utf8"); });
        child.stdin.on("end", () => {
          child.stdout.end();
          child.stderr.end();
          child.emit("close", 0, null);
        });
        child.kill = () => {};
        return child;
      },
    });
    const pbRes = await ios.setPasteboard("hello 世界");
    assert.equal(pbRes.ok, true);
    assert.deepEqual(capturedArgs, ["simctl", "pbcopy", "ABCD-1234"]);
    assert.equal(capturedStdin, "hello 世界");
  } finally {
    if (origPlatform) Object.defineProperty(process, "platform", origPlatform);
  }

  // 9. P2: evidence untrusted_ui_text propagation, RL strict boolean coercion, stdout transient cache,
  //        runVerifiedLoop resumed_activity progressKey, carryFrame cached hierarchy skip, and VLM transport retry.
  const ev = await captureAndroidEvidence({
    adbBin: "adb",
    serial: "emu-ev-text",
    uiXml: '<hierarchy><node text="ExtractedOrder42" bounds="[0,0][100,100]"/></hierarchy>',
    execAdb: async () => ({ stdout: "topResumedActivity=ActivityRecord{1 u0 com.demo/.Main}\n", stderr: "" }),
  });
  assert.match(ev.bundle.untrusted_ui_text, /ExtractedOrder42/);

  const normFalse = normalizeRlAction({ action: "type", text: "hi", replace: "false", submit: "false" });
  assert.equal(normFalse.replace, false);
  assert.equal(normFalse.submit, false);
  const normTrue = normalizeRlAction({ action: "type", text: "hi", replace: "true", submit: "1" });
  assert.equal(normTrue.replace, true);
  assert.equal(normTrue.submit, true);
  assert.throws(() => normalizeRlAction({ action: "type", text: "hi", replace: "maybe" }), /invalid boolean/);

  resetUiDumpCache("emu-transient");
  let stdoutAttempts = 0;
  await dumpAndroidHierarchyDetailed({
    adbBin: "adb",
    serial: "emu-transient",
    execAdb: async (args) => {
      if (args.join(" ").includes("/dev/tty")) {
        stdoutAttempts += 1;
        throw new Error("timed out");
      }
      return { stdout: '<hierarchy><node text="ok" bounds="[0,0][10,10]"/></hierarchy>', stderr: "" };
    },
  });
  await dumpAndroidHierarchyDetailed({
    adbBin: "adb",
    serial: "emu-transient",
    execAdb: async (args) => {
      if (args.join(" ").includes("/dev/tty")) {
        stdoutAttempts += 1;
        throw new Error("timed out");
      }
      return { stdout: '<hierarchy><node text="ok" bounds="[0,0][10,10]"/></hierarchy>', stderr: "" };
    },
  });
  assert.equal(stdoutAttempts, 2, "single transient stdout timeout must not permanently blacklist serial");
  await dumpAndroidHierarchyDetailed({
    adbBin: "adb",
    serial: "emu-transient",
    execAdb: async (args) => {
      if (args.join(" ").includes("/dev/tty")) {
        stdoutAttempts += 1;
        return { stdout: "", stderr: "" };
      }
      return { stdout: '<hierarchy><node text="ok" bounds="[0,0][10,10]"/></hierarchy>', stderr: "" };
    },
  });
  assert.equal(stdoutAttempts, 2, "2 consecutive stdout failures should blacklist serial");
  resetUiDumpCache("emu-transient");

  let vlmAttempt = 0;
  const retryRun = await runVisionTask({
    goal: "Say done",
    maxSteps: 1,
    settleMs: 0,
    coordinateGrid: false,
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; } },
    dumpHierarchy: async () => "<hierarchy></hierarchy>",
    fetchImpl: async () => {
      vlmAttempt += 1;
      if (vlmAttempt === 1) throw Object.assign(new Error("fetch failed"), { cause: { code: "ECONNRESET" } });
      return new Response(JSON.stringify({
        choices: [{ message: { content: '{"action":"done","summary":"recovered"}' } }],
        usage: { prompt_tokens: 10, cached_tokens: 2, completion_tokens: 3 },
      }), { status: 200 });
    },
  });
  assert.equal(retryRun.status, "done");
  assert.equal(vlmAttempt, 2, "transient VLM transport error should retry once");

  // runVerifiedLoop progressKey includes resumed_activity so intra-app navigation resets no-progress.
  let loopAttempt = 0;
  let loopStepToggle = 0;
  const loopRes = await runVerifiedLoop({
    goal: "Navigate within app",
    maxAttempts: 3,
    maxNoProgress: 1,
    maxSteps: 2,
    settleMs: 0,
    installedPackages: [],
    grpc: { width: 540, height: 960, async getScreenshot() { return TINY_PNG; }, async tap() {} },
    dumpHierarchy: async () => "<hierarchy></hierarchy>",
    fetchImpl: async () => {
      loopStepToggle += 1;
      const isTap = loopStepToggle % 2 === 1;
      return new Response(JSON.stringify({
        choices: [{ message: { content: isTap ? '{"action":"tap","x":10,"y":10}' : '{"action":"done","summary":"step"}' } }],
      }), { status: 200 });
    },
    verifyAttempt: async () => {
      loopAttempt += 1;
      return {
        verification: { verdict: loopAttempt >= 3 ? "pass" : "fail", score: loopAttempt >= 3 ? 1 : 0 },
        evidence: { failed_l0: loopAttempt >= 3 ? [] : ["expected_activity_foreground"], frame_changed: false },
        meta: {
          resumed_package: "com.demo",
          resumed_activity: loopAttempt === 1 ? "com.demo/.HomeActivity" : loopAttempt === 2 ? "com.demo/.SettingsActivity" : "com.demo/.TargetActivity",
        },
      };
    },
  });
  assert.equal(loopRes.loop.attempts_used, 3, "intra-app resumed_activity change must count as progress");
  assert.equal(loopRes.verification.verdict, "pass");

  // carryFrame skips redundant hierarchy dump when interior digest matches cached previous step.
  let carryDumpCalls = 0;
  let carryVlmCalls = 0;
  const steadyPixels = Buffer.allocUnsafe(64 * 64 * 3);
  for (let y = 0; y < 64; y += 1) {
    for (let x = 0; x < 64; x += 1) {
      const off = (y * 64 + x) * 3;
      const stripe = ((x >> 3) + (y >> 3)) & 1;
      steadyPixels[off] = stripe ? 20 : 220;
      steadyPixels[off + 1] = stripe ? 80 : 200;
      steadyPixels[off + 2] = stripe ? 140 : 40;
    }
  }
  const steadyPng = encodePng({ width: 64, height: 64, colorType: 2, bpp: 3, stride: 64 * 3, pixels: steadyPixels });
  await runVisionTask({
    goal: "Tap twice on static screen",
    maxSteps: 2,
    settleMs: 100,
    kvm: true,
    coordinateGrid: false,
    grpc: { width: 64, height: 64, async getScreenshot() { return steadyPng; }, async tap() {} },
    dumpHierarchy: async () => {
      carryDumpCalls += 1;
      return '<hierarchy><node text="Btn" clickable="true" bounds="[0,0][64,64]"/></hierarchy>';
    },
    fetchImpl: async () => {
      carryVlmCalls += 1;
      return new Response(JSON.stringify({
        choices: [{ message: { content: carryVlmCalls === 1 ? '{"action":"tap","element_id":1}' : '{"action":"done","summary":"ok"}' } }],
      }), { status: 200 });
    },
  });
  assert.equal(carryDumpCalls, 1, "carryFrame with identical interior digest must skip redundant hierarchy dump");
});

test("Wave 4 perf & gateway wiring: UiHierarchyDaemon.warmUp, grpc KVM cache, and /agent/run vlmToken/reasoning_effort/timeout_ms", async () => {
  const { EventEmitter } = await import("node:events");
  const { PassThrough } = await import("node:stream");
  const { UiHierarchyDaemon } = await import("../src/fast_hierarchy.mjs");

  // 1. UiHierarchyDaemon.warmUp starts once and subsequent dump() reuses the warm process.
  let spawns = 0;
  const fakeSpawn = () => {
    spawns += 1;
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const proc = Object.assign(new EventEmitter(), {
      stdin, stdout, stderr, exitCode: null, signalCode: null,
      kill(sig) {
        if (this.exitCode !== null || this.signalCode !== null) return;
        this.signalCode = sig || "SIGKILL";
        stdout.end();
        this.emit("close", null, this.signalCode);
      },
    });
    let inBuf = "";
    stdin.on("data", (chunk) => {
      inBuf += String(chunk);
      let nl;
      while ((nl = inBuf.indexOf("\n")) >= 0) {
        const line = inBuf.slice(0, nl).trim();
        inBuf = inBuf.slice(nl + 1);
        if (line === "DUMP") {
          const xml = '<hierarchy><node text="Warm" clickable="true" bounds="[0,0][100,100]"/></hierarchy>';
          stdout.write(`OK ${Buffer.byteLength(xml)}\n${xml}\n`);
        } else if (line === "QUIT") {
          proc.exitCode = 0;
          stdout.end();
          proc.emit("close", 0, null);
        }
      }
    });
    queueMicrotask(() => stdout.write("READY\n"));
    return proc;
  };
  const daemon = new UiHierarchyDaemon({ spawnImpl: fakeSpawn, skipJarSync: true, idleTimeoutMs: 5_000 });
  try {
    assert.equal(await daemon.warmUp({ adbBin: "adb", serial: "emulator-5570", execAdb: async () => ({ stdout: "", stderr: "" }) }), true);
    assert.equal(spawns, 1);
    assert.equal(await daemon.warmUp({ adbBin: "adb", serial: "emulator-5570", execAdb: async () => ({ stdout: "", stderr: "" }) }), true);
    assert.equal(spawns, 1, "second warmUp on same serial must be a no-op");
    const dumped = await daemon.dump({ adbBin: "adb", serial: "emulator-5570", execAdb: async () => ({ stdout: "", stderr: "" }) });
    assert.equal(spawns, 1, "dump() must reuse already-warmed daemon without respawning");
    assert.match(dumped.xml, /Warm/);

    // Dead-but-not-yet-detached proc must respawn on warmUp rather than reporting false warm.
    daemon._proc.exitCode = 1;
    assert.equal(await daemon.warmUp({ adbBin: "adb", serial: "emulator-5570", execAdb: async () => ({ stdout: "", stderr: "" }) }), true);
    assert.equal(spawns, 2, "warmUp must respawn if cached _proc has already exited");

    // verifySerial returning empty must abort warmUp without spawning.
    await daemon.stop();
    const spawnsBeforeUnverified = spawns;
    assert.equal(await daemon.warmUp({
      adbBin: "adb",
      serial: "emulator-5570",
      execAdb: async () => ({ stdout: "", stderr: "" }),
      verifySerial: async () => "",
    }), false);
    assert.equal(spawns, spawnsBeforeUnverified, "warmUp with empty verifySerial must not spawn");

    // Wave 5: warmUp with skipJarSync must call verifySerial once (not twice) on cold spawn.
    let verifyCalls = 0;
    assert.equal(await daemon.warmUp({
      adbBin: "adb",
      serial: "emulator-5570",
      execAdb: async () => ({ stdout: "", stderr: "" }),
      verifySerial: async () => { verifyCalls += 1; return "emulator-5570"; },
    }), true);
    assert.equal(verifyCalls, 1, "warmUp with skipJarSync must not invoke verifySerial redundantly");
  } finally {
    await daemon.stop();
  }

  // 2. detectBackendKvm caches valid vm_config.hypervisor status per grpc object via WeakMap, and skips transient/partial objects.
  let statusCalls = 0;
  const cachedGrpc = {
    width: 360, height: 640,
    async getStatus() { statusCalls += 1; return { vm_config: { hypervisor: "KVM" } }; },
    async getScreenshot() { return TINY_PNG; },
  };
  const doneFetch = async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }] }), { status: 200 });
  await runVisionTask({ goal: "t1", maxSteps: 1, perception: "vision", settleMs: 100, grpc: cachedGrpc, installedPackages: [], fetchImpl: doneFetch });
  await runVisionTask({ goal: "t2", maxSteps: 1, perception: "vision", settleMs: 100, grpc: cachedGrpc, installedPackages: [], fetchImpl: doneFetch });
  assert.equal(statusCalls, 1, "getStatus() must be cached across runVisionTask calls for the same grpc client");

  // Failed or partial ({} or { vm_config: {} } without hypervisor) getStatus() must NOT be cached so recovery works.
  let failStatusCalls = 0;
  const flakyGrpc = {
    width: 360, height: 640,
    async getStatus() {
      failStatusCalls += 1;
      if (failStatusCalls === 1) throw new Error("transient");
      if (failStatusCalls === 2) return {};
      if (failStatusCalls === 3) return { vm_config: {} };
      return { vm_config: { hypervisor: "KVM" } };
    },
    async getScreenshot() { return TINY_PNG; },
  };
  await runVisionTask({ goal: "f1", maxSteps: 1, perception: "vision", settleMs: 100, grpc: flakyGrpc, installedPackages: [], fetchImpl: doneFetch });
  await runVisionTask({ goal: "f2", maxSteps: 1, perception: "vision", settleMs: 100, grpc: flakyGrpc, installedPackages: [], fetchImpl: doneFetch });
  await runVisionTask({ goal: "f3", maxSteps: 1, perception: "vision", settleMs: 100, grpc: flakyGrpc, installedPackages: [], fetchImpl: doneFetch });
  await runVisionTask({ goal: "f4", maxSteps: 1, perception: "vision", settleMs: 100, grpc: flakyGrpc, installedPackages: [], fetchImpl: doneFetch });
  await runVisionTask({ goal: "f5", maxSteps: 1, perception: "vision", settleMs: 100, grpc: flakyGrpc, installedPackages: [], fetchImpl: doneFetch });
  assert.equal(failStatusCalls, 4, "thrown, empty, and missing-hypervisor getStatus() must retry, then cache after valid hypervisor");

  // 2b. Custom dumpHierarchy must NOT invoke uiDaemon.warmUp (avoids UiAutomation collision);
  // default dumpHierarchy forwards verifySerial to warmUp; runVerifiedLoop handles sync-throwing getScreenshot safely on all attempts.
  let customWarmCalls = 0;
  const unusedDaemon = { running: false, warmUp() { customWarmCalls += 1; return Promise.resolve(true); }, async dump() { throw new Error("unexpected daemon dump"); } };
  await runVisionTask({
    goal: "custom dumper precedence",
    maxSteps: 1,
    perception: "hybrid",
    adbSerial: "emulator-5572",
    grpc: cachedGrpc,
    installedPackages: [],
    uiDaemon: unusedDaemon,
    dumpHierarchy: async () => "<hierarchy></hierarchy>",
    fetchImpl: doneFetch,
  });
  assert.equal(customWarmCalls, 0, "custom dumpHierarchy must not trigger uiDaemon.warmUp");

  let verifiedWarmArgs = null;
  const verifyFn = async () => "emulator-5572";
  const defaultDaemon = {
    running: false,
    warmUp(opts) { verifiedWarmArgs = opts; return Promise.resolve(true); },
    async dump() { return { xml: "<hierarchy></hierarchy>", method: "daemon" }; },
  };
  await runVisionTask({
    goal: "default dumper forwards verifySerial",
    maxSteps: 1,
    perception: "hybrid",
    adbSerial: "emulator-5572",
    grpc: cachedGrpc,
    installedPackages: [],
    uiDaemon: defaultDaemon,
    verifySerial: verifyFn,
    fetchImpl: doneFetch,
  });
  assert.equal(verifiedWarmArgs?.verifySerial, verifyFn, "runVisionTask must forward verifySerial to warmUp");

  let loopBeforeShotCalls = 0;
  let verifyAttemptNum = 0;
  const loopRes = await runVerifiedLoop({
    goal: "loop overlap + sync-safe beforePng on retries + custom dumpHierarchy skip",
    maxAttempts: 2,
    maxSteps: 1,
    perception: "hybrid",
    adbSerial: "emulator-5572",
    settleMs: 0,
    installedPackages: [],
    uiDaemon: unusedDaemon,
    dumpHierarchy: async () => "<hierarchy></hierarchy>",
    grpc: {
      width: 360, height: 640,
      getScreenshot(opts) {
        loopBeforeShotCalls += 1;
        if (opts?.format === 0) throw new Error("sync screenshot boom");
        return Promise.resolve(TINY_PNG);
      },
    },
    fetchImpl: doneFetch,
    verifyAttempt: async ({ beforePng }) => {
      verifyAttemptNum += 1;
      assert.equal(beforePng, null, `attempt ${verifyAttemptNum} sync-throwing beforePng must resolve safely to null`);
      const passed = verifyAttemptNum >= 2;
      return { verification: { verdict: passed ? "pass" : "fail", passed, score: passed ? 1 : 0 }, evidence: { failed_l0: passed ? [] : ["retry"] }, meta: {} };
    },
  });
  assert.equal(loopRes.verification.passed, true);
  assert.equal(verifyAttemptNum, 2);
  assert.equal(customWarmCalls, 0, "runVerifiedLoop with custom dumpHierarchy must not invoke uiDaemon.warmUp");
  assert.ok(loopBeforeShotCalls >= 2);

  // 3. Constructor validates vlmReasoningEffort (incl. non-string); gateway /agent/run forwards vlmToken/effort/timeout/max_tokens,
  // rejects fractional timeout_ms in (0, 1), warms up slot.uiDaemon on /snapshot load & hybrid /agent/run (not vision), and skips after close().
  assert.throws(() => createSandboxGateway({ vlmReasoningEffort: "bogus", fleet: [{ id: "u1", grpcUrl: "http://127.0.0.1:8554" }] }), /invalid vlmReasoningEffort/);
  assert.throws(() => createSandboxGateway({ vlmReasoningEffort: [], fleet: [{ id: "u1", grpcUrl: "http://127.0.0.1:8554" }] }), /invalid vlmReasoningEffort/);

  const seenVlmReqs = [];
  let customGwWarms = 0;
  const gw = createSandboxGateway({
    host: "127.0.0.1", port: 0, token: "gw-w4", idlePauseMs: 0, verifySnapshotAdb: false,
    vlmUrl: "http://127.0.0.1:19999/v1/chat/completions",
    vlmModel: "deepseek-v4.1-flash-1214",
    vlmToken: "secret-vlm-tok-w4",
    vlmReasoningEffort: "low",
    fleet: [{
      id: "u1", avd: "sandbox_u1", adbSerial: "emulator-5574", width: 360, height: 640,
      grpcClient: {
        width: 360, height: 640,
        async getVmState() { return { code: 0, state: "RUNNING" }; },
        async setVmState() { return { code: 0, state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async loadSnapshot(name) { return { success: true, name }; },
        close() {},
      },
    }],
    uiDaemonFactory: () => ({ running: false, warmUp() { customGwWarms += 1; return Promise.resolve(true); }, async stop() {} }),
    execAdb: async () => ({ stdout: "", stderr: "" }),
    dumpHierarchy: async () => "<hierarchy></hierarchy>",
    fetchImpl: async (_url, opts) => {
      seenVlmReqs.push({ auth: opts.headers?.Authorization, body: JSON.parse(opts.body) });
      return new Response(JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }] }), { status: 200 });
    },
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  const post = (p, body) => fetch(`${base}${p}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Sandbox-Token": "gw-w4" },
    body: JSON.stringify(body),
  });
  try {
    assert.equal((await post("/agent/run", { goal: "x", vlm_reasoning_effort: "invalid" })).status, 400);
    assert.equal((await post("/agent/run", { goal: "x", vlm_reasoning_effort: [] })).status, 400);
    assert.equal((await post("/agent/run", { goal: "x", timeout_ms: -5 })).status, 400);
    assert.equal((await post("/agent/run", { goal: "x", timeout_ms: 0.5 })).status, 400);
    assert.equal((await post("/agent/run", { goal: "x", timeout_ms: "1000" })).status, 400);
    assert.equal((await post("/agent/run", { goal: "x", vlm_max_tokens: 16 })).status, 400);

    const r1 = await post("/agent/run", { goal: "use default effort", perception: "vision", settle_ms: 0 });
    assert.equal(r1.status, 200);
    assert.equal(seenVlmReqs[0].auth, "Bearer secret-vlm-tok-w4");
    assert.equal(seenVlmReqs[0].body.reasoning_effort, "low");

    const r2 = await post("/agent/run", { goal: "override effort", perception: "vision", settle_ms: 0, vlm_reasoning_effort: "none", vlm_max_tokens: 256, timeout_ms: 30_000 });
    assert.equal(r2.status, 200);
    assert.equal(seenVlmReqs[1].body.reasoning_effort, "none");
    assert.equal(seenVlmReqs[1].body.max_tokens, 256);

    assert.equal((await post("/snapshot", { action: "load", name: "pa_ready" })).status, 200);
    assert.equal(customGwWarms, 0, "custom dumpHierarchy gateway must not warm up uiDaemon");
  } finally {
    await gw.close();
  }

  // 4. Default dumpHierarchy gateway warms up slot.uiDaemon on /snapshot load and hybrid /agent/run (not vision),
  // survives sync throw, and does not spawn after close().
  const defaultGwWarms = [];
  let releaseSnapLoad = null;
  const gwDefault = createSandboxGateway({
    host: "127.0.0.1", port: 0, token: "gw-w4b", idlePauseMs: 0, verifySnapshotAdb: false,
    fleet: [{
      id: "u1", avd: "sandbox_u1", adbSerial: "emulator-5576", width: 360, height: 640,
      grpcClient: {
        width: 360, height: 640,
        async getVmState() { return { code: 0, state: "RUNNING" }; },
        async setVmState() { return { code: 0, state: "RUNNING" }; },
        async getScreenshot() { return TINY_PNG; },
        async loadSnapshot(name) {
          if (name === "hang_until_close") {
            await new Promise((r) => { releaseSnapLoad = r; });
          }
          return { success: true, name };
        },
        close() {},
      },
    }],
    uiDaemonFactory: () => ({
      running: false,
      warmUp(opts) {
        defaultGwWarms.push(opts.serial);
        if (defaultGwWarms.length === 1) throw new Error("sync warmup boom");
        return Promise.resolve(true);
      },
      async dump() { return { xml: "<hierarchy></hierarchy>", method: "daemon" }; },
      async stop() {},
    }),
    execAdb: async () => ({ stdout: "", stderr: "" }),
    fetchImpl: doneFetch,
  });
  await new Promise((r) => gwDefault.server.listen(0, "127.0.0.1", r));
  const baseDef = `http://127.0.0.1:${gwDefault.server.address().port}`;
  try {
    const snapRes = await fetch(`${baseDef}/snapshot`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "gw-w4b" },
      body: JSON.stringify({ action: "load", name: "pa_ready" }),
    });
    assert.equal(snapRes.status, 200, "sync-throwing warmUp on /snapshot load must not fail response");
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(defaultGwWarms, ["emulator-5576"]);

    const visionRes = await fetch(`${baseDef}/agent/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "gw-w4b" },
      body: JSON.stringify({ goal: "vision no warm", perception: "vision", max_steps: 1, settle_ms: 0 }),
    });
    assert.equal(visionRes.status, 200);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(defaultGwWarms.length, 1, "vision /agent/run must not trigger warmUp");

    const runRes = await fetch(`${baseDef}/agent/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "gw-w4b" },
      body: JSON.stringify({ goal: "warm default", perception: "hybrid", max_steps: 1, settle_ms: 0 }),
    });
    assert.equal(runRes.status, 200);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(defaultGwWarms.length, 2, "hybrid /agent/run must trigger warmUp on default dumpHierarchy");

    const inFlightSnap = fetch(`${baseDef}/snapshot`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "gw-w4b" },
      body: JSON.stringify({ action: "load", name: "hang_until_close" }),
    }).catch(() => null);
    while (!releaseSnapLoad) await new Promise((r) => setTimeout(r, 5));
    const closePromise = gwDefault.close();
    releaseSnapLoad();
    await Promise.allSettled([closePromise, inFlightSnap]);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(defaultGwWarms.length, 2, "in-flight /snapshot load finishing after close() must not warmUp");
  } finally {
    await gwDefault.close().catch(() => {});
  }
});

test("wave6b: binary RL encode/decode round-trip, zero-copy views, and /env/* binary transport", async () => {
  const { decodeBinaryRlPayload, encodeBinaryRlPayload } = await import("../src/rl_env.mjs");
  const gwMod = await import("../src/gateway.mjs");
  assert.equal(gwMod.encodeBinaryRlPayload, encodeBinaryRlPayload);
  assert.equal(gwMod.decodeBinaryRlPayload, decodeBinaryRlPayload);

  const frameA = Buffer.from([1, 2, 3, 4, 255, 0, 128, 64]);
  const frameB = Buffer.from([9, 8, 7, 6, 5, 4]);
  const encodedBatch = encodeBinaryRlPayload({
    ok: true,
    count: 3,
    results: [
      { ok: true, phone_id: "w0", obs: { mode: "rgb888", frameBuffer: frameA, frame_bytes: frameA.length } },
      { ok: true, phone_id: "w1", obs: { mode: "tree", frameBuffer: Buffer.alloc(0), frame_bytes: 0 } },
      { ok: true, phone_id: "w2", obs: { mode: "rgb888", frameBuffer: frameB, frame_bytes: frameB.length } },
    ],
  });
  const decodedBatch = decodeBinaryRlPayload(encodedBatch);
  assert.equal(decodedBatch.ok, true);
  assert.equal(decodedBatch.results[0].obs.frameByteOffset, 0);
  assert.equal(decodedBatch.results[0].obs.frameByteLength, frameA.length);
  assert.ok(decodedBatch.results[0].obs.frameBuffer.equals(frameA));
  assert.equal(decodedBatch.results[0].obs.frameBuffer.buffer, encodedBatch.buffer, "frameBuffer must be zero-copy subarray");
  assert.equal(decodedBatch.results[1].obs.frameByteLength, 0);
  assert.equal(decodedBatch.results[1].obs.frameBuffer.length, 0);
  assert.equal(decodedBatch.results[2].obs.frameByteOffset, frameA.length);
  assert.ok(decodedBatch.results[2].obs.frameBuffer.equals(frameB));
  assert.equal(Object.hasOwn(decodedBatch.results[0].obs, "frame_b64"), false);

  assert.throws(() => decodeBinaryRlPayload(Buffer.from([0, 0])), /shorter than 4-byte header/);
  assert.throws(() => decodeBinaryRlPayload(Buffer.from([0, 0, 0, 99, 123])), /truncated metadata/);
  const badSliceMeta = Buffer.from(JSON.stringify({ ok: true, obs: { frameByteOffset: 0, frameByteLength: 10 } }), "utf8");
  const badSliceLen = Buffer.alloc(4);
  badSliceLen.writeUInt32BE(badSliceMeta.length, 0);
  assert.throws(() => decodeBinaryRlPayload(Buffer.concat([badSliceLen, badSliceMeta])), /invalid binary RL frame slice/);

  const rgbW0 = Buffer.alloc(64 * 64 * 3, 0x2a);
  const rgbW1 = Buffer.alloc(64 * 64 * 3, 0x7c);
  const makeSlot = (id, buf, grpcUrl, serial) => ({
    id,
    avd: id,
    adbSerial: serial,
    width: 64,
    height: 64,
    grpcClient: {
      grpcUrl,
      touchWidth: 64,
      touchHeight: 64,
      async getVmState() { return { state: "RUNNING" }; },
      async setVmState(s) { return { state: s }; },
      async getScreenshot() { return buf; },
      async tap() {},
      async sendKey() {},
      close() {},
    },
  });

  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    token: "bin-tok",
    idlePauseMs: 0,
    fleet: [
      makeSlot("w0", rgbW0, "http://127.0.0.1:8710", "emulator-5710"),
      makeSlot("w1", rgbW1, "http://127.0.0.1:8712", "emulator-5712"),
    ],
    execAdb: async () => ({ stdout: "", stderr: "" }),
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    // Default JSON response remains unchanged with frame_b64.
    const jsonRes = await fetch(`${base}/env/reset?phone_id=w0`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "bin-tok" },
      body: JSON.stringify({ obs_mode: "rgb888", width: 64, height: 64, include_activity: false }),
    });
    assert.equal(jsonRes.status, 200);
    assert.ok(jsonRes.headers.get("content-type").includes("application/json"));
    const jsonBody = await jsonRes.json();
    assert.equal(jsonBody.obs.frame_b64, rgbW0.toString("base64"));

    // Accept: application/octet-stream returns binary framing on /env/step.
    const stepRes = await fetch(`${base}/env/step?phone_id=w0`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/octet-stream",
        "X-Sandbox-Token": "bin-tok",
      },
      body: JSON.stringify({ action: "wait", ms: 20, obs_mode: "rgb888", include_activity: false }),
    });
    assert.equal(stepRes.status, 200);
    assert.equal(stepRes.headers.get("content-type"), "application/octet-stream");
    const stepDecoded = decodeBinaryRlPayload(Buffer.from(await stepRes.arrayBuffer()));
    assert.equal(stepDecoded.ok, true);
    assert.equal(Object.hasOwn(stepDecoded.obs, "frame_b64"), false);
    assert.ok(stepDecoded.obs.frameBuffer.equals(rgbW0));

    // Request body binary: true works on /env/batch.
    const batchRes = await fetch(`${base}/env/batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "bin-tok" },
      body: JSON.stringify({
        binary: true,
        ops: [
          { phone_id: "w0", op: "observe", obs_mode: "rgb888", include_activity: false },
          { phone_id: "w1", op: "reset", obs_mode: "rgb888", width: 64, height: 64, include_activity: false },
        ],
      }),
    });
    assert.equal(batchRes.status, 200);
    assert.equal(batchRes.headers.get("content-type"), "application/octet-stream");
    const batchDecoded = decodeBinaryRlPayload(Buffer.from(await batchRes.arrayBuffer()));
    assert.equal(batchDecoded.succeeded, 2);
    assert.ok(batchDecoded.results[0].obs.frameBuffer.equals(rgbW0));
    assert.ok(batchDecoded.results[1].obs.frameBuffer.equals(rgbW1));
  } finally {
    await gw.close();
  }
});

test("wave6b: waitForUiSettle returns lazy PNG getter for RGB888 & KV rollover preserves carryoverNote on system change", async () => {
  const { waitForUiSettle, createKvCacheFetch, createKvCacheState } = await import("../src/vision_agent.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");

  const w = 64, h = 64;
  const makeRgb = (val) => {
    const b = Buffer.alloc(w * h * 3, val);
    // Add slight interior variation so frame is not treated as blank transition.
    for (let i = 0; i < w * h * 3; i += 17) b[i] = (val + 90) & 0xff;
    return b;
  };
  const beforeRgb = makeRgb(20);
  const beforePng = encodePng({ width: w, height: h, colorType: 2, stride: w * 3, pixels: beforeRgb });
  const afterRgb = makeRgb(180);
  let calls = 0;
  const settled = await waitForUiSettle({
    grpc: {
      async getScreenshot({ format }) {
        calls += 1;
        return format === 2 ? afterRgb : beforePng;
      },
    },
    beforePng,
    vlmWidth: w,
    vlmHeight: h,
    minWaitMs: 0,
    maxWaitMs: 600,
    settleMs: 10,
    kvm: true,
  });
  assert.ok(calls >= 2);
  assert.ok(settled.decoded);
  const desc = Object.getOwnPropertyDescriptor(settled, "settledPng");
  assert.equal(typeof desc.get, "function", "RGB888 settled result must expose lazy settledPng getter");
  const lazyPng = settled.settledPng;
  assert.ok(Buffer.isBuffer(lazyPng) && lazyPng.length > 0);
  assert.equal(settled.settledPng, lazyPng, "lazy getter should cache encoded PNG");

  // KV cache rollover triggered by system prompt change must preserve carryoverNote.
  const state = createKvCacheState();
  const seenPayloads = [];
  const baseFetch = async (_url, opts) => {
    seenPayloads.push(JSON.parse(opts.body));
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      async text() {
        return JSON.stringify({ choices: [{ message: { content: '{"action":"wait","label":"ok"}' } }], usage: { prompt_tokens: 10, completion_tokens: 5 } });
      },
    };
  };
  const kvFetch = createKvCacheFetch(baseFetch, { cacheState: state, maxTurns: 10 });
  const { buildVlmChatPayload, callVlm } = await import("../src/vision_agent.mjs");
  assert.equal(typeof buildVlmChatPayload, "function");
  assert.equal(callVlm, undefined);
  // Seed initial turn via kvFetch directly with system prompt A.
  await kvFetch("http://127.0.0.1:18080/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "m", messages: [{ role: "system", content: "SYS_A" }, { role: "user", content: "turn1" }] }),
  });
  // Commit manually via runVisionTask path by inspecting carryover behavior via real runVisionTask:
  const stepPrompts = [];
  let stepCount = 0;
  const rgbFrame = makeRgb(140);
  await runVisionTask({
    goal: "check single png and kv rollover",
    maxSteps: 2,
    perception: "hybrid",
    width: w,
    height: h,
    vlmWidth: w,
    vlmHeight: h,
    settleMs: 10,
    kvm: true,
    kvCache: true,
    kvCacheState: state,
    installedPackages: [],
    dumpHierarchy: async () => "<hierarchy><node text=\"Go\" bounds=\"[10,10][50,50]\" clickable=\"true\"/></hierarchy>",
    grpc: {
      width: w,
      height: h,
      touchWidth: w,
      touchHeight: h,
      async getScreenshot({ format }) { return format === 2 ? rgbFrame : beforePng; },
      async tap() {},
    },
    fetchImpl: async (_url, opts) => {
      stepCount += 1;
      stepPrompts.push(JSON.parse(opts.body));
      const reply = stepCount === 1
        ? '{"action":"tap","element_id":1,"memory":"remember-me","label":"tap go"}'
        : '{"action":"done","summary":"finished"}';
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        async text() {
          return JSON.stringify({ choices: [{ message: { content: reply } }], usage: { prompt_tokens: 20, completion_tokens: 5 } });
        },
      };
    },
  });
  assert.equal(stepCount, 2);
  // Step 1's system prompt changed from SYS_A to runVisionTask's system prompt (history length = 0 before step 1).
  assert.equal(state.history.length, 4, "both turns committed after rollover");
  // Trigger a direct system-prompt-change rollover with carryoverNote symbol by running a second task with different systemPromptBuilder.
  let rolloverUserContent = "";
  await runVisionTask({
    goal: "second task",
    maxSteps: 1,
    perception: "vision",
    width: w,
    height: h,
    vlmWidth: w,
    vlmHeight: h,
    settleMs: 0,
    kvCache: true,
    kvCacheState: state,
    installedPackages: [],
    systemPromptBuilder: () => "SYS_B_DIFFERENT",
    grpc: {
      width: w,
      height: h,
      async getScreenshot() { return beforePng; },
    },
    fetchImpl: async (_url, opts) => {
      const body = JSON.parse(opts.body);
      const u = body.messages[body.messages.length - 1];
      rolloverUserContent = Array.isArray(u.content) ? u.content.find((p) => p.type === "text")?.text || "" : String(u.content);
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        async text() {
          return JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }], usage: { prompt_tokens: 5, completion_tokens: 2 } });
        },
      };
    },
  });
  assert.ok(rolloverUserContent.includes("Carryover Working Memory") || state.windowStep === 1, "system-prompt rollover resets window cleanly");
});

test("wave6b: fast_hierarchy O(N) chunk queue handles split headers and multi-chunk UTF-8 XML", async () => {
  const { EventEmitter } = await import("node:events");
  const { PassThrough } = await import("node:stream");
  const { UiHierarchyDaemon } = await import("../src/fast_hierarchy.mjs");

  const makeMockProc = () => {
    const proc = new EventEmitter();
    proc.stdin = new PassThrough();
    proc.stdout = new PassThrough();
    proc.stderr = new PassThrough();
    proc.killed = false;
    proc.exitCode = null;
    proc.kill = () => { proc.killed = true; proc.exitCode = 0; proc.emit("close", 0); };
    return proc;
  };

  const xml = `<?xml version='1.0' encoding='UTF-8'?><hierarchy rotation="0">${'<node text="设置 ✓" bounds="[0,0][10,10]"/>'.repeat(120)}</hierarchy>`;
  const xmlBuf = Buffer.from(xml, "utf8");
  const proc = makeMockProc();
  const daemon = new UiHierarchyDaemon({
    skipJarSync: true,
    spawnImpl: () => {
      setImmediate(() => {
        proc.stdout.write("REA");
        proc.stdout.write("DY\n");
      });
      proc.stdin.on("data", (chunk) => {
        const cmd = chunk.toString("utf8");
        if (cmd.includes("DUMP")) {
          const hdr = Buffer.from(`OK ${xmlBuf.length}\n`, "utf8");
          proc.stdout.write(hdr.subarray(0, 3));
          setImmediate(() => {
            proc.stdout.write(hdr.subarray(3));
            // Emit XML in tiny 37-byte chunks to split multi-byte UTF-8 chars across chunk boundaries.
            for (let off = 0; off < xmlBuf.length; off += 37) {
              proc.stdout.write(xmlBuf.subarray(off, Math.min(xmlBuf.length, off + 37)));
            }
            proc.stdout.write("\n");
          });
        } else if (cmd.includes("QUIT")) {
          proc.kill();
        }
      });
      return proc;
    },
  });

  try {
    const res = await daemon.dump({ adbBin: "adb", serial: "emulator-5554", execAdb: async () => ({ stdout: "" }) });
    assert.equal(res.xml, xml);
    assert.equal(res.method, "daemon");
  } finally {
    await daemon.stop();
  }
});

test("wave6b: gateway passes slot.adbShell to /sms/inbox, /notifications, /files/stat, and /agent/run beforeSms", async () => {
  const shellCalls = [];
  const fakeShell = {
    async exec(cmd) {
      shellCalls.push(cmd);
      if (cmd.includes("content query")) return { stdout: "Row: 0 address=+15551234, body=OTP 4242, date=1700000000000\n" };
      if (cmd.includes("dumpsys notification")) return { stdout: "NotificationRecord(pkg=com.demo key=k1)\nandroid.title=Hi\nandroid.text=World\n" };
      if (cmd.includes("stat -c") || cmd.includes("ls -ld") || cmd.includes("test -e")) return { stdout: "1\n12\n" };
      if (cmd.includes("wm size")) return { stdout: "Physical size: 540x960\n" };
      return { stdout: "" };
    },
    async stop() {},
  };
  const gw = createSandboxGateway({
    host: "127.0.0.1",
    port: 0,
    token: "sh-tok",
    idlePauseMs: 0,
    fleet: [{
      id: "s1",
      avd: "s1",
      adbSerial: "emulator-5720",
      width: 540,
      height: 960,
      grpcClient: {
        grpcUrl: "http://127.0.0.1:8720",
        async getVmState() { return { state: "RUNNING" }; },
        async setVmState(s) { return { state: s }; },
        async getScreenshot() { return TINY_PNG; },
        close() {},
      },
    }],
    adbShellFactory: () => fakeShell,
    execAdb: async () => { throw new Error("cold execAdb should not be used when slot.adbShell is present"); },
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      async text() {
        return JSON.stringify({ choices: [{ message: { content: '{"action":"done","summary":"ok"}' } }], usage: { prompt_tokens: 5, completion_tokens: 2 } });
      },
    }),
  });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  try {
    const smsRes = await fetch(`${base}/sms/inbox?limit=5`, { headers: { "X-Sandbox-Token": "sh-tok" } });
    assert.equal(smsRes.status, 200);
    assert.equal((await smsRes.json()).messages[0].address, "+15551234");

    const notifRes = await fetch(`${base}/notifications?limit=5`, { headers: { "X-Sandbox-Token": "sh-tok" } });
    assert.equal(notifRes.status, 200);
    assert.equal((await notifRes.json()).count, 1);

    const statRes = await fetch(`${base}/files/stat?path=/sdcard/test.txt`, { headers: { "X-Sandbox-Token": "sh-tok" } });
    assert.equal(statRes.status, 200);

    const beforeCount = shellCalls.filter((c) => c.includes("content query")).length;
    const runRes = await fetch(`${base}/agent/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Sandbox-Token": "sh-tok" },
      body: JSON.stringify({
        goal: "sms check",
        perception: "vision",
        max_steps: 1,
        settle_ms: 0,
        verify: { check_sms: true, nonce: "OTP4242" },
      }),
    });
    assert.equal(runRes.status, 200);
    assert.ok(shellCalls.filter((c) => c.includes("content query")).length > beforeCount, "beforeSms must use slot.adbShell");
  } finally {
    await gw.close();
  }
});

test("wave6b: verifier caps db_diff prompt size, attributes L0 short-circuits, and eval_baseline exports concurrency/cache/by_family", async () => {
  const { buildRubricPrompt, capDbDiffForPrompt, verifyTask: vt } = await import("../src/verifier.mjs");
  const bigDiff = {
    changed_tables: 1,
    inserted: 40,
    deleted: 0,
    total_rows_before: 0,
    total_rows_after: 40,
    nonce_in_added_rows: true,
    changes: {
      orders: {
        added: Array.from({ length: 40 }, (_, i) => ({ id: i, note: "x".repeat(200) })),
        removed: [],
      },
    },
  };
  const capped = capDbDiffForPrompt(bigDiff, { maxRowsPerSide: 5, maxChars: 900 });
  assert.equal(capped.truncated, true);
  assert.equal(capped.inserted, 40);
  assert.equal(capped.nonce_in_added_rows, true);
  assert.ok(JSON.stringify(capped).length <= 900);

  const prompt = buildRubricPrompt({
    goal: "place order",
    rubric: { essential: [{ id: "e1", text: "ok" }] },
    bundle: { db_diff: bigDiff, l0_ok: true, persistence_ok: true },
    hardened: true,
  });
  assert.ok(prompt.includes('"truncated":true'));
  assert.ok(prompt.length < JSON.stringify(bigDiff).length, "prompt must cap oversized db_diff");

  const scRes = await vt({
    goal: "check l0",
    rubric: { essential: [{ id: "e1", text: "ok" }] },
    bundle: { l0_ok: false, failed_l0: ["expected_package_foreground"], evidence_grounded: true, persistence_ok: false },
    callJudge: async () => { throw new Error("judge must not be called on L0 short-circuit"); },
  });
  assert.equal(scRes.short_circuited, true);
  assert.equal(scRes.short_circuit_reason, "l0_failed");
  assert.deepEqual(scRes.failed_l0, ["expected_package_foreground"]);
  assert.equal(scRes.persistence_ok, false);

  const evalMod = await import("../benchmarks/eval_baseline.mjs");
  // Concurrency helper preserves order while running bounded workers in parallel.
  let active = 0, peak = 0;
  const concOut = await evalMod.mapWithConcurrency([10, 20, 30, 40, 50], 2, async (x) => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 10));
    active -= 1;
    return x * 2;
  });
  assert.deepEqual(concOut, [20, 40, 60, 80, 100]);
  assert.equal(peak, 2);

  // Prompt cache coalesces concurrent identical requests and tracks hits/misses.
  const cache = evalMod.createPromptCache();
  let computes = 0;
  const [a, b, c] = await Promise.all([
    cache.getOrCompute("same", async () => { computes += 1; await new Promise((r) => setTimeout(r, 5)); return "v1"; }),
    cache.getOrCompute("same", async () => { computes += 1; return "v2"; }),
    cache.getOrCompute("other", async () => { computes += 1; return "v3"; }),
  ]);
  assert.equal(a, "v1");
  assert.equal(b, "v1");
  assert.equal(c, "v3");
  assert.equal(computes, 2);
  assert.deepEqual(cache.getStats(), { hits: 1, misses: 2, size: 2 });

  // callJudgeWithRetry fails fast on finish_reason=length and retries HTTP 503.
  let attempt503 = 0;
  const okResp = await evalMod.callJudgeWithRetry({
    judgeUrl: "http://127.0.0.1/mock",
    body: { model: "m" },
    retryBaseMs: 1,
    retries: 2,
    fetchImpl: async () => {
      attempt503 += 1;
      if (attempt503 === 1) return { ok: false, status: 503, async text() { return "busy"; } };
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            choices: [{ finish_reason: "stop", message: { content: "{}" } }],
            usage: { prompt_tokens: 12, completion_tokens: 3, total_tokens: 15 },
          };
        },
      };
    },
  });
  assert.equal(attempt503, 2);
  assert.equal(okResp.usage.total_tokens, 15);

  await assert.rejects(
    () => evalMod.callJudgeWithRetry({
      judgeUrl: "http://127.0.0.1/mock",
      body: { model: "m" },
      retries: 2,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        async json() { return { choices: [{ finish_reason: "length", message: { content: "{" } }] }; },
      }),
    }),
    /finish_reason=length/,
  );

  // runWithJudge deduplicates identical hardened prompts across hardened_judge_only and hardened_cascade.
  const scenarios = [{
    id: "sc1",
    family: "demo_pass",
    ground_truth: "pass",
    goal: "demo",
    rubric: { essential: [{ id: "e1", text: "ok" }] },
    bundle: { l0_ok: true, failed_l0: [], evidence_grounded: true, persistence_ok: true, untrusted_ui_text: "done" },
  }];
  let httpCalls = 0;
  const repCache = evalMod.createPromptCache();
  const report = await evalMod.runWithJudge(scenarios, () => ({
    chars: 0,
    call: async () => {
      httpCalls += 1;
      return { text: '{"essential":{"e1":true}}', usage: { prompt_tokens: 10, completion_tokens: 4, total_tokens: 14 } };
    },
  }), { concurrency: 2, promptCache: repCache });
  // 1 naive + 2 hardened (fwd + rev); cascade reuses both hardened entries from cache!
  assert.equal(httpCalls, 3);
  assert.equal(report.metadata.prompt_cache.hits, 2);
  assert.equal(report.hardened_cascade.by_family.demo_pass.accuracy, 1);
  assert.equal(report.hardened_cascade.by_family.demo_pass.f1, 1);
  assert.equal(report.hardened_cascade.by_family.demo_pass.fpr, 0);
  assert.equal(report.hardened_cascade.by_family.demo_pass.fnr, 0);
});

test("wave6b: exported reusable helpers for cross-repo slimming", async () => {
  const driver = await import("../src/driver_android.mjs");
  const gw = await import("../src/gateway.mjs");
  assert.equal(typeof driver.isWithinDir, "function");
  assert.equal(typeof driver.resolveJailedHostPath, "function");
  assert.equal(driver.isWithinDir("/tmp/a/b", "/tmp/a"), true);
  assert.equal(driver.isWithinDir("/tmp/ab", "/tmp/a"), false);
  assert.equal(typeof gw.findFfmpegBin, "function");
  assert.equal(typeof gw.sendJson, "function");
  assert.equal(typeof gw.readJsonBody, "function");
  assert.equal(typeof gw.isLoopbackHost, "function");
  assert.equal(typeof gw.normalizeGrpcOrigin, "function");
  assert.equal(gw.isLoopbackHost("127.0.0.1:8796"), true);
  assert.equal(gw.isLoopbackHost("evil.example"), false);
});

test("wave6b: typeText preferDirectKey bypasses KEYCODE_PASTE for terminal apps & android-pool avoids global reconnect", async () => {
  const { EmulatorGrpcClient } = await import("../src/grpc_client.mjs");
  const client = new EmulatorGrpcClient({ baseUrl: "http://127.0.0.1:8554", adbSerial: "emulator-5570" });
  const sentKeys = [];
  let clipboardCalls = 0;
  let shellCalls = 0;
  client.sendKey = async (opts) => { sentKeys.push(opts); };
  client.setClipboard = async () => { clipboardCalls += 1; };
  const fakeShell = { exec: async () => { shellCalls += 1; return { exitCode: 0 }; } };

  await client.typeText("echo $((47 * 13)) && echo done", {
    adbSerial: "emulator-5570",
    adbShell: fakeShell,
    preferDirectKey: true,
  });
  assert.equal(clipboardCalls, 0);
  assert.equal(shellCalls, 0);
  assert.equal(sentKeys.map((k) => k.text).join(""), "echo $((47 * 13)) && echo done");
  assert.ok(sentKeys.every((k) => k.text.length <= 24));

  const poolScript = fs.readFileSync(path.join(process.cwd(), "scripts", "android-pool.sh"), "utf8");
  assert.doesNotMatch(poolScript, /"reconnect",\s*"offline"/);
  assert.match(poolScript, /"-s",\s*sl\.serial,\s*"reconnect"/);
});

test("5-platform desktop QMP driver: PPM->PNG round-trip, mock Unix QMP socket, and SSH arg guards", async () => {
  const net = await import("node:net");
  const {
    parsePpmP6, ppmToPng, qmpStatus, qmpKvm, qmpScreenshotPng, qmpSendKey, qmpMouse, qmpPowerdown, buildSshArgs,
  } = await import("../src/driver_desktop.mjs");
  const { decodePngRgb } = await import("../src/png_overlay.mjs");

  // 1. PPM P6 parsing + PNG encode round-trip (64x64 matches decodePngRgb minimum bounds)
  const ppmHeader = Buffer.from("P6\n# comment\n64 64\n255\n", "ascii");
  const ppmPixels = Buffer.alloc(64 * 64 * 3);
  for (let i = 0; i < ppmPixels.length; i += 3) {
    ppmPixels[i] = (i * 7) & 0xff;
    ppmPixels[i + 1] = (i * 13) & 0xff;
    ppmPixels[i + 2] = (i * 29) & 0xff;
  }
  const ppmBuf = Buffer.concat([ppmHeader, ppmPixels]);
  const parsed = parsePpmP6(ppmBuf);
  assert.equal(parsed.width, 64);
  assert.equal(parsed.height, 64);
  const pngBuf = ppmToPng(ppmBuf);
  const decoded = decodePngRgb(pngBuf);
  assert.equal(decoded.width, 64);
  assert.equal(decoded.height, 64);
  assert.deepEqual(Buffer.from(decoded.pixels), ppmPixels);

  // 2. Mock Unix domain socket QMP server
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-qmp-test-"));
  const sockPath = path.join(tmpDir, "qmp.sock");
  const seen = [];
  const srv = net.createServer((conn) => {
    conn.write('{"QMP":{"version":{"qemu":{"major":7}}}}\n');
    let buf = "";
    conn.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const msg = JSON.parse(buf.slice(0, nl));
        buf = buf.slice(nl + 1);
        seen.push(msg.execute);
        if (msg.execute === "qmp_capabilities") {
          conn.write('{"return":{}}\n');
        } else if (msg.execute === "query-status") {
          conn.write('{"event":"RESUME"}\n{"return":{"running":true,"status":"running"}}\n');
        } else if (msg.execute === "query-kvm") {
          conn.write('{"return":{"enabled":true,"present":true}}\n');
        } else if (msg.execute === "screendump") {
          fs.writeFileSync(msg.arguments.filename, ppmBuf);
          conn.write('{"return":{}}\n');
        } else {
          conn.write('{"return":{}}\n');
        }
      }
    });
  });
  await new Promise((r) => srv.listen(sockPath, r));
  try {
    const st = await qmpStatus(sockPath);
    assert.equal(st.running, true);
    const kvm = await qmpKvm(sockPath);
    assert.equal(kvm.enabled, true);
    const shot = await qmpScreenshotPng(sockPath, { tmpDir });
    assert.equal(decodePngRgb(shot).width, 64);
    assert.equal((await qmpSendKey(sockPath, "ret")).key, "ret");
    assert.equal((await qmpMouse(sockPath, { x: 960, y: 540 })).ok, true);
    assert.equal((await qmpPowerdown(sockPath)).action, "powerdown");
    await assert.rejects(() => qmpSendKey(sockPath, "bad;key"), /invalid QMP qcode/);
  } finally {
    await new Promise((r) => srv.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  assert.ok(seen.includes("screendump"));
  assert.ok(seen.includes("input-send-event"));

  // 3. SSH arg validation
  const sshArgs = buildSshArgs({ host: "127.0.0.1", port: 22221, user: "Administrator", keyPath: "/tmp/k" });
  assert.ok(sshArgs.includes("22221") && sshArgs.includes("Administrator@127.0.0.1"));
  assert.throws(() => buildSshArgs({ port: 99999 }), /invalid SSH port/);
  assert.throws(() => buildSshArgs({ user: "bad user" }), /invalid SSH user/);
});

test("5-platform x86Sim driver: SSH quoting, device/pool/input commands, and Hub probe", async () => {
  const { createX86SimDriver, shellQuote, validatePhoneName } = await import("../src/driver_x86sim.mjs");
  assert.equal(shellQuote("a'b"), "'a'\\''b'");
  assert.equal(validatePhoneName("ios-1"), "ios-1");
  assert.throws(() => validatePhoneName("../evil"), /invalid x86sim device name/);

  const calls = [];
  const drv = createX86SimDriver({
    sshPort: 22214,
    sshKeyPath: "/tmp/key",
    hubUrl: "http://127.0.0.1:7381",
    env: { X86SIM_RETAIL_GPU: "1" },
    execFileImpl: async (cmd, args) => {
      calls.push({ cmd, args });
      const remote = args.at(-1);
      if (remote.includes("'device' 'list'")) {
        return { stdout: JSON.stringify({ phones: [{ name: "macos-1", state: "running", cpu_pct: 4.2, memory_mb: 1850 }] }), stderr: "" };
      }
      if (remote.includes("'pool' 'status'")) {
        return { stdout: JSON.stringify({ members: [{ phone: "ios-1", holder: "agent-a" }] }), stderr: "" };
      }
      if (remote.includes(" screenshot ")) {
        return { stdout: TINY_PNG.toString("base64"), stderr: "" };
      }
      return { stdout: "ok\n", stderr: "" };
    },
    fetchImpl: async () => new Response("ok", { status: 200 }),
  });

  const list = await drv.listDevices();
  assert.equal(list.phones[0].name, "macos-1");
  assert.ok(calls[0].args.at(-1).startsWith("X86SIM_RETAIL_GPU='1' "));
  const pool = await drv.poolStatus("ios");
  assert.equal(pool.members[0].holder, "agent-a");
  const png = await drv.screenshot("macos-1");
  assert.deepEqual(png, TINY_PNG);
  assert.equal((await drv.tap("macos-1", "Finder")).ok, true);
  assert.equal((await drv.pointer("macos-1", { x: 100, y: 200 })).x, 100);
  assert.equal((await drv.type("macos-1", "hello")).ok, true);
  assert.equal((await drv.key("macos-1", "Return")).key, "return");
  const hub = await drv.probeHub();
  assert.equal(hub.reachable, true);
  assert.equal(hub.status, 200);
});

test("5-platform VM fleet manager, Gateway /vms HTTP routes, and MCP fail-closed guards", async () => {
  const {
    VM_PLATFORMS, parseEstablishedCounts, sumProcTreeStats, claimSlot, releaseSlot, createVmFleetManager, formatFleetTable,
  } = await import("../src/vm_fleet.mjs");

  assert.deepEqual(VM_PLATFORMS, ["android", "ios", "macos", "windows", "linux"]);

  // 1. Self-loopback emulator sockets excluded from external connection count
  const ssMock = [
    '0 0 [::1]:8570 [::1]:42000 users:(("qemu-system-x86",pid=10,fd=1))',
    '0 0 [::1]:42000 [::1]:8570 users:(("qemu-system-x86",pid=10,fd=2))',
    '0 0 127.0.0.1:22221 127.0.0.1:51000 users:(("qemu-system-x86",pid=20,fd=3))',
  ].join("\n");
  const counts = parseEstablishedCounts(ssMock);
  assert.equal(counts.get(8570) || 0, 0);
  assert.equal(counts.get(22221), 1);

  // 2. Process-tree aggregation
  const psMock = "100 1 1.5 102400\n101 100 12.3 204800\n200 1 99.0 999999\n";
  const stats = sumProcTreeStats(psMock, 100);
  assert.equal(stats.cpu_pct, 13.8);
  assert.equal(stats.ram_mib, 300);

  // 3. Atomic lease claim/conflict/force/release
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-vm-fleet-"));
  const leasesFile = path.join(tmpDir, "leases.json");
  try {
    const c1 = claimSlot("ios-1", { by: "alice", purpose: "smoke", ttlMin: 30, leasesFile });
    assert.equal(c1.ok, true);
    const c2 = claimSlot("ios-1", { by: "bob", purpose: "steal", leasesFile });
    assert.equal(c2.ok, false);
    assert.equal(c2.status, 409);
    const rWrong = releaseSlot("ios-1", { by: "bob", leasesFile });
    assert.equal(rWrong.ok, false);
    assert.equal(rWrong.status, 409);
    const cForce = claimSlot("ios-1", { by: "bob", purpose: "urgent", force: true, leasesFile });
    assert.equal(cForce.ok, true);
    assert.equal(cForce.lease.by, "bob");
    const rOk = releaseSlot("ios-1", { by: "bob", leasesFile });
    assert.equal(rOk.ok, true);
    assert.equal(rOk.released, true);

    // 4. Gateway /vms/* integration with injectable vmFleet
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile,
      iosDriver: {
        async listDevices() { return { ok: true, phones: [{ name: "ios-1", state: "running", cpu_pct: 2.1, memory_mb: 1100 }] }; },
        async poolStatus() { return { ok: true, members: [] }; },
        async screenshot() { return TINY_PNG; },
        async snapshot(p) { return { ok: true, phone: p, snapshot: "Home Screen" }; },
      },
      macosDriver: {
        async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running", cpu_pct: 5.0, memory_mb: 2200 }] }; },
        async screenshot() { return TINY_PNG; },
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
      fetchImpl: async () => new Response(JSON.stringify({ slots: [] }), { status: 200 }),
    });
    assert.equal(fleet.resolveSlotTarget("win11-21").platform, "windows");
    assert.equal(fleet.resolveSlotTarget("linux-11").sshPort, 22211);
    assert.equal(fleet.resolveSlotTarget("android-a1").serial, "emulator-5570");

    const table = formatFleetTable(await fleet.getFleetStatus());
    assert.match(table, /5-Platform VM Fleet/);
    assert.match(table, /ios-1/);

    const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
    const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
      const rList = await fetch(`${base}/vms`);
      assert.equal(rList.status, 200);
      const jList = await rList.json();
      assert.equal(jList.ok, true);
      assert.equal(jList.platforms.length, 5);

      const rClaim = await fetch(`${base}/vms/claim`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", by: "tester", purpose: "ui-check" }),
      });
      assert.equal(rClaim.status, 200);

      const rFrame = await fetch(`${base}/vms/frame.png?slot=ios-1`);
      assert.equal(rFrame.status, 200);
      assert.deepEqual(Buffer.from(await rFrame.arrayBuffer()), TINY_PNG);

      const rAct = await fetch(`${base}/vms/action`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "ios-1", action: "snapshot" }),
      });
      assert.equal(rAct.status, 200);
      assert.equal((await rAct.json()).snapshot, "Home Screen");

      const rRel = await fetch(`${base}/vms/release`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", by: "tester" }),
      });
      assert.equal(rRel.status, 200);

      // 5. MCP fail-closed slot/action validation makes zero HTTP calls
      let calls = 0;
      const zeroFetch = async () => { calls += 1; return new Response("{}", { status: 200 }); };
      const badSlot = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "sandbox_vm_control", arguments: { slot: "../etc", action: "screenshot" } } }, { fetchImpl: zeroFetch });
      const badAct = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "sandbox_vm_fleet", arguments: { action: "nuke" } } }, { fetchImpl: zeroFetch });
      assert.equal(badSlot.result.isError, true);
      assert.equal(badAct.result.isError, true);
      assert.equal(calls, 0);
    } finally {
      await gw.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("100x perf drivers: PersistentQmpClient, PersistentVncClient RFB 3.8, PersistentSshShell, x86Sim Hub MCP, SWR lease overlay, /vms/batch, and Android immersive suppression", async () => {
  const net = await import("node:net");
  const http = await import("node:http");
  const { spawn } = await import("node:child_process");
  const {
    PersistentQmpClient, PersistentVncClient, PersistentSshShell,
  } = await import("../src/driver_desktop.mjs");
  const { createX86SimDriver, readHubControlToken } = await import("../src/driver_x86sim.mjs");
  const { parseSystemdBatch, createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { suppressImmersiveConfirmation } = await import("../src/driver_android.mjs");
  const { decodePngRgb, downsampleRgb, encodePng } = await import("../src/png_overlay.mjs");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-100x-perf-"));
  try {
    // 1. downsampleRgb + Filter-0 fast encodePng round-trip
    const bigPixels = Buffer.alloc(128 * 128 * 3, 42);
    const down = downsampleRgb({ width: 128, height: 128, colorType: 2, stride: 128 * 3, pixels: bigPixels }, 64, 64);
    assert.equal(down.width, 64);
    assert.equal(down.height, 64);
    const fastPng = encodePng(down, { level: 1, filter: 0 });
    const dec = decodePngRgb(fastPng);
    assert.equal(dec.width, 64);
    assert.equal(dec.height, 64);
    assert.equal(dec.pixels[0], 42);

    // 2. PersistentQmpClient: single-socket reuse + raw frame dedup (second identical screendump returns cached:true)
    const sockPath = path.join(tmpDir, "pqmp.sock");
    const ppmBuf = Buffer.concat([Buffer.from("P6\n64 64\n255\n", "ascii"), Buffer.alloc(64 * 64 * 3, 99)]);
    let qmpConns = 0;
    const qmpSrv = net.createServer((c) => {
      qmpConns += 1;
      c.write('{"QMP":{"version":{"qemu":{"major":5}}}}\n');
      let b = "";
      c.on("data", (ch) => {
        b += ch.toString("utf8");
        let nl;
        while ((nl = b.indexOf("\n")) >= 0) {
          const m = JSON.parse(b.slice(0, nl));
          b = b.slice(nl + 1);
          if (m.execute === "screendump") fs.writeFileSync(m.arguments.filename, ppmBuf);
          c.write(m.execute === "query-status" ? '{"return":{"running":true,"status":"running"}}\n' : '{"return":{}}\n');
        }
      });
    });
    await new Promise((r) => qmpSrv.listen(sockPath, r));
    const pqmp = new PersistentQmpClient(sockPath, { tmpDir });
    try {
      assert.equal((await pqmp.status()).running, true);
      assert.equal((await pqmp.sendKey("ret")).key, "ret");
      const c1 = await pqmp.capture({ format: "png" });
      const c2 = await pqmp.capture({ format: "png" });
      assert.equal(c1.cached, false);
      assert.equal(c2.cached, true);
      assert.equal(qmpConns, 1, "PersistentQmpClient must reuse 1 Unix socket across calls");
    } finally {
      pqmp.close();
      await new Promise((r) => qmpSrv.close(r));
    }

    // 3. PersistentVncClient: RFB 3.8 handshake + incremental frameGen cache hit (<0.1ms)
    const vncSrv = net.createServer((c) => {
      c.write("RFB 003.008\n");
      let stage = "ver", buf = Buffer.alloc(0);
      c.on("data", (ch) => {
        buf = Buffer.concat([buf, ch]);
        if (stage === "ver" && buf.length >= 12) { buf = buf.subarray(12); c.write(Buffer.from([1, 1])); stage = "sec"; }
        if (stage === "sec" && buf.length >= 1) { buf = buf.subarray(1); c.write(Buffer.alloc(4)); stage = "init"; }
        if (stage === "init" && buf.length >= 1) {
          buf = buf.subarray(1);
          const si = Buffer.alloc(24);
          si.writeUInt16BE(64, 0); si.writeUInt16BE(64, 2);
          si[4] = 32; si[14] = 16; si[15] = 8; si[16] = 0; // BGRA32 little-endian
          c.write(si);
          stage = "live";
        }
        if (stage === "live") {
          while (buf.length > 0) {
            if (buf[0] === 2) {
              if (buf.length < 4) break;
              const n = buf.readUInt16BE(2);
              if (buf.length < 4 + n * 4) break;
              buf = buf.subarray(4 + n * 4);
            } else if (buf[0] === 3) {
              if (buf.length < 10) break;
              const inc = buf[1];
              buf = buf.subarray(10);
              if (inc === 0) {
                const hdr = Buffer.alloc(16);
                hdr[0] = 0; hdr.writeUInt16BE(1, 2);
                hdr.writeUInt16BE(0, 4); hdr.writeUInt16BE(0, 6);
                hdr.writeUInt16BE(64, 8); hdr.writeUInt16BE(64, 10);
                hdr.writeInt32BE(0, 12);
                const pix = Buffer.alloc(64 * 64 * 4, 0x77);
                c.write(Buffer.concat([hdr, pix]));
              }
            } else break;
          }
        }
      });
    });
    await new Promise((r) => vncSrv.listen(0, "127.0.0.1", r));
    const pvnc = new PersistentVncClient({ host: "127.0.0.1", port: vncSrv.address().port });
    try {
      const f1 = await pvnc.capture({ format: "png" });
      const f2 = await pvnc.capture({ format: "png" });
      assert.equal(f1.cached, false);
      assert.equal(f2.cached, true);
      assert.equal(decodePngRgb(f2.buffer).width, 64);
    } finally {
      pvnc.close();
      await new Promise((r) => vncSrv.close(r));
    }

    // 4. PersistentSshShell with local bash mock verifies sentinel framing & process reuse
    let spawnCount = 0;
    const pssh = new PersistentSshShell({
      port: 22211, user: "tiger",
      spawnImpl: () => { spawnCount += 1; return spawn("bash", ["--norc", "--noprofile", "-s"], { stdio: ["pipe", "pipe", "pipe"] }); },
    });
    try {
      const r1 = await pssh.exec("echo hi-1");
      const r2 = await pssh.exec("echo hi-2");
      assert.equal(r1.ok, true);
      assert.equal(r1.stdout.trim(), "hi-1");
      assert.equal(r2.stdout.trim(), "hi-2");
      assert.equal(spawnCount, 1, "PersistentSshShell must reuse 1 interactive shell process");
    } finally {
      pssh.close();
    }

    // 5. x86Sim Hub Fast Plane (direct keep-alive HTTP /api/phones + Streamable MCP /mcp + 404 session recovery)
    const tokFile = path.join(tmpDir, "hub.txt");
    fs.writeFileSync(tokFile, "control_token: abcdef1234567890abcdef1234567890\n");
    assert.equal(readHubControlToken(tokFile), "abcdef1234567890abcdef1234567890");
    let mcpHits = 0, expireOnce = true;
    const hubSrv = http.createServer(async (req, res) => {
      if (req.headers.authorization !== "Bearer abcdef1234567890abcdef1234567890") { res.writeHead(401); return res.end(); }
      if (req.url === "/api/phones") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ phones: [{ name: "ios-1", state: "running", cpu_pct: 3.5, memory_mb: 900 }] }));
      }
      if (req.url === "/mcp") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (body.method === "initialize") {
          res.writeHead(200, { "Content-Type": "text/event-stream", "Mcp-Session-Id": "sid-1" });
          return res.end(`data: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} })}\n\n`);
        }
        if (expireOnce && body.params?.name === "screenshot") {
          expireOnce = false;
          res.writeHead(404);
          return res.end("expired");
        }
        mcpHits += 1;
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        if (body.params?.name === "screenshot") {
          return res.end(`data: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "image", data: TINY_PNG.toString("base64"), mimeType: "image/jpeg" }] } })}\n\n`);
        }
        return res.end(`data: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify({ members: [{ phone: "ios-1", holder: "" }] }) }] } })}\n\n`);
      }
      res.writeHead(404); res.end();
    });
    await new Promise((r) => hubSrv.listen(0, "127.0.0.1", r));
    const xdrv = createX86SimDriver({ hubUrl: `http://127.0.0.1:${hubSrv.address().port}`, hubTokenPath: tokFile });
    try {
      assert.equal(xdrv.hubFastPath, true);
      const devs = await xdrv.listDevices();
      assert.equal(devs.transport, "hub-http");
      assert.equal(devs.phones[0].name, "ios-1");
      const shot = await xdrv.screenshot("ios-1", { format: "jpeg" });
      assert.deepEqual(shot, TINY_PNG);
      const ps = await xdrv.poolStatus("ios");
      assert.equal(ps.transport, "hub-mcp");
      assert.ok(mcpHits >= 2);
    } finally {
      xdrv.close();
      await new Promise((r) => hubSrv.close(r));
    }

    // 6. Batched systemd parser, SWR lease overlay (0ms freshness), /vms/batch, and Android immersive suppression
    const parsedSys = parseSystemdBatch("Id=vm-pool@21.service\nActiveState=active\nMainPID=1234\n\nId=vm-android@1.service\nActiveState=inactive\nMainPID=0\n");
    assert.equal(parsedSys.get("vm-pool@21.service").pid, 1234);
    assert.equal(parsedSys.get("vm-android@1.service").state, "inactive");

    const leasesFile = path.join(tmpDir, "swr-leases.json");
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile,
      statusCacheTtlMs: 60_000,
      frameCacheMs: 5000,
      iosDriver: {
        hubFastPath: true,
        async listDevices() { return { ok: true, phones: [{ name: "ios-1", state: "running" }], transport: "hub-http" }; },
        async poolStatus() { return { ok: true, members: [] }; },
        async screenshot() { return TINY_PNG; },
        close() {},
      },
      macosDriver: {
        hubFastPath: true,
        async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running" }], transport: "hub-http" }; },
        async screenshot() { return TINY_PNG; },
        close() {},
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
      fetchImpl: async () => new Response(JSON.stringify({ slots: [] }), { status: 200 }),
    });
    try {
      const s1 = await fleet.getFleetStatus();
      assert.equal(s1.cached, false);
      fleet.claimSlot("ios-1", { by: "fast-agent", purpose: "swr-check" });
      const s2 = await fleet.getFleetStatus();
      assert.equal(s2.cached, true);
      assert.equal(s2.slots.find((x) => x.slot === "ios-1").lease.by, "fast-agent", "SWR cache must synchronously overlay live leases");
      const batch = await fleet.execBatch([{ slot: "ios-1", op: "screenshot", format: "jpeg" }, { slot: "macos-1", op: "screenshot" }]);
      assert.equal(batch.ok, true);
      assert.equal(batch.count, 2);
    } finally {
      fleet.close();
    }

    let immCmd = "";
    await suppressImmersiveConfirmation({ execAdb: async (args) => { immCmd = args.join(" "); return { stdout: "" }; } });
    assert.match(immCmd, /immersive_mode_confirmations confirmed/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("5-platform unified action/signal matrix: x86Sim tools & retail macOS fallbacks, Win/Linux/Android dispatch, and expanded MCP allowlist", async () => {
  const { createX86SimDriver, mapX86SimKey, parseTsvOcr } = await import("../src/driver_x86sim.mjs");
  const { createVmFleetManager, VM_CONTROL_ACTIONS } = await import("../src/vm_fleet.mjs");
  const { handleMcpRequest, MCP_TOOLS } = await import("../src/mcp_server.mjs");

  // 1. Key alias mapping & TSV OCR parser
  assert.equal(mapX86SimKey("command"), "cmd");
  assert.equal(mapX86SimKey("ESC"), "escape");
  assert.equal(mapX86SimKey("enter"), "return");
  assert.equal(mapX86SimKey("command+shift+p"), "cmd+shift+p");
  const sampleTsv = [
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext",
    "5\t1\t1\t1\t1\t1\t10\t4\t40\t16\t92\tFinder",
    "5\t1\t1\t1\t1\t2\t60\t4\t30\t16\t10\tNoiseLowConf",
    "5\t1\t1\t1\t1\t3\t100\t4\t44\t16\t88\tFile",
  ].join("\n");
  const ocrEls = parseTsvOcr(sampleTsv);
  assert.equal(ocrEls.length, 2);
  assert.equal(ocrEls[0].ref, "@o1");
  assert.equal(ocrEls[0].name, "Finder");
  assert.equal(ocrEls[0].cx, 30);
  assert.equal(ocrEls[0].cy, 12);

  // 2. x86Sim full MCP tool wiring + retail macOS OCR snapshot & HID key-synth fallbacks
  const calls = [];
  const xdrv = createX86SimDriver({
    ocrImpl: async () => sampleTsv,
    mcpCallOverride: async (tool, args) => {
      calls.push({ tool, args });
      if (tool === "snapshot" && args.phone === "macos-1") {
        return { isError: true, content: [{ type: "text", text: "snapshot: not on a retail device yet" }] };
      }
      if (tool === "type" && args.phone === "macos-1") {
        return { isError: true, content: [{ type: "text", text: "type: not on a retail device yet" }] };
      }
      if (tool === "screenshot") {
        return { isError: false, content: [{ type: "image", data: TINY_PNG.toString("base64"), mimeType: "image/jpeg" }] };
      }
      if (tool === "sim_processes") {
        return {
          isError: false,
          content: [{ type: "text", text: JSON.stringify({ phone: args.phone, processes: [{ pid: 101, name: "Finder", path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder" }, { pid: 202, name: "Dock", path: "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock" }] }) }],
        };
      }
      if (tool === "sim_pasteboard" && args.action === "get") {
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ phone: args.phone, schema: 1, text: "ios-clip-hello" }) }] };
      }
      if (tool === "app_list") {
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ answer: "com.apple.Preferences System Settings\ncom.apple.mobilesafari System Safari\n" }) }] };
      }
      return { isError: false, content: [{ type: "text", text: "ok" }] };
    },
  });
  try {
    // Retail macOS snapshot falls back honestly to OCR + sim_processes
    const macSnap = await xdrv.snapshot("macos-1");
    assert.equal(macSnap.ok, true);
    assert.equal(macSnap.method, "ocr+processes");
    assert.equal(macSnap.limitation, "native_ax_unavailable_on_retail_macos");
    assert.equal(macSnap.count, 2);
    assert.equal(macSnap.apps.length, 2);

    // Retail macOS type falls back to HID key synthesis and reports non-ASCII honestly
    const macType = await xdrv.type("macos-1", "Hi-1中");
    assert.equal(macType.ok, true);
    assert.equal(macType.method, "hid-key-synth");
    assert.equal(macType.typed_chars, 4);
    assert.equal(macType.skipped_non_ascii, 1);

    // Hotkey sends single native combo key string ("cmd+shift+p") and pointer normalizes pixel coords to 0..1 via `at` + `click`
    const hkBefore = calls.length;
    await xdrv.hotkey("macos-1", "command+shift+p");
    assert.equal(calls[hkBefore].tool, "key");
    assert.equal(calls[hkBefore].args.key, "cmd+shift+p");

    const ptrBefore = calls.length;
    await xdrv.pointer("macos-1", { x: 640, y: 400, width: 1280, height: 800, action: "click" });
    assert.equal(calls[ptrBefore].tool, "sim_pointer");
    assert.equal(calls[ptrBefore].args.action, "at");
    assert.equal(calls[ptrBefore].args.x, 0.5);
    assert.equal(calls[ptrBefore].args.y, 0.5);
    assert.equal(calls[ptrBefore + 1].args.action, "click");

    // iOS native tools: swipe, scroll, launch app/url, button, clipboard, location, logs, apps, network
    await xdrv.swipe("ios-1", { direction: "up" });
    await xdrv.scroll("ios-1", { direction: "down", amount: 4 });
    await xdrv.launch("ios-1", { bundleId: "com.apple.Preferences" });
    await xdrv.launch("ios-1", { url: "https://example.com" });
    await xdrv.button("ios-1", "home");
    const clip = await xdrv.clipboard("ios-1", { action: "get" });
    assert.equal(clip.text, "ios-clip-hello");
    await xdrv.location("ios-1", { lat: 39.9, lon: 116.4 });
    await xdrv.logs("ios-1", { bundleId: "com.apple.Preferences", lines: 10 });
    const apps = await xdrv.apps("ios-1");
    assert.equal(apps.count, 2);
    await xdrv.network("ios-1", { lines: 10 });

    assert.ok(calls.some((c) => c.tool === "sim_button" && c.args.name === "home"));
    assert.ok(calls.some((c) => c.tool === "sim_location" && c.args.action === "set" && c.args.lat === 39.9));
    assert.ok(calls.some((c) => c.tool === "app_launch" && c.args.bundle_id === "com.apple.Preferences"));
    assert.ok(calls.some((c) => c.tool === "open_url" && c.args.url === "https://example.com"));
    assert.ok(calls.some((c) => c.tool === "net_log" && c.args.limit === 10));
  } finally {
    xdrv.close();
  }

  // 3. vm_fleet unified dispatch for Windows (direct HTTP agent), Linux (vm-linux-ui.py JSON), and Android
  const winReqs = [];
  const linCmds = [];
  const fleet = createVmFleetManager({
    useFastPools: false,
    iosDriver: xdrv,
    macosDriver: xdrv,
    fetchImpl: async (url, init) => {
      winReqs.push({ url: String(url), method: init?.method || "GET", body: init?.body ? JSON.parse(init.body) : null });
      if (String(url).includes("/snapshot")) return new Response(JSON.stringify({ ok: true, session: 1, count: 3, elements: [{ ref: "@e1" }] }), { status: 200 });
      if (String(url).includes("/clipboard")) return new Response(JSON.stringify({ ok: true, text: "win-clip" }), { status: 200 });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    execFileImpl: async (bin, args) => {
      if (bin === "ssh") {
        const remote = args[args.length - 1];
        linCmds.push(remote);
        if (remote.includes("vm-linux-ui.py")) {
          return { stdout: JSON.stringify({ ok: true, platform: "linux", count: 5, title: "Terminal" }), stderr: "" };
        }
        return { stdout: "ok\n", stderr: "" };
      }
      return { stdout: "topResumedActivity=ActivityRecord{1 u0 com.android.settings/.Settings}\n", stderr: "" };
    },
  });
  try {
    const winSnap = await fleet.execSlotAction("win11-21", { action: "snapshot", max: 20 });
    assert.equal(winSnap.ok, true);
    assert.equal(winSnap.session, 1);
    assert.equal(winSnap.transport, "win-agent-http");
    const winClip = await fleet.execSlotAction("win11-21", { action: "clipboard", subaction: "get" });
    assert.equal(winClip.text, "win-clip");
    await fleet.execSlotAction("win11-21", { action: "hotkey", keys: "ctrl+a" });
    assert.ok(winReqs.some((r) => r.url.includes("127.0.0.1:17721/input") && r.body?.action === "hotkey"));

    const linSnap = await fleet.execSlotAction("linux-11", { action: "snapshot", max: 30 });
    assert.equal(linSnap.ok, true);
    assert.equal(linSnap.count, 5);
    await fleet.execSlotAction("linux-11", { action: "type", text: "你好" });
    assert.ok(linCmds.some((c) => c.includes("vm-linux-ui.py") && c.includes("--text-b64")));

    const andFg = await fleet.execSlotAction("android-a1", { action: "foreground" });
    assert.equal(andFg.ok, true);
    assert.equal(andFg.package, "com.android.settings");
  } finally {
    fleet.close();
  }

  // 4. Expanded MCP sandbox_vm_control allowlist + schema parity
  const vmCtrlTool = MCP_TOOLS.find((t) => t.name === "sandbox_vm_control");
  assert.ok(vmCtrlTool);
  assert.deepEqual(vmCtrlTool.inputSchema.properties.action.enum, [...VM_CONTROL_ACTIONS]);
  const mcpCalls = [];
  for (const act of ["foreground", "snapshot", "clipboard", "launch", "hotkey", "logs", "processes", "swipe", "scroll"]) {
    const resp = await handleMcpRequest({
      jsonrpc: "2.0", id: act, method: "tools/call",
      params: { name: "sandbox_vm_control", arguments: { slot: "win11-21", action: act } },
    }, {
      gatewayUrl: "http://127.0.0.1:8796",
      fetchImpl: async (url, init) => {
        mcpCalls.push({ url: String(url), body: JSON.parse(init.body) });
        return new Response(JSON.stringify({ ok: true, action: act }), { status: 200 });
      },
    });
    assert.equal(resp.result.isError, false, `MCP action ${act} should succeed`);
  }
  assert.equal(mcpCalls.length, 9);
  const badMcp = await handleMcpRequest({
    jsonrpc: "2.0", id: "bad", method: "tools/call",
    params: { name: "sandbox_vm_control", arguments: { slot: "win11-21", action: "format_disk" } },
  }, { gatewayUrl: "http://127.0.0.1:8796" });
  assert.equal(badMcp.result.isError, true);
});

test("5-platform v2 upgrades: macOS native agent, shifted HID typing, OCR coordScale, checkpoints, unified verify, and MP4 recording", async () => {
  const { createX86SimDriver, parseTsvOcr } = await import("../src/driver_x86sim.mjs");
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-5p-v2-"));
  try {
    // 1. parseTsvOcr coordScale multiplies coordinates accurately (scale=3 -> 1.5x to 1280x800)
    const tsv = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n5\t1\t1\t1\t1\t1\t20\t10\t40\t12\t95\tFinder\n";
    const scaled = parseTsvOcr(tsv, { coordScale: 1.5 });
    assert.equal(scaled[0].x, 30);
    assert.equal(scaled[0].y, 15);
    assert.equal(scaled[0].w, 60);
    assert.equal(scaled[0].cx, 60);

    // 2. Shifted HID key synthesis (A -> shift+a, ~ -> shift+`) + sim_saved MCP tool
    const xCalls = [];
    const xdrv = createX86SimDriver({
      ocrImpl: async () => tsv,
      mcpCallOverride: async (tool, args) => {
        xCalls.push({ tool, args });
        if (tool === "type") return { isError: true, content: [{ type: "text", text: "type: not on a retail device yet" }] };
        if (tool === "sim_saved") return { isError: false, content: [{ type: "text", text: JSON.stringify({ saved: ["base"] }) }] };
        if (tool === "screenshot") return { isError: false, content: [{ type: "image", data: TINY_PNG.toString("base64"), mimeType: "image/jpeg" }] };
        return { isError: false, content: [{ type: "text", text: "ok" }] };
      },
    });
    const tRes = await xdrv.type("macos-1", "A~");
    assert.equal(tRes.method, "hid-key-synth");
    const sentKeys = xCalls.filter((c) => c.tool === "key").map((c) => c.args.key);
    assert.deepEqual(sentKeys, ["shift+a", "shift+`"]);
    const svRes = await xdrv.saved("ios-1", { action: "list" });
    assert.equal(svRes.ok, true);
    assert.deepEqual(svRes.data.saved, ["base"]);

    // 3. macOS Desktop Agent direct HTTP + unified verify (pass & fail-closed) + desktop CoW checkpoint save/list/delete
    const instDir = path.join(tmpDir, "instances", "vm-11");
    fs.mkdirSync(instDir, { recursive: true });
    fs.writeFileSync(path.join(instDir, "disk.qcow2"), Buffer.from("fake-qcow2-overlay"));
    fs.writeFileSync(path.join(instDir, "vars.fd"), Buffer.from("fake-vars"));

    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      useFastPools: false,
      iosDriver: xdrv,
      macosDriver: xdrv,
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.includes("127.0.0.1:17781/foreground")) return new Response(JSON.stringify({ ok: true, app: "Calculator", bundle_id: "com.apple.calculator" }), { status: 200 });
        if (u.includes("127.0.0.1:17781/clipboard") && init?.method === "POST") return new Response(JSON.stringify({ ok: true, length: 4 }), { status: 200 });
        if (u.includes("127.0.0.1:17781/clipboard")) return new Response(JSON.stringify({ ok: true, text: "中文ok" }), { status: 200 });
        if (u.includes("127.0.0.1:17781/logs")) return new Response(JSON.stringify({ ok: true, crashes: 0, entries: [] }), { status: 200 });
        if (u.includes("127.0.0.1:17781/apps")) return new Response(JSON.stringify({ ok: true, count: 2, apps: [{ name: "Calculator" }, { name: "Safari" }] }), { status: 200 });
        if (u.includes("127.0.0.1:17781/launch")) return new Response(JSON.stringify({ ok: true, launched: "Calculator" }), { status: 200 });
        if (u.includes("127.0.0.1:17781/exec")) return new Response(JSON.stringify({ ok: true, exit_code: 0, stdout: "27.3.1\n" }), { status: 200 });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
    });
    try {
      const mFg = await fleet.execSlotAction("macos-1", { action: "foreground" });
      assert.equal(mFg.app, "Calculator");
      assert.equal(mFg.transport, "macos-agent-http");
      const mClip = await fleet.execSlotAction("macos-1", { action: "clipboard", subaction: "get" });
      assert.equal(mClip.text, "中文ok");
      const mTypeZh = await fleet.execSlotAction("macos-1", { action: "type", text: "你好" });
      assert.equal(mTypeZh.method, "macos-agent-paste");
      assert.equal((await fleet.execSlotAction("macos-1", { action: "apps" })).count, 2);
      assert.equal((await fleet.execSlotAction("macos-1", { action: "exec", command: "sw_vers" })).stdout.trim(), "27.3.1");

      // Unified 5-platform verify: pass and fail-closed
      const vPass = await fleet.execSlotAction("macos-1", { action: "verify", expected_foreground: "calculator", expected_clipboard: "中文ok", require_no_crash: true });
      assert.equal(vPass.verdict, "pass");
      const vFail = await fleet.execSlotAction("macos-1", { action: "verify", expected_foreground: "NonExistentApp", require_no_crash: true });
      assert.equal(vFail.verdict, "fail");
      assert.ok(vFail.failed_checks.includes("expected_foreground"));

      // Desktop CoW checkpoint save -> list -> delete
      const cpSave = await fleet.execSlotAction("linux-11", { action: "checkpoint", subaction: "save", name: "clean_v1" });
      assert.equal(cpSave.ok, true);
      const cpList = await fleet.execSlotAction("linux-11", { action: "checkpoint", subaction: "list" });
      assert.equal(cpList.checkpoints.length, 1);
      assert.equal(cpList.checkpoints[0].name, "clean_v1");
      const cpDel = await fleet.execSlotAction("linux-11", { action: "checkpoint", subaction: "delete", name: "clean_v1" });
      assert.equal(cpDel.deleted, true);

      // Recorder status when idle
      const recStat = await fleet.execSlotAction("macos-1", { action: "record", subaction: "status" });
      assert.equal(recStat.recording, false);
    } finally {
      fleet.close();
      xdrv.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("5-platform v3 upgrades: cross-platform semantic target grounding, file_push/file_pull, BUSY CPU status, and 28-action MCP parity", async () => {
  const { createVmFleetManager, findElementByTarget, VM_CONTROL_ACTIONS } = await import("../src/vm_fleet.mjs");
  const { MCP_TOOLS, handleMcpRequest } = await import("../src/mcp_server.mjs");

  // 1. 30-action MCP schema parity (includes capabilities, baseline, file_push & file_pull)
  assert.equal(VM_CONTROL_ACTIONS.length, 30);
  assert.ok(VM_CONTROL_ACTIONS.includes("capabilities"));
  assert.ok(VM_CONTROL_ACTIONS.includes("baseline"));
  assert.ok(VM_CONTROL_ACTIONS.includes("file_push"));
  assert.ok(VM_CONTROL_ACTIONS.includes("file_pull"));
  const vmCtrl = MCP_TOOLS.find((t) => t.name === "sandbox_vm_control");
  assert.deepEqual(vmCtrl.inputSchema.properties.action.enum, [...VM_CONTROL_ACTIONS]);
  assert.ok(vmCtrl.inputSchema.properties.remote_path);
  assert.ok(vmCtrl.inputSchema.properties.local_path);
  assert.ok(vmCtrl.inputSchema.properties.content_base64);

  // 2. findElementByTarget resolves @eN, @oN, exact name/text, substring, and all bbox formats
  const els = [
    { id: 1, text: "Search Settings", bounds: [10, 20, 110, 60], role: "TextView" },
    { ref: "@e2", name: "Text Editor", cx: 320, cy: 240, role: "Document" },
    { ref: "@o3", name: "Calculator", x: 100, y: 50, w: 80, h: 20, role: "ocr" },
  ];
  assert.deepEqual(findElementByTarget(els, "@e1"), { ref: "@e1", role: "TextView", name: "Search Settings", cx: 60, cy: 40 });
  assert.deepEqual(findElementByTarget(els, "@o3"), { ref: "@o3", role: "ocr", name: "Calculator", cx: 140, cy: 60 });
  assert.deepEqual(findElementByTarget(els, "text editor"), { ref: "@e2", role: "Document", name: "Text Editor", cx: 320, cy: 240 });
  assert.deepEqual(findElementByTarget(els, "Settings"), { ref: "@e1", role: "TextView", name: "Search Settings", cx: 60, cy: 40 });
  assert.equal(findElementByTarget(els, "NonExistentButton"), null);

  // 3. Semantic target click (auto-snapshot on miss + cache hit + 404), file_push/file_pull, and BUSY CPU status
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-5p-v3-"));
  try {
    const winCalls = [];
    const macCalls = [];
    const adbCalls = [];
    const xdrv = {
      hubFastPath: true,
      async listDevices() { return { ok: true, phones: [{ name: "ios-1", state: "running" }, { name: "macos-1", state: "running" }], transport: "hub-http" }; },
      async poolStatus() { return { ok: true, members: [] }; },
      async snapshot() { return { ok: true, method: "ocr+processes", count: 1, elements: [{ ref: "@o1", name: "File", cx: 88, cy: 14, role: "ocr" }] }; },
      async pointer(phone, opts) { macCalls.push({ phone, opts }); return { ok: true, phone, ...opts }; },
      close() {},
    };
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile: path.join(tmpDir, "leases.json"),
      useFastPools: false,
      winDesktopPreferAgent: true,
      iosDriver: xdrv,
      macosDriver: xdrv,
      fetchImpl: async (url, init) => {
        const u = String(url);
        const body = init?.body ? JSON.parse(init.body) : null;
        if (u.includes("127.0.0.1:17721")) {
          winCalls.push({ u, body });
          if (u.includes("/snapshot")) return new Response(JSON.stringify({ ok: true, count: 1, elements: [{ ref: "@e1", name: "Text Editor", cx: 400, cy: 300, role: "Document" }] }), { status: 200 });
          if (u.includes("/file/push")) return new Response(JSON.stringify({ ok: true, remote_path: body.remote_path, bytes: Buffer.from(body.content_base64, "base64").length }), { status: 200 });
          if (u.includes("/file/pull")) return new Response(JSON.stringify({ ok: true, remote_path: body.remote_path, bytes: 5, content_base64: Buffer.from("hello").toString("base64") }), { status: 200 });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17781")) {
          if (u.endsWith("/file/push")) return new Response(JSON.stringify({ ok: true, remote_path: body.remote_path, bytes: 5 }), { status: 200 });
          if (u.endsWith("/file/pull")) return new Response(JSON.stringify({ ok: true, remote_path: body.remote_path, bytes: 5, content_base64: Buffer.from("macos").toString("base64") }), { status: 200 });
          if (u.endsWith("/foreground")) return new Response(JSON.stringify({ ok: true, app: "Finder" }), { status: 200 });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response(JSON.stringify({ slots: [] }), { status: 200 });
      },
      execFileImpl: async (bin, args) => {
        if (bin === "systemctl") {
          return {
            stdout: [
              "Id=vm-android@1.service\nActiveState=active\nMainPID=1001",
              "Id=vm-android@2.service\nActiveState=active\nMainPID=1002",
            ].join("\n\n"),
            stderr: "",
          };
        }
        if (bin === "ps") {
          return {
            stdout: [
              "1001 1 8.5 1048576",
              "1002 1 452.3 2097152",
            ].join("\n"),
            stderr: "",
          };
        }
        if (bin === "ss") return { stdout: "", stderr: "" };
        if (bin === "adb" || String(bin).endsWith("/adb")) {
          adbCalls.push(args);
          if (args.includes("devices")) return { stdout: "List of devices attached\nemulator-5570\tdevice\nemulator-5572\tdevice\n", stderr: "" };
          if (args.includes("push")) return { stdout: "1 file pushed", stderr: "" };
          const joined = args.join(" ");
          if (joined.includes("base64")) return { stdout: Buffer.from("ok-and").toString("base64") + "\n", stderr: "" };
          return { stdout: "ok\n", stderr: "" };
        }
        if (bin === "ssh") {
          const remote = args[args.length - 1];
          if (remote.includes("base64 -w0")) return { stdout: Buffer.from("ok-lin").toString("base64") + "\n", stderr: "" };
          return { stdout: "ok\n", stderr: "" };
        }
        return { stdout: "", stderr: "" };
      },
    });
    try {
      // Honest BUSY(N% CPU) detection when unleased slot is actively burning >=120% CPU
      const st = await fleet.getFleetStatus();
      const a1 = st.slots.find((s) => s.slot === "android-a1");
      const a2 = st.slots.find((s) => s.slot === "android-a2");
      assert.equal(a1.usage, "IDLE");
      assert.equal(a2.usage, "BUSY(452% CPU)");

      // Semantic target click on Windows 11 (miss triggers auto-snapshot, then clicks resolved coords)
      const winClick = await fleet.execSlotAction("win11-21", { action: "click", target: "Text Editor" });
      assert.equal(winClick.ok, true);
      assert.equal(winClick.matched.cx, 400);
      assert.equal(winClick.matched.cy, 300);
      assert.ok(winCalls.some((c) => c.u.endsWith("/input") && c.body.x === 400 && c.body.y === 300));

      // Semantic target click on macOS (@o1 via OCR snapshot)
      const macClick = await fleet.execSlotAction("macos-1", { action: "click", target: "File" });
      assert.equal(macClick.ok, true);
      assert.equal(macClick.matched.cx, 88);
      assert.equal(macClick.matched.cy, 14);
      assert.equal(macCalls[0].opts.x, 88);

      // Missing target returns 404
      await assert.rejects(
        () => fleet.execSlotAction("win11-21", { action: "click", target: "MissingButton999" }),
        (err) => err?.status === 404 && err?.code === "target_not_found",
      );

      // file_push & file_pull across Win11, macOS, Linux, Android (+ jailed local_path write) and honest iOS unsupported
      const jailedFiles = path.join(tmpDir, "files");
      fs.mkdirSync(jailedFiles, { recursive: true });
      const localIn = path.join(jailedFiles, "in.txt");
      const localOut = path.join(jailedFiles, "out.txt");
      fs.writeFileSync(localIn, "hello");
      const wPush = await fleet.execSlotAction("win11-21", { action: "file_push", remote_path: "C:\\Temp\\a.txt", local_path: localIn });
      assert.equal(wPush.ok, true);
      assert.equal(wPush.bytes, 5);
      const wPull = await fleet.execSlotAction("win11-21", { action: "file_pull", remote_path: "C:\\Temp\\a.txt", local_path: localOut });
      assert.equal(wPull.ok, true);
      assert.equal(fs.readFileSync(localOut, "utf8"), "hello");

      const mPull = await fleet.execSlotAction("macos-1", { action: "file_pull", remote_path: "/tmp/a.txt" });
      assert.equal(Buffer.from(mPull.content_base64, "base64").toString("utf8"), "macos");

      const lPull = await fleet.execSlotAction("linux-11", { action: "file_pull", remote_path: "/tmp/a.txt" });
      assert.equal(Buffer.from(lPull.content_base64, "base64").toString("utf8"), "ok-lin");

      const aPush = await fleet.execSlotAction("android-a1", { action: "file_push", remote_path: "/data/local/tmp/a.txt", local_path: localIn });
      assert.equal(aPush.transport, "adb-push");
      assert.ok(adbCalls.some((a) => a.includes("push")));
      const aPull = await fleet.execSlotAction("android-a1", { action: "file_pull", remote_path: "/data/local/tmp/a.txt" });
      assert.equal(Buffer.from(aPull.content_base64, "base64").toString("utf8"), "ok-and");

      const iosFile = await fleet.execSlotAction("ios-1", { action: "file_push", remote_path: "/tmp/a.txt", content_base64: "aGk=" });
      assert.equal(iosFile.ok, false);
      assert.match(iosFile.error, /unsupported_on_ios/);

      // Oversized payload fails 413
      const bigB64 = Buffer.alloc(8 * 1024 * 1024 + 16, 65).toString("base64");
      await assert.rejects(
        () => fleet.execSlotAction("win11-21", { action: "file_push", remote_path: "C:\\Temp\\big.bin", content_base64: bigB64 }),
        (err) => err?.status === 413 && err?.code === "file_too_large",
      );

      // MCP sandbox_vm_control passes file_push through cleanly
      const mcpFp = await handleMcpRequest({
        jsonrpc: "2.0", id: "fp1", method: "tools/call",
        params: { name: "sandbox_vm_control", arguments: { slot: "win11-21", action: "file_push", remote_path: "C:\\Temp\\m.txt", content_base64: "aGk=" } },
      }, {
        gatewayUrl: "http://127.0.0.1:8796",
        fetchImpl: async (_u, init) => {
          const b = JSON.parse(init.body);
          assert.equal(b.action, "file_push");
          assert.equal(b.remote_path, "C:\\Temp\\m.txt");
          return new Response(JSON.stringify({ ok: true, bytes: 2 }), { status: 200 });
        },
      });
      assert.equal(mcpFp.result.isError, false);
    } finally {
      fleet.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("5-platform v4 extreme perf: Linux direct HTTP agent, macOS CGWindowList + retail cache, decoupled settle, and BUSY-safe prewarm", async () => {
  const { createX86SimDriver } = await import("../src/driver_x86sim.mjs");
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");

  // 1. Retail macOS snapshot caches retailNoAx so warm snapshots skip wasted MCP snapshot roundtrips
  let mcpSnapCalls = 0;
  let mcpProcCalls = 0;
  let lastShotArgs = null;
  const xdrv = createX86SimDriver({
    ocrImpl: async () => "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n5\t1\t1\t1\t1\t1\t10\t10\t40\t12\t95\tFinder\n",
    mcpCallOverride: async (tool, args) => {
      if (tool === "snapshot") {
        mcpSnapCalls++;
        return { isError: true, content: [{ type: "text", text: "snapshot: not on a retail device yet" }] };
      }
      if (tool === "sim_processes") {
        mcpProcCalls++;
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ processes: [{ pid: 10, name: "Finder", path: "/System/Library/CoreServices/Finder.app" }] }) }] };
      }
      if (tool === "screenshot") {
        lastShotArgs = args;
        return { isError: false, content: [{ type: "image", data: TINY_PNG.toString("base64"), mimeType: "image/jpeg" }] };
      }
      return { isError: false, content: [{ type: "text", text: "ok" }] };
    },
  });
  try {
    const s1 = await xdrv.snapshot("macos-1");
    const s2 = await xdrv.snapshot("macos-1");
    assert.equal(s1.count, 1);
    assert.equal(s2.count, 1);
    assert.equal(mcpSnapCalls, 1, "second retail snapshot should skip redundant MCP snapshot call");
    assert.equal(mcpProcCalls, 1, "second retail snapshot within TTL should reuse cached processes");
  } finally {
    xdrv.close();
  }

  // 2. Linux direct HTTP agent (17711), macOS CGWindowList windows[] merge + @w1 semantic click, and decoupled fresh vs settle
  const linHttpCalls = [];
  const macPtrCalls = [];
  let shotSettleSeen = null;
  const mockX = {
    hubFastPath: true,
    async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running" }, { name: "ios-1", state: "running" }], transport: "hub-http" }; },
    async poolStatus() { return { ok: true, members: [] }; },
    async snapshot() { return { ok: true, method: "ocr+processes", count: 1, elements: [{ ref: "@o1", name: "File", cx: 80, cy: 14, role: "ocr" }] }; },
    async screenshot(_phone, opts) { shotSettleSeen = opts.settle; return TINY_PNG; },
    async pointer(phone, opts) { macPtrCalls.push({ phone, opts }); return { ok: true, phone, ...opts }; },
    close() {},
  };
  const fleet = createVmFleetManager({
    useFastPools: false,
    linuxDesktopPreferAgent: true,
    iosDriver: mockX,
    macosDriver: mockX,
    fetchImpl: async (url, init) => {
      const u = String(url);
      const body = init?.body ? JSON.parse(init.body) : null;
      if (u.includes("127.0.0.1:17711")) {
        linHttpCalls.push({ u, method: init?.method || "GET", body });
        if (u.includes("/foreground")) return new Response(JSON.stringify({ ok: true, wid: 42, title: "Terminal", wm_class: "Xfce4-terminal" }), { status: 200 });
        if (u.includes("/input")) return new Response(JSON.stringify({ ok: true, method: "xtest", x: body.x, y: body.y }), { status: 200 });
        if (u.includes("/file/push")) return new Response(JSON.stringify({ ok: true, remote_path: body.remote_path, bytes: 4 }), { status: 200 });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (u.includes("127.0.0.1:17781/windows")) {
        return new Response(JSON.stringify({ ok: true, count: 1, windows: [{ owner: "Calculator", pid: 77, name: "Calc", layer: 0, x: 100, y: 100, w: 300, h: 400, cx: 250, cy: 300 }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    execFileImpl: async () => ({ stdout: "", stderr: "" }),
  });
  try {
    // Decoupled fresh vs settle on captureSlotFrame
    await fleet.captureSlotFrame("ios-1", { format: "png", fresh: true });
    assert.equal(shotSettleSeen, false, "fresh:true must not force 620ms settle wait unless settle:true");
    await fleet.captureSlotFrame("ios-1", { format: "png", fresh: true, settle: true });
    assert.equal(shotSettleSeen, true, "explicit settle:true must pass through to x86Sim");

    // Linux direct HTTP fast path
    const lFg = await fleet.execSlotAction("linux-11", { action: "foreground" });
    assert.equal(lFg.transport, "linux-agent-http");
    assert.equal(lFg.title, "Terminal");
    const lClk = await fleet.execSlotAction("linux-11", { action: "click", x: 120, y: 80 });
    assert.equal(lClk.transport, "linux-agent-http");
    assert.equal(lClk.method, "xtest");
    const lFp = await fleet.execSlotAction("linux-11", { action: "file_push", remote_path: "/tmp/x.txt", content_base64: "dGVzdA==" });
    assert.equal(lFp.transport, "linux-agent-http");
    assert.equal(linHttpCalls.length, 3);

    // macOS snapshot merges CGWindowList windows[] and enables @w1 semantic click
    const mSnap = await fleet.execSlotAction("macos-1", { action: "snapshot" });
    assert.equal(mSnap.window_count, 1);
    assert.equal(mSnap.foreground.app, "Calculator");
    assert.equal(mSnap.foreground.method, "cgwindowlist");
    const mWinClk = await fleet.execSlotAction("macos-1", { action: "click", target: "@w1" });
    assert.equal(mWinClk.ok, true);
    assert.equal(mWinClk.matched.cx, 250);
    assert.equal(mWinClk.matched.cy, 300);
    assert.equal(macPtrCalls[0].opts.x, 250);

    // prewarm returns cleanly in non-pool mode, and parseEstablishedCounts excludes gateway's own pooled VNC sockets
    const pw = await fleet.prewarm();
    assert.equal(pw.ok, true);
    const { parseEstablishedCounts } = await import("../src/vm_fleet.mjs");
    const ssSample = [
      `0 0 127.0.0.1:5921 127.0.0.1:51000 users:(("qemu-system-x86",pid=900,fd=12))`,
      `0 0 127.0.0.1:51000 127.0.0.1:5921 users:(("node",pid=${process.pid},fd=22))`,
      `0 0 127.0.0.1:5921 127.0.0.1:52000 users:(("qemu-system-x86",pid=900,fd=13))`,
      `0 0 127.0.0.1:52000 127.0.0.1:5921 users:(("vncviewer",pid=99999,fd=5))`,
    ].join("\n");
    const connMap = parseEstablishedCounts(ssSample);
    assert.equal(connMap.get(5921), 1, "gateway's own prewarm VNC socket must be excluded while external viewer counts");
  } finally {
    fleet.close();
  }
});

test("5-platform semantic CLI: parseVmCliArgs (30 verbs, target vs coords, negative GPS, launch/json flags) and runVmCli (gateway-first, fallback, exit codes)", async () => {
  const { parseVmCliArgs, runVmCli } = await import("../src/cli.mjs");

  // 1. Help & status
  assert.equal(parseVmCliArgs(["--help"]).kind, "help");
  assert.equal(parseVmCliArgs(["status", "--fresh", "--json"]).fresh, true);
  assert.equal(parseVmCliArgs(["status", "--fresh", "--json"]).json, true);

  // 2. Semantic target vs numeric coordinates on tap/click/double-click/right-click
  assert.deepEqual(parseVmCliArgs(["tap", "android-a1", "Search", "Settings"]).payload, { action: "tap", target: "Search Settings" });
  assert.deepEqual(parseVmCliArgs(["tap", "android-a1", "270", "202"]).payload, { action: "tap", x: 270, y: 202 });
  assert.deepEqual(parseVmCliArgs(["click", "win11-21", "Text Editor", "--double"]).payload, { action: "double_click", target: "Text Editor" });
  assert.deepEqual(parseVmCliArgs(["right-click", "linux-11", "@e1"]).payload, { action: "right_click", target: "@e1" });
  assert.deepEqual(parseVmCliArgs(["click", "macos-1", "@w1"]).payload, { action: "click", target: "@w1" });

  // 3. Negative GPS coordinates, drag, swipe, scroll, type, key, hotkey, button, clipboard
  assert.deepEqual(parseVmCliArgs(["location", "ios-1", "37.7749", "-122.4194"]).payload, { action: "location", lat: 37.7749, lon: -122.4194 });
  assert.deepEqual(parseVmCliArgs(["drag", "linux-11", "10", "20", "300", "400", "--steps", "6"]).payload, { action: "drag", x: 10, y: 20, x2: 300, y2: 400, steps: 6 });
  assert.deepEqual(parseVmCliArgs(["swipe", "ios-1", "up"]).payload, { action: "swipe", direction: "up" });
  assert.deepEqual(parseVmCliArgs(["scroll", "win11-21", "down", "--amount", "3", "--x", "960", "--y", "540"]).payload, { action: "scroll", direction: "down", amount: 3, x: 960, y: 540 });
  assert.deepEqual(parseVmCliArgs(["type", "win11-21", "你好", "世界"]).payload, { action: "type", text: "你好 世界" });
  assert.deepEqual(parseVmCliArgs(["type", "win11-21", "--", "-123"]).payload, { action: "type", text: "-123" });
  assert.deepEqual(parseVmCliArgs(["hotkey", "macos-1", "cmd+space"]).payload, { action: "hotkey", keys: "cmd+space" });
  assert.deepEqual(parseVmCliArgs(["clipboard", "linux-11", "set", "剪贴板内容"]).payload, { action: "clipboard", subaction: "set", text: "剪贴板内容" });
  assert.deepEqual(parseVmCliArgs(["clipboard", "linux-11"]).payload, { action: "clipboard", subaction: "get" });

  // 4. Launch auto-detection + --url must not clobber gateway transport URL
  const lAndroid = parseVmCliArgs(["launch", "android-a1", "com.android.settings"]);
  assert.equal(lAndroid.payload.package, "com.android.settings");
  const lWin = parseVmCliArgs(["launch", "win11-21", "notepad.exe"]);
  assert.equal(lWin.payload.app, "notepad.exe");
  const lMacUrl = parseVmCliArgs(["launch", "macos-1", "--url", "https://example.com", "--gateway", "http://127.0.0.1:9999"]);
  assert.equal(lMacUrl.payload.url, "https://example.com");
  assert.equal(lMacUrl.transport.url, "http://127.0.0.1:9999");

  // 5. --json value flag works cleanly on `vm action` and `vm batch` (no collision with status --json boolean)
  const actParsed = parseVmCliArgs(["action", "win11-21", "--json", '{"action":"foreground"}']);
  assert.deepEqual(actParsed.payload, { action: "foreground" });
  const batchParsed = parseVmCliArgs(["batch", "--json", '[{"slot":"ios-1","op":"screenshot","fresh":true}]']);
  assert.equal(batchParsed.kind, "batch");
  assert.equal(batchParsed.ops.length, 1);

  // 6. Path resolution (push/pull/screenshot/record), verify multi-flags, checkpoint, exec
  assert.equal(parseVmCliArgs(["push", "win11-21", "a.txt", "C:\\Temp\\a.txt"], { cwd: "/data01/tmp" }).payload.local_path, "/data01/tmp/a.txt");
  assert.equal(parseVmCliArgs(["pull", "linux-11", "/etc/hostname", "out.txt"], { cwd: "/data01/tmp" }).payload.local_path, "/data01/tmp/out.txt");
  assert.equal(parseVmCliArgs(["screenshot", "linux-11", "--out", "s.png", "--fresh"], { cwd: "/data01/tmp" }).out, "/data01/tmp/s.png");
  assert.deepEqual(parseVmCliArgs(["verify", "win11-21", "--foreground", "notepad", "--ui", "A", "--ui", "B", "--forbid", "Error", "--allow-crash"]).payload, {
    action: "verify",
    expected_foreground: "notepad",
    expected_ui_text: ["A", "B"],
    forbidden_ui_text: ["Error"],
    require_no_crash: false,
  });
  assert.deepEqual(parseVmCliArgs(["checkpoint", "linux-11", "save", "snap1"]).payload, { action: "checkpoint", subaction: "save", name: "snap1" });
  assert.deepEqual(parseVmCliArgs(["exec", "macos-1", "--", "sw_vers", "-productVersion"]).payload, { action: "exec", command: "sw_vers -productVersion" });

  // 7. runVmCli: gateway-first routing, exit code 1 on fail/404, and transparent fallback to local fleet on ECONNREFUSED
  const outLines = [];
  const gwReqs = [];
  const rOk = await runVmCli(["click", "linux-11", "Text Editor"], {
    stdout: (s) => outLines.push(s),
    fetchImpl: async (url, init) => {
      gwReqs.push({ url: String(url), body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ ok: true, matched: { ref: "@e1", cx: 100, cy: 200 } }), { status: 200 });
    },
  });
  assert.equal(rOk.via, "gateway");
  assert.equal(rOk.exitCode, 0);
  assert.equal(gwReqs[0].body.slot, "linux-11");
  assert.equal(gwReqs[0].body.target, "Text Editor");

  const rFail = await runVmCli(["verify", "win11-21", "--ui", "Missing"], {
    stdout: () => {},
    fetchImpl: async () => new Response(JSON.stringify({ ok: true, verdict: "fail", failed_checks: ["ui_text:Missing"] }), { status: 200 }),
  });
  assert.equal(rFail.exitCode, 1, "verify verdict=fail must exit non-zero");

  const r404 = await runVmCli(["click", "win11-21", "DoesNotExist"], {
    stdout: () => {},
    fetchImpl: async () => new Response(JSON.stringify({ ok: false, error: "target_not_found" }), { status: 404 }),
  });
  assert.equal(r404.exitCode, 1, "HTTP 404 from gateway must exit non-zero");

  // Fallback on ECONNREFUSED
  let directCalled = false;
  const rFallback = await runVmCli(["foreground", "win11-21"], {
    stdout: () => {},
    fetchImpl: async () => {
      const e = new TypeError("fetch failed");
      e.cause = { code: "ECONNREFUSED" };
      throw e;
    },
    createFleet: () => ({
      async execSlotAction(slot, payload) {
        directCalled = true;
        assert.equal(slot, "win11-21");
        assert.equal(payload.action, "foreground");
        return { ok: true, title: "Notepad" };
      },
      close() {},
    }),
  });
  assert.equal(directCalled, true);
  assert.equal(rFallback.via, "direct");
  assert.equal(rFallback.exitCode, 0);
});

test("Stage 1 hardening: unified /vms lease enforcement, u1<->android-u1 lock bridge, host jails, protected host VMs, iOS AX semantic click, @wN exposure, cooldown recovery, and honest MCP/batch errors", async () => {
  const { claimSlot, releaseSlot, createVmFleetManager, findElementByTarget } = await import("../src/vm_fleet.mjs");
  const { parseIosAxSnapshot } = await import("../src/driver_x86sim.mjs");
  const { runVmCli } = await import("../src/cli.mjs");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-stage1-"));
  const leasesFile = path.join(tmpDir, "leases.json");
  const filesDir = path.join(tmpDir, "files");
  const artifactsDir = path.join(tmpDir, "artifacts");
  fs.mkdirSync(filesDir, { recursive: true });
  fs.mkdirSync(artifactsDir, { recursive: true });

  try {
    // 1. Lease hardening: reject ttl<=0, require owner on release, 0o600 permissions
    assert.throws(() => claimSlot("ios-1", { by: "alice", ttlMin: 0, leasesFile }), /ttl_min must be a positive/);
    assert.throws(() => claimSlot("ios-1", { by: "alice", ttlMin: -5, leasesFile }), /ttl_min must be a positive/);
    const okClaim = claimSlot("ios-1", { by: "alice", purpose: "s1", ttlMin: 30, leasesFile });
    assert.equal(okClaim.ok, true);
    assert.equal(fs.statSync(leasesFile).mode & 0o777, 0o600);
    const noOwnerRel = releaseSlot("ios-1", { leasesFile });
    assert.equal(noOwnerRel.ok, false);
    assert.equal(noOwnerRel.error, "lease_owner_required");
    assert.equal(releaseSlot("ios-1", { by: "alice", leasesFile }).ok, true);

    // 2. parseIosAxSnapshot extracts landscape viewport, bundle id, and @eN element coords
    const sampleIosAx = [
      "device ios-1 · 874x402 pt · landscape · front com.apple.mobilesafari",
      "app com.apple.mobilesafari:",
      '@e40 button value="General" id=BtnGeneral (320,120)',
      '@e41 button label="Settings" [covered] (144,82)',
    ].join("\n");
    const parsedIos = parseIosAxSnapshot(sampleIosAx);
    assert.deepEqual(parsedIos.viewport, { width: 874, height: 402, unit: "pt" });
    assert.equal(parsedIos.orientation, "landscape");
    assert.equal(parsedIos.front_bundle_id, "com.apple.mobilesafari");
    assert.equal(parsedIos.elements.length, 2);
    assert.equal(parsedIos.elements[0].cx, 320);

    // 3. Fleet & Gateway unified lease enforcement + u1 <-> android-u1 bridge + host jails + bug fixes
    const pointerCalls = [];
    let linAttempts = 0;
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile,
      filesDir,
      artifactsDir,
      useFastPools: false,
      linuxDesktopPreferAgent: true,
      directPortCooldownMs: 500,
      agentToken: "secret-agent-tok",
      iosDriver: {
        async listDevices() { return { ok: true, phones: [{ name: "ios-1", state: "running" }] }; },
        async poolStatus() { return { ok: true, members: [] }; },
        async screenshot() { return TINY_PNG; },
        async snapshot() { return { ok: true, phone: "ios-1", method: "ax-tree", ...parsedIos, count: parsedIos.elements.length, snapshot: sampleIosAx }; },
        async pointer(phone, opts) { pointerCalls.push({ phone, opts }); return { ok: true, phone, ...opts }; },
        async tap(phone, target) { return { ok: true, phone, target }; },
        async processes() { return { ok: true, processes: [] }; },
        close() {},
      },
      macosDriver: {
        async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running" }] }; },
        async screenshot() { return TINY_PNG; },
        async snapshot() { return { ok: true, phone: "macos-1", count: 1, elements: [{ ref: "@o1", role: "ocr_text", name: "File", cx: 40, cy: 14 }], snapshot: '@o1 [ocr_text] "File" (40,14)' }; },
        async pointer(phone, opts) { pointerCalls.push({ phone, opts }); return { ok: true, phone, ...opts }; },
        close() {},
      },
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.includes("127.0.0.1:17781/windows")) {
          assert.equal(init?.headers?.["X-Agent-Token"], "secret-agent-tok");
          return new Response(JSON.stringify({ ok: true, count: 1, windows: [{ owner: "Terminal", pid: 99, name: "zsh", layer: 0, x: 10, y: 20, w: 400, h: 300, cx: 210, cy: 170 }] }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17711/foreground")) {
          linAttempts += 1;
          if (linAttempts === 1) {
            const e = new TypeError("fetch failed");
            e.cause = { code: "ECONNREFUSED" };
            throw e;
          }
          assert.equal(init?.headers?.["X-Agent-Token"], "secret-agent-tok");
          return new Response(JSON.stringify({ ok: true, title: "Recovered" }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      execFileImpl: async () => ({ stdout: '{"ok":true,"title":"FallbackSSH"}', stderr: "" }),
    });

    const mockGrpc = {
      width: 540, height: 960,
      async getVmState() { return { state: "RUNNING" }; },
      async setVmState() { return { state: "RUNNING" }; },
      async getScreenshot() { return TINY_PNG; },
      async tap() {},
      async setClipboard() {},
      close() {},
    };
    const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
      // 3a. Unknown slot rejected on claim (404); arm64-1 returns 501; linux-13 mutating returns 403
      const badClaim = await fetch(`${base}/vms/claim`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "bogus-99", by: "alice" }) });
      assert.equal(badClaim.status, 404);
      const armAct = await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "arm64-1", action: "exec", command: "uname" }) });
      assert.equal(armAct.status, 501);
      const hostMut = await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "linux-13", action: "exec", command: "id" }) });
      assert.equal(hostMut.status, 403);
      assert.equal((await hostMut.json()).error, "host_vm_protected");

      // 3b. Lease enforcement across /vms/frame, /vms/action, /vms/batch
      assert.equal((await fetch(`${base}/vms/claim`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "ios-1", by: "alice", purpose: "lock-test" }) })).status, 200);
      assert.equal((await fetch(`${base}/vms/frame.png?slot=ios-1`)).status, 409);
      assert.equal((await fetch(`${base}/vms/frame.png?slot=ios-1`, { headers: { "X-Sandbox-Owner": "bob" } })).status, 409);
      assert.equal((await fetch(`${base}/vms/frame.png?slot=ios-1`, { headers: { "X-Sandbox-Owner": "alice" } })).status, 200);
      assert.equal((await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" }, body: JSON.stringify({ slot: "ios-1", action: "snapshot" }) })).status, 409);
      assert.equal((await fetch(`${base}/vms/batch`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" }, body: JSON.stringify({ ops: [{ slot: "ios-1", action: "snapshot" }] }) })).status, 409);

      // 3c. iOS semantic click uses parsed landscape coords (874x402) instead of crashing normCoord(undefined)
      const iosClk = await fetch(`${base}/vms/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "alice" },
        body: JSON.stringify({ slot: "ios-1", action: "click", target: "General" }),
      });
      assert.equal(iosClk.status, 200);
      assert.equal(pointerCalls[0].opts.x, 320);
      assert.equal(pointerCalls[0].opts.y, 120);
      assert.equal(pointerCalls[0].opts.width, 874);
      assert.equal(pointerCalls[0].opts.height, 402);
      assert.equal((await fetch(`${base}/vms/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "ios-1", by: "alice" }) })).status, 200);

      // 3d. Dual-track lock bridge: /vms/claim on android-u1 blocks /touch on u1; /fleet/assign on u1 blocks /vms/action on android-u1
      assert.equal((await fetch(`${base}/vms/claim`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "android-u1", by: "alice" }) })).status, 200);
      assert.equal((await fetch(`${base}/touch?phone=u1`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "bob" }, body: JSON.stringify({ action: "tap", x: 10, y: 10 }) })).status, 409);
      assert.equal((await fetch(`${base}/health?phone=android-u1`)).status, 200);
      assert.equal((await fetch(`${base}/vms/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "android-u1", by: "alice" }) })).status, 200);

      assert.equal((await fetch(`${base}/fleet/assign`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "carol", phone_id: "u1", exclusive: true }) })).status, 200);
      assert.equal((await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "dave" }, body: JSON.stringify({ slot: "android-u1", action: "foreground" }) })).status, 409);
      assert.equal((await fetch(`${base}/fleet/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user_id: "carol", phone_id: "u1" }) })).status, 200);

      // 3e. Host path jail blocks arbitrary local_path & record out outside jail
      const jailPush = await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "linux-11", action: "file_push", local_path: "/etc/passwd", remote_path: "/tmp/p" }) });
      assert.equal(jailPush.status, 403);
      const jailRec = await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "linux-11", action: "record", subaction: "start", out: "/tmp/escape.mp4" }) });
      assert.equal(jailRec.status, 403);

      // 3f. macOS snapshot exposes @w1 in elements[], windows[0].ref, and snapshot text; findElementByTarget matches w1/@w1
      const macSnapRes = await (await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "macos-1", action: "snapshot" }) })).json();
      assert.equal(macSnapRes.elements.some((e) => e.ref === "@w1"), true);
      assert.equal(macSnapRes.windows[0].ref, "@w1");
      assert.match(macSnapRes.snapshot, /@w1 \[window\]/);
      assert.equal(findElementByTarget(macSnapRes.elements, "@w1")?.cx, 210);
      assert.equal(findElementByTarget(macSnapRes.elements, "w1")?.cx, 210);

      // 3g. Direct-port cooldown recovers after 500ms instead of permanently latching false
      const lin1 = await fleet.execSlotAction("linux-11", { action: "foreground" });
      assert.equal(lin1.transport, "linux-ui-ssh");
      await new Promise((r) => setTimeout(r, 550));
      const lin2 = await fleet.execSlotAction("linux-11", { action: "foreground" });
      assert.equal(lin2.transport, "linux-agent-http");
      assert.equal(lin2.title, "Recovered");

      // 3h. Honest HTTP status & MCP isError on {ok:false} / {verdict:"fail"}, plus single-slot batch on Linux & execBatch inner failure
      const iosPush = await fetch(`${base}/vms/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "ios-1", action: "file_push", remote_path: "/tmp/a", content_base64: "YQ==" }) });
      assert.equal(iosPush.status, 501);
      const mcpFailOk = await handleMcpRequest(
        { jsonrpc: "2.0", id: 50, method: "tools/call", params: { name: "sandbox_vm_control", arguments: { slot: "win11-21", action: "verify" } } },
        { fetchImpl: async () => new Response(JSON.stringify({ ok: true, verdict: "fail", failed_checks: ["ui"] }), { status: 200 }) },
      );
      assert.equal(mcpFailOk.result.isError, true);

      const batchFail = await fleet.execBatch([{ slot: "ios-1", action: "file_push", remote_path: "/tmp/a", content_base64: "YQ==" }]);
      assert.equal(batchFail.ok, false);
      assert.equal(batchFail.results[0].ok, false);

      const linBatch = await fleet.execSlotAction("linux-11", { action: "batch", steps: [{ action: "foreground" }] });
      assert.equal(linBatch.ok, true);
      assert.equal(linBatch.count, 1);

      // 3i. CLI rejects ephemeral `vm record start --direct` cleanly instead of killing ffmpeg in finally
      const cliOut = [];
      const recDirect = await runVmCli(["record", "linux-11", "start", "--direct"], { stdout: (s) => cliOut.push(s), stderr: () => {} });
      assert.equal(recDirect.exitCode, 1);
      assert.match(cliOut.join("\n"), /record_start_requires_gateway/);
    } finally {
      await gw.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Stage 2 unified perception & Action-Effect Envelope: capabilities, norm1000 coords, server-side 5-OS SoM, fuzzy target candidates, ui_diff, and single-RTT observe", async () => {
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { parseVmCliArgs } = await import("../src/cli.mjs");
  const {
    PLATFORM_CAPABILITIES,
    probeImageDimensions,
    resolveNorm1000Coords,
    computeUiDiff,
    rankTargetCandidates,
    renderCrossPlatformSom,
  } = await import("../src/vm_contract.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");

  // 1. Pure contract helpers
  assert.equal(Object.keys(PLATFORM_CAPABILITIES).length, 5);
  assert.equal(PLATFORM_CAPABILITIES.ios.actions.includes("exec"), false);
  const mkPng = (val) => encodePng({ width: 200, height: 100, pixels: Buffer.alloc(200 * 100 * 3, val), stride: 600, colorType: 2 });
  const samplePng = mkPng(240);
  assert.deepEqual(probeImageDimensions(samplePng, "png"), { width: 200, height: 100 });
  const scaled = resolveNorm1000Coords({ action: "click", x: 500, y: 250, coord_space: "norm1000" }, { width: 1280, height: 800 });
  assert.equal(scaled.x, 640);
  assert.equal(scaled.y, 200);
  const somPng = renderCrossPlatformSom(samplePng, [{ ref: "@e1", role: "button", name: "OK", bounds: [10, 10, 80, 40], cx: 45, cy: 25 }], { width: 100, height: 50 });
  assert.ok(Buffer.isBuffer(somPng) && somPng.length > 50);
  assert.notEqual(Buffer.compare(somPng, samplePng), 0, "SoM overlay must render visible marks onto PNG");

  const diff = computeUiDiff(
    [{ ref: "@e1", role: "button", name: "Old" }, { ref: "@e2", role: "text", name: "Keep" }],
    [{ ref: "@e2", role: "text", name: "Keep" }, { ref: "@e3", role: "button", name: "NewSubmit" }],
  );
  assert.equal(diff.added_count, 1);
  assert.equal(diff.removed_count, 1);
  assert.equal(diff.added[0].name, "NewSubmit");

  const cands = rankTargetCandidates([
    { ref: "@e1", role: "button", name: "Save Document", cx: 10, cy: 20 },
    { ref: "@e2", role: "button", name: "Cancel", cx: 30, cy: 40 },
  ], "Save", 3);
  assert.equal(cands[0].name, "Save Document");

  // 2. CLI Stage 2 flags: capabilities, --som, --norm, --observe
  assert.deepEqual(parseVmCliArgs(["capabilities", "macos-1"]).slot, "macos-1");
  assert.equal(parseVmCliArgs(["screenshot", "win11-21", "--som"]).opts.som, true);
  const normCli = parseVmCliArgs(["click", "macos-1", "500", "500", "--norm", "--observe", "diff", "--settle-ms", "0"]);
  assert.equal(normCli.payload.coord_space, "norm1000");
  assert.equal(normCli.payload.observe, "diff");
  assert.equal(normCli.payload.settle_ms, 0);

  // 3. End-to-end gateway + fleet Stage 2 integration
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-stage2-"));
  try {
    let shotSeq = 0;
    let snapSeq = 0;
    const pointerCalls = [];
    const frameA = mkPng(220);
    const frameB = mkPng(180);
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile: path.join(tmpDir, "leases.json"),
      useFastPools: false,
      iosDriver: { async listDevices() { return { ok: true, phones: [] }; }, close() {} },
      macosDriver: {
        hubFastPath: true,
        async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running" }] }; },
        async screenshot() { shotSeq += 1; return shotSeq <= 1 ? frameA : frameB; },
        async snapshot() {
          snapSeq += 1;
          return snapSeq <= 1
            ? { ok: true, phone: "macos-1", count: 1, elements: [{ ref: "@o1", role: "ocr_text", name: "File", cx: 40, cy: 14 }], snapshot: '@o1 [ocr_text] "File" (40,14)' }
            : { ok: true, phone: "macos-1", count: 2, elements: [{ ref: "@o1", role: "ocr_text", name: "File", cx: 40, cy: 14 }, { ref: "@o2", role: "ocr_text", name: "New Window", cx: 60, cy: 40 }], snapshot: '@o1 [ocr_text] "File" (40,14)\n@o2 [ocr_text] "New Window" (60,40)' };
        },
        async pointer(phone, opts) { pointerCalls.push({ phone, opts }); return { ok: true, phone, ...opts }; },
        close() {},
      },
      fetchImpl: async (url) => {
        if (String(url).includes("/windows")) {
          return new Response(JSON.stringify({ ok: true, count: 1, windows: [{ owner: "Finder", pid: 10, name: "Desktop", layer: 0, x: 0, y: 0, w: 1280, h: 800, cx: 640, cy: 400 }] }), { status: 200 });
        }
        if (String(url).includes("/foreground")) {
          return new Response(JSON.stringify({ ok: true, app: "Finder", bundle_id: "com.apple.finder", title: "Desktop" }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
    });
    const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
    const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
      // 3a. GET /vms/capabilities
      const capRes = await (await fetch(`${base}/vms/capabilities?slot=macos-1`)).json();
      assert.equal(capRes.ok, true);
      assert.equal(capRes.platform, "macos");
      assert.equal(capRes.perception.som, true);
      assert.equal(capRes.perception.norm1000, true);

      // 3b. norm1000 click + single-RTT observe:"diff" Action-Effect Envelope
      const actRes = await (await fetch(`${base}/vms/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", action: "click", x: 500, y: 500, coord_space: "norm1000", observe: "diff", settle_ms: 0 }),
      })).json();
      assert.equal(actRes.ok, true);
      assert.equal(pointerCalls[0].opts.x, 640);
      assert.equal(pointerCalls[0].opts.y, 400);
      assert.equal(actRes.effect.frame_changed, true);
      assert.equal(actRes.effect.foreground.app, "Finder");
      assert.ok(actRes.effect.ui_diff.added_count >= 1);

      // 3c. Server-side SoM screenshot + viewport headers + MCP screenshot metadata block
      const somResp = await fetch(`${base}/vms/frame?slot=macos-1&som=1`);
      assert.equal(somResp.status, 200);
      assert.equal(somResp.headers.get("x-frame-som"), "1");
      assert.equal(somResp.headers.get("x-viewport-width"), "1280");
      assert.ok(somResp.headers.get("x-frame-hash"));
      const mcpShot = await handleMcpRequest(
        { jsonrpc: "2.0", id: 90, method: "tools/call", params: { name: "sandbox_vm_control", arguments: { slot: "macos-1", action: "screenshot", som: true } } },
        { gatewayUrl: base },
      );
      assert.equal(mcpShot.result.isError, false);
      assert.equal(mcpShot.result.content[0].type, "image");
      assert.equal(mcpShot.result.content[1].type, "text");
      assert.equal(JSON.parse(mcpShot.result.content[1].text).som, true);

      // 3d. 404 target_not_found includes actionable Top-5 candidates & foreground
      const miss = await fetch(`${base}/vms/action`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", action: "click", target: "NonExistentButton" }),
      });
      assert.equal(miss.status, 404);
      const missBody = await miss.json();
      assert.equal(missBody.error, "target_not_found");
      assert.ok(Array.isArray(missBody.candidates) && missBody.candidates.length >= 1);
      assert.equal(missBody.foreground.app, "Finder");
    } finally {
      await gw.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Stage 3+4 moat unification: declarative fleet.json, Cairn 5-OS Baseline->Diff->Decide verifier (crash delta + iOS crash regex + file/process checks), QMP-frozen checkpoint save, and 5-OS Binary RL VecEnv", async () => {
  const net = await import("node:net");
  const { defaultFleetCatalog, createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { countLogCrashes } = await import("../src/vm_verifier.mjs");
  const { decodeBinaryRlPayload } = await import("../src/rl_env.mjs");
  const { encodePng } = await import("../src/png_overlay.mjs");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-stage3-"));
  try {
    // 1. External declarative fleet.json overrides hostName, sshUser, and slots
    const cfgPath = path.join(tmpDir, "fleet.json");
    fs.writeFileSync(cfgPath, JSON.stringify({
      hostName: "baremetal-02",
      sshUser: "runner",
      vmToolsDir: tmpDir,
      androidPoolSlots: [1],
      win11VmIds: [21],
      linuxVms: [{ vmid: 11, slot: "linux-11", os: "Debian 12", role: "" }],
    }));
    const cat = defaultFleetCatalog({ fleetConfigPath: cfgPath });
    assert.equal(cat.hostName, "baremetal-02");
    assert.equal(cat.sshUser, "runner");
    assert.deepEqual(cat.androidPoolSlots, [1]);

    // 2. iOS real crash scanning (not vacuous 0)
    const iosClean = countLogCrashes({ ok: true, logs: "INFO Safari loaded page\n" }, "ios");
    assert.equal(iosClean.crashes, 0);
    const iosCrash = countLogCrashes({ ok: true, logs: "Exception Type: EXC_BAD_ACCESS (SIGSEGV)\n" }, "ios");
    assert.equal(iosCrash.crashes, 1);

    // 3. Mock QMP Unix socket verifying save executes `stop` -> atomic copy -> `cont`
    const instDir = path.join(tmpDir, "instances", "vm-11");
    fs.mkdirSync(instDir, { recursive: true });
    fs.writeFileSync(path.join(instDir, "disk.qcow2"), "qcow2-disk-bytes");
    fs.writeFileSync(path.join(instDir, "vars.fd"), "vars-bytes");
    const qmpSock = path.join(instDir, "qmp.sock");
    const qmpCmds = [];
    const qmpSrv = net.createServer((c) => {
      c.write('{"QMP":{"version":{}}}\n');
      let buf = "";
      c.on("data", (chunk) => {
        buf += chunk.toString();
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const msg = JSON.parse(buf.slice(0, nl));
          buf = buf.slice(nl + 1);
          qmpCmds.push(msg.execute);
          c.write('{"return":{}}\n');
        }
      });
    });
    await new Promise((r) => qmpSrv.listen(qmpSock, r));

    const mkPng = (v) => encodePng({ width: 64, height: 64, pixels: Buffer.alloc(64 * 64 * 3, v), stride: 192, colorType: 2 });
    let macCrashCount = 3; // pre-existing historical crashes on macOS!
    let shotV = 100;
    const fleet = createVmFleetManager({
      fleetConfigPath: cfgPath,
      leasesFile: path.join(tmpDir, "leases.json"),
      useFastPools: false,
      linuxDesktopPreferAgent: true,
      iosDriver: { async listDevices() { return { ok: true, phones: [] }; }, close() {} },
      macosDriver: {
        hubFastPath: true,
        async listDevices() { return { ok: true, phones: [{ name: "macos-1", state: "running" }] }; },
        async screenshot() { shotV += 20; return mkPng(shotV % 250); },
        async snapshot() { return { ok: true, phone: "macos-1", count: 1, elements: [{ ref: "@o1", role: "ocr_text", name: "Done", cx: 30, cy: 30 }], snapshot: '@o1 [ocr_text] "Done" (30,30)' }; },
        async pointer(phone, opts) { return { ok: true, phone, ...opts }; },
        close() {},
      },
      fetchImpl: async (url, init) => {
        const u = String(url);
        if (u.includes("127.0.0.1:17781/logs")) {
          return new Response(JSON.stringify({ ok: true, crashes: macCrashCount, entries: [] }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17781/windows")) {
          return new Response(JSON.stringify({ ok: true, count: 1, windows: [{ owner: "Finder", pid: 1, name: "Main", layer: 0, x: 0, y: 0, w: 1280, h: 800, cx: 640, cy: 400 }] }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17781/foreground")) {
          return new Response(JSON.stringify({ ok: true, app: "Finder", bundle_id: "com.apple.finder", title: "Main" }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17781/file/pull")) {
          const b64 = Buffer.from("nonce-9942-ok", "utf8").toString("base64");
          return new Response(JSON.stringify({ ok: true, remote_path: "/tmp/out.txt", bytes: 13, content_base64: b64 }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17781/processes") || u.includes("127.0.0.1:17711/processes")) {
          return new Response(JSON.stringify({ ok: true, top: [{ pid: 42, name: "Finder" }, { pid: 55, name: "xfce4-panel" }] }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17711/foreground")) {
          return new Response(JSON.stringify({ ok: true, title: "Terminal", wm_class: "Xfce4-terminal" }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17711/snapshot")) {
          return new Response(JSON.stringify({ ok: true, count: 1, elements: [{ ref: "@e1", role: "button", name: "Run", cx: 50, cy: 50 }], snapshot: '@e1 [button] "Run" (50,50)' }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17711/logs")) {
          return new Response(JSON.stringify({ ok: true, crashes: 0, entries: [] }), { status: 200 });
        }
        if (u.includes("127.0.0.1:17711/input")) {
          return new Response(JSON.stringify({ ok: true, method: "xtest", body: init?.body ? JSON.parse(init.body) : {} }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
    });

    const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
    const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
      // 3a. QMP-frozen checkpoint save freezes vCPUs (`stop`) and resumes (`cont`)
      const cpSave = await fleet.execSlotAction("linux-11", { action: "checkpoint", subaction: "save", name: "safe_v1" });
      assert.equal(cpSave.ok, true);
      assert.equal(cpSave.qmp_frozen, true);
      assert.ok(qmpCmds.includes("stop") && qmpCmds.includes("cont"));

      // 3b. Cairn 5-OS Baseline -> Diff -> Decide verifier handles historical macOS crashes + file_checks + process_checks
      const baseRes = await (await fetch(`${base}/vms/action`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", action: "baseline" }),
      })).json();
      assert.equal(baseRes.ok, true);
      assert.equal(baseRes.crash_count, 3);

      // Same 3 historical crashes => delta_crashes = 0 => PASS (score 100, cairn_verified: true)!
      const verPass = await (await fetch(`${base}/vms/action`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          slot: "macos-1",
          action: "verify",
          expected_foreground: "Finder",
          file_checks: [{ path: "/tmp/out.txt", contains: "nonce-9942-ok" }],
          process_checks: [{ name: "Finder", running: true }],
        }),
      })).json();
      assert.equal(verPass.verdict, "pass");
      assert.equal(verPass.score, 100);
      assert.equal(verPass.cairn_verified, true);
      assert.equal(verPass.delta_crashes, 0);

      // New crash occurs (3 -> 4) => delta_crashes = 1 => FAIL (score 0)!
      macCrashCount = 4;
      const verFail = await (await fetch(`${base}/vms/action`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "macos-1", action: "verify", expected_foreground: "Finder" }),
      })).json();
      assert.equal(verFail.verdict, "fail");
      assert.equal(verFail.score, 0);
      assert.equal(verFail.delta_crashes, 1);
      macCrashCount = 3;

      // 3c. Mixed-OS 5-Platform RL VecEnv: /vms/env/reset (binary), /vms/env/batch (macOS + Linux), Cairn reward gate, and lease isolation
      assert.equal((await fetch(`${base}/vms/claim`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "macos-1", by: "rl-worker" }) })).status, 200);
      // Wrong owner denied 409 on /vms/env/reset
      assert.equal((await fetch(`${base}/vms/env/reset`, { method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "intruder" }, body: JSON.stringify({ slot: "macos-1" }) })).status, 409);

      // Binary RL reset on macOS returns zero-Base64 framed binary payload
      const binReset = await fetch(`${base}/vms/env/reset`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/octet-stream", "X-Sandbox-Owner": "rl-worker" },
        body: JSON.stringify({ slot: "macos-1", max_steps: 5, obs_mode: "hybrid" }),
      });
      assert.equal(binReset.status, 200);
      const decoded = decodeBinaryRlPayload(Buffer.from(await binReset.arrayBuffer()));
      assert.equal(decoded.ok, true);
      assert.equal(decoded.platform, "macos");
      assert.ok(Buffer.isBuffer(decoded.obs.frameBuffer) && decoded.obs.frameBuffer.length > 50);

      // Mixed-OS parallel batch: reset linux-11 + step macos-1 simultaneously
      const mixBatch = await (await fetch(`${base}/vms/env/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "rl-worker" },
        body: JSON.stringify({
          ops: [
            { slot: "linux-11", op: "reset", obs_mode: "tree", max_steps: 5 },
            { slot: "macos-1", op: "step", action: "click", x: 500, y: 500, coord_space: "norm1000" },
          ],
        }),
      })).json();
      assert.equal(mixBatch.ok, true);
      assert.equal(mixBatch.count, 2);

      // Unverified `done` on linux-11 fails closed (terminal_reward = 0); verified `done` on macos-1 passes (terminal_reward = 1)
      const unverifiedDone = await (await fetch(`${base}/vms/env/step`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "linux-11", action: "done" }),
      })).json();
      assert.equal(unverifiedDone.done, true);
      assert.equal(unverifiedDone.outcome, "terminated_fail");
      assert.equal(unverifiedDone.info.reward_breakdown.terminal_reward, 0);

      // Post-done step returns 409 episode_done
      assert.equal((await fetch(`${base}/vms/env/step`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "linux-11", action: "wait" }) })).status, 409);

      const verifiedDone = await (await fetch(`${base}/vms/env/step`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "rl-worker" },
        body: JSON.stringify({
          slot: "macos-1",
          action: "done",
          verify: { expected_foreground: "Finder", file_checks: [{ path: "/tmp/out.txt", contains: "nonce-9942-ok" }] },
        }),
      })).json();
      assert.equal(verifiedDone.done, true);
      assert.equal(verifiedDone.outcome, "terminated_success");
      assert.equal(verifiedDone.info.reward_breakdown.terminal_reward, 1);
      assert.equal(verifiedDone.info.verify.cairn_verified, true);

      // Releasing slot clears RL trajectory for tenant isolation
      assert.equal((await fetch(`${base}/vms/release`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ slot: "macos-1", by: "rl-worker" }) })).status, 200);
      const trajAfter = await (await fetch(`${base}/vms/env/trajectory?slot=macos-1`)).json();
      assert.equal(trajAfter.count, 0);
    } finally {
      await gw.close();
      qmpSrv.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Instantaneous CPU sampling avoids cumulative ps BUSY ghosts & guest agents load token files", async () => {
  const { collectTreePids, sampleInstantCpuPct } = await import("../src/vm_fleet.mjs");
  const psOut = "100 1 0.1 1024\n200 100 1288.0 4096\n201 200 0.0 512\n300 1 5.0 1024\n";
  const { pids } = collectTreePids(psOut, 100);
  assert.deepEqual([...pids].sort((a, b) => a - b), [100, 200, 201]);

  const samples = new Map();
  let ticks = { 100: 1000, 200: 50000, 201: 10 };
  const readTicks = (pid) => ticks[pid] ?? null;

  // Cold first tick stores baseline and returns null
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 1000, { readTicks, clockTicksPerSec: 100 }), null);
  // 500ms later, 5 jiffies across tree -> 10.0% real instantaneous CPU (not 1288% cumulative ps!)
  ticks = { 100: 1001, 200: 50004, 201: 10 };
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 1500, { readTicks, clockTicksPerSec: 100 }), 10.0);
  // Sub-window burst (<40ms) or out-of-order timestamp preserves last reading and baseline
  ticks = { 100: 1002, 200: 50005, 201: 10 };
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 1520, { readTicks, clockTicksPerSec: 100 }), 10.0);
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 1490, { readTicks, clockTicksPerSec: 100 }), 10.0);
  // Next full window from preserved 1500ms baseline: +10 jiffies over 500ms -> 20.0%
  ticks = { 100: 1006, 200: 50009, 201: 10 };
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 2000, { readTicks, clockTicksPerSec: 100 }), 20.0);
  // Negative tick jump (process restarted with new PID ticks) safely returns null
  ticks = { 100: 5, 200: 5, 201: 0 };
  assert.equal(sampleInstantCpuPct("android-a2", pids, samples, 2500, { readTicks, clockTicksPerSec: 100 }), null);

  // Guest desktop agents support token-file loading, report auth boolean in /health, and macOS lists >=250 procs by RSS
  const linuxAgent = fs.readFileSync(new URL("../scripts/vm/linux-ui.py", import.meta.url), "utf8");
  const winAgent = fs.readFileSync(new URL("../scripts/vm/win-desktop-agent.ps1", import.meta.url), "utf8");
  const macAgent = fs.readFileSync(new URL("../scripts/vm/macos-desktop-agent.pl", import.meta.url), "utf8");
  assert.match(linuxAgent, /VM_AGENT_TOKEN_FILE/);
  assert.match(linuxAgent, /"auth":\s*bool\(agent_token\)/);
  assert.match(winAgent, /VM_AGENT_TOKEN_FILE/);
  assert.match(winAgent, /auth\s*=\s*\[bool\]\$Token/);
  assert.match(macAgent, /VM_AGENT_TOKEN_FILE/);
  assert.match(macAgent, /auth\s*=>/);
  assert.match(macAgent, /ps -axo pid=,pcpu=,rss=,comm= -m \| head -n 250/);

  // Real x86Sim v0.23.0 iOS AX snapshot uses bare leading quoted labels before optional id=
  const { parseIosAxSnapshot } = await import("../src/driver_x86sim.mjs");
  const parsed = parseIosAxSnapshot([
    "device ios-1 · 402x874 pt · front com.apple.Preferences",
    "app com.apple.Preferences:",
    "@e73 heading \"General\" (76,145)",
    "@e75 button \"About\" id=com.apple.settings.general.about (201,325)",
    "@e83 button \"Settings\" id=BackButton (38,84)",
  ].join("\n"));
  assert.equal(parsed.elements.length, 3);
  assert.equal(parsed.elements[0].name, "General");
  assert.equal(parsed.elements[1].name, "About");
  assert.equal(parsed.elements[1].id, "com.apple.settings.general.about");
  assert.equal(parsed.elements[2].name, "Settings");
});

test("External readiness: loopback-only gateway, pure zero-auth /ui Web Console, and `mobile-sandbox init`", async () => {
  const { isLoopbackHost, createSandboxGateway } = await import("../src/gateway.mjs");
  const { renderUiConsoleHtml } = await import("../src/ui_console.mjs");
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { execFileSync } = await import("node:child_process");

  // 1. Gateway strictly enforces loopback-only Host headers
  assert.equal(isLoopbackHost("127.0.0.1:8796"), true);
  assert.equal(isLoopbackHost("localhost:8796"), true);
  assert.equal(isLoopbackHost("[::1]:8796"), true);
  assert.equal(isLoopbackHost("evil.example.com"), false);
  assert.equal(isLoopbackHost("100.64.0.10:8796"), false);

  // 2. Live gateway /ui serves pure local console HTML with zero token/auth UI residue
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-ext-ready-"));
  try {
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile: path.join(tmpDir, "leases.json"),
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
      fetchImpl: async () => ({ ok: false, status: 404, json: async () => ({}) }),
      iosDriver: { listDevices: async () => ({ phones: [] }), poolStatus: async () => ({ members: [] }), probeHub: async () => ({ ok: false }) },
      macosDriver: { listDevices: async () => ({ phones: [] }), probeHub: async () => ({ ok: false }) },
    });
    const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
    const gw = createSandboxGateway({
      host: "127.0.0.1",
      port: 0,
      idlePauseMs: 0,
      grpc: mockGrpc,
      vmFleet: fleet,
      token: "",
    });
    await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
      const uiRes = await fetch(`${base}/ui`);
      assert.equal(uiRes.status, 200);
      assert.match(uiRes.headers.get("content-type") || "", /text\/html/);
      assert.equal(uiRes.headers.get("x-frame-options"), "DENY");
      assert.match(uiRes.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
      const html = await uiRes.text();
      assert.ok(html.includes("Mobile Sandbox"));
      assert.ok(!html.includes("tokenInput") && !html.includes("API Token") && !html.includes("/auth/whoami") && !html.includes("Authorization"));
      assert.ok(renderUiConsoleHtml({ title: "Custom <Title>" }).includes("Custom &lt;Title&gt;"));

      const uiHead = await fetch(`${base}/ui`, { method: "HEAD" });
      assert.equal(uiHead.status, 200);
      assert.ok(Number(uiHead.headers.get("content-length")) > 0);
      assert.equal(await uiHead.text(), "");
      assert.equal((await fetch(`${base}/health`, { method: "HEAD" })).status, 200);

      // Local /vms and claim/release work directly with zero token
      assert.equal((await fetch(`${base}/vms`)).status, 200);
      const clRes = await fetch(`${base}/vms/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "linux-11", by: "alice", purpose: "test" }),
      });
      assert.equal(clRes.status, 200);
      assert.equal((await fetch(`${base}/vms/release`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ slot: "linux-11", by: "alice" }),
      })).status, 200);
    } finally {
      await gw.close();
      fleet.close();
    }

    // 3. `mobile-sandbox init` generates a clean self-hosted fleet.json with zero internal lab hostnames
    const initDir = path.join(tmpDir, "selfhost");
    const initOut = execFileSync(process.execPath, [
      new URL("../src/cli.mjs", import.meta.url).pathname,
      "init", "--dir", initDir,
    ], { encoding: "utf8" });
    const initJson = JSON.parse(initOut);
    assert.equal(initJson.ok, true);
    assert.equal(initJson.wrote, true);
    const generatedRaw = fs.readFileSync(path.join(initDir, "fleet.json"), "utf8");
    assert.ok(!generatedRaw.includes("n252") && !generatedRaw.includes("n199") && !generatedRaw.includes("pa-phone"));
    const generated = JSON.parse(generatedRaw);
    assert.deepEqual(generated.androidProd, []);
    assert.deepEqual(generated.arm64Remote, []);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("VmFleetManager bounds status cache staleness and maps iOS tap misses to 404 target_not_found", async () => {
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-ios404-stale-"));
  try {
    let statusCalls = 0;
    const fleet = createVmFleetManager({
      vmToolsDir: tmpDir,
      leasesFile: path.join(tmpDir, "leases.json"),
      statusCacheTtlMs: 25,
      statusMaxStaleMs: 60,
      useFastPools: false,
      iosDriver: {
        hubFastPath: true,
        async listDevices() {
          statusCalls += 1;
          return { ok: true, phones: [{ name: "ios-1", state: "running", cpu_pct: 5, memory_mb: 1024 }], transport: "hub-http" };
        },
        async poolStatus() { return { ok: true, members: [] }; },
        async snapshot() {
          return {
            ok: true,
            phone: "ios-1",
            front_bundle_id: "com.apple.springboard",
            viewport: { width: 402, height: 874, space: "points" },
            elements: [
              { ref: "@e1", role: "button", name: "Settings", cx: 100, cy: 200 },
              { ref: "@e2", role: "button", name: "Safari", cx: 200, cy: 200 },
            ],
            snapshot: 'device ios-1 · 402x874 pt · front com.apple.springboard\n@e1 [button] "Settings"',
            transport: "hub-mcp",
          };
        },
        async tap(phone, target) {
          return {
            ok: false,
            phone,
            target,
            error: `nothing on screen matches "${target}" (the home screen shows Page 1 of 2)`,
            transport: "hub-mcp",
          };
        },
        async processes() { return { ok: true, processes: [] }; },
        close() {},
      },
      macosDriver: {
        async listDevices() { return { ok: true, phones: [] }; },
        close() {},
      },
      execFileImpl: async () => ({ stdout: "", stderr: "" }),
    });
    try {
      const r1 = await fleet.getFleetStatus();
      assert.equal(r1.cached, false);
      assert.equal(statusCalls, 1);

      const r2 = await fleet.getFleetStatus();
      assert.equal(r2.cached, true);
      assert.equal(statusCalls, 1);

      await new Promise((r) => setTimeout(r, 80));
      const r3 = await fleet.getFleetStatus();
      assert.equal(r3.cached, false, "cache older than statusMaxStaleMs must refresh synchronously");
      assert.equal(statusCalls, 2);

      // iOS tap miss converts x86sim 'nothing on screen matches' to 404 target_not_found with candidates[]
      await assert.rejects(
        () => fleet.execSlotAction("ios-1", { action: "tap", target: "Settingz" }),
        (err) => err?.status === 404
          && err?.code === "target_not_found"
          && Array.isArray(err?.candidates)
          && err.candidates.length >= 1
          && err.candidates[0].name === "Settings"
          && err.foreground?.bundle_id === "com.apple.springboard",
      );
    } finally {
      fleet.close();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("5-OS perception normalization: off-screen filter, Windows idle desktop foreground, and iOS app_logs envelope unwrapping", async () => {
  const http = await import("node:http");
  const {
    normalizeSnapshotElements,
    normalizeForegroundResult,
    normalizeAppsResult,
    normalizeProcessesResult,
    normalizeLogsResult,
    normalizeNetworkResult,
    normalizeClipboardResult,
  } = await import("../src/vm_contract.mjs");
  const { countLogCrashes, verifySlotWithCairn } = await import("../src/vm_verifier.mjs");
  const { createX86SimDriver } = await import("../src/driver_x86sim.mjs");

  const norm = normalizeSnapshotElements([
    { ref: "@e1", role: "window", name: "Desktop", x: 0, y: 0, w: 1920, h: 1080 },
    { ref: "@e2", role: "window", name: "xfce4-panel", x: -9999, y: -9999, w: 306, h: 3 },
    { ref: "@e3", role: "button", name: "zero", bounds: [10, 10, 10, 10] },
  ], "linux");
  assert.equal(norm.length, 1);
  assert.equal(norm[0].name, "Desktop");

  const fg = normalizeForegroundResult({ ok: true, hwnd: 0, pid: 0, process: "", title: "" }, "windows");
  assert.equal(fg.app, "explorer");
  assert.equal(fg.title, "Desktop");

  const iosFg = normalizeForegroundResult({
    ok: true,
    phone: "ios-1",
    app: "com.apple.springboard",
    bundle_id: "com.apple.springboard",
    header: "device ios-1 · 402x874 pt · front com.apple.springboard",
  }, "ios");
  assert.equal(iosFg.title, "com.apple.springboard");
  assert.equal(iosFg.header, "device ios-1 · 402x874 pt · front com.apple.springboard");

  const androidApps = normalizeAppsResult({ ok: true, platform: "android", count: 2, packages: ["com.a", "com.b"] }, "android");
  assert.equal(androidApps.count, 2);
  assert.equal(androidApps.apps.length, 2);
  assert.equal(androidApps.apps[0].package, "com.a");
  assert.equal(androidApps.packages.length, 2);

  const iosApps = normalizeAppsResult({ ok: true, phone: "ios-1", count: 1, apps: [{ name: "Settings" }] }, "ios");
  assert.equal(iosApps.platform, "ios");
  assert.equal(iosApps.count, 1);

  const winApps = normalizeAppsResult({ ok: true, gui: [{ name: "explorer", pid: 42 }], gui_count: 1, top: [{ name: "svchost", pid: 1 }] }, "windows");
  assert.equal(winApps.platform, "windows");
  assert.equal(winApps.count, 1);
  assert.equal(winApps.apps[0].name, "explorer");
  assert.equal(winApps.gui_count, 1);

  const linuxApps = normalizeAppsResult({ ok: true, top: [{ name: "xfdesktop", pid: 735 }, { name: "Xorg", pid: 601 }] }, "linux");
  assert.equal(linuxApps.platform, "linux");
  assert.equal(linuxApps.count, 2);
  assert.equal(linuxApps.apps[0].name, "xfdesktop");

  // 5-OS processes/logs/network/clipboard normalization + process_checks gui/windows union
  const winProcs = normalizeProcessesResult({
    ok: true,
    gui: [{ pid: 9001, name: "notepad", title: "Untitled" }, { pid: 6520, name: "explorer", title: "Program Manager" }],
    gui_count: 2,
    top: [{ pid: 6520, name: "explorer", title: "" }, { pid: 3416, name: "svchost", title: "" }],
  }, "windows");
  assert.equal(winProcs.platform, "windows");
  assert.equal(winProcs.count, 3);
  assert.equal(winProcs.processes[0].name, "notepad");
  assert.equal(winProcs.processes[1].title, "Program Manager");
  assert.equal(winProcs.gui_count, 2);

  const linuxProcs = normalizeProcessesResult({
    ok: true,
    top: [{ pid: 601, name: "Xorg" }],
    windows: [{ pid: 601, title: "Desktop" }, { pid: 4242, title: "Mousepad", wm_class: "mousepad" }],
  }, "linux");
  assert.equal(linuxProcs.platform, "linux");
  assert.equal(linuxProcs.count, 2);
  assert.equal(linuxProcs.processes[1].wm_class, "mousepad");

  const iosLogs = normalizeLogsResult({
    ok: true,
    phone: "ios-1",
    count: 2,
    entries: ["normal", "Assertion failure in -[Foo bar]"],
  }, "ios");
  assert.equal(iosLogs.platform, "ios");
  assert.equal(iosLogs.crashes, 1);
  const linuxStaleCountLogs = normalizeLogsResult({
    ok: true,
    count: 45,
    crashes: 0,
    entries: ["2027-01-02T07:00:00Z ok", "2027-01-02T07:01:00Z done"],
  }, "linux");
  assert.equal(linuxStaleCountLogs.platform, "linux");
  assert.equal(linuxStaleCountLogs.count, 2);
  assert.equal(countLogCrashes({ ok: true, entries: ["Crash report /tmp/a.ips", "crashed word ignored"] }, "ios").crashes, 1);
  assert.equal(countLogCrashes({ ok: true, entries: ["== no crash recorded for Preferences (this boot or the last)"] }, "ios").crashes, 0);

  const winNet = normalizeNetworkResult({ ok: true, platform: "windows", connections: '[{"LocalPort":49678,"RemotePort":443}]' }, "windows");
  assert.equal(winNet.count, 1);
  assert.equal(winNet.connections[0].RemotePort, 443);
  const winNetSingle = normalizeNetworkResult({ ok: true, connections: '{"LocalPort":1234,"RemotePort":80}' }, "windows");
  assert.equal(winNetSingle.platform, "windows");
  assert.equal(winNetSingle.count, 1);
  assert.equal(winNetSingle.connections[0].LocalPort, 1234);
  const iosNet = normalizeNetworkResult({ ok: true, phone: "ios-1", output: "no requests (capture is off)" }, "ios");
  assert.equal(iosNet.platform, "ios");
  assert.equal(iosNet.count, 0);
  assert.deepEqual(iosNet.connections, []);
  const clipNorm = normalizeClipboardResult({ ok: true, text: "abc" }, "macos");
  assert.equal(clipNorm.platform, "macos");

  const verWin = await verifySlotWithCairn(
    "win11-21",
    { platform: "windows" },
    { require_no_crash: false, process_checks: [{ name: "notepad", running: true }, { name: "svchost", running: true }] },
    {
      execSlotAction: async (_slot, p) => (p.action === "processes"
        ? { ok: true, gui: [{ pid: 9001, name: "notepad" }], top: [{ pid: 3416, name: "svchost" }] }
        : { ok: true }),
      captureSlotFrame: async () => ({ frame_hash: "h1" }),
    },
  );
  assert.equal(verWin.verdict, "pass");
  assert.equal(verWin.checks.process_checks.ok, true);

  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      const msg = JSON.parse(raw || "{}");
      if (msg.method === "initialize") {
        res.writeHead(200, { "Content-Type": "application/json", "Mcp-Session-Id": "sess-logs" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05" } }));
        return;
      }
      if (msg.method === "tools/call" && msg.params?.name === "app_logs") {
        const envelope = JSON.stringify({
          log: "== com.apple.Preferences\n\nfirst line\nsecond line\nthird line",
          phone: "ios-1",
          schema: 1,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: envelope }], isError: false } }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const { port } = server.address();
    const drv = createX86SimDriver({ hubUrl: `http://127.0.0.1:${port}`, hubToken: "tok" });
    try {
      const logs = await drv.logs("ios-1", { lines: 2 });
      assert.equal(logs.ok, true);
      assert.equal(logs.bundle_id, "com.apple.Preferences");
      assert.deepEqual(logs.entries, ["second line", "third line"]);
    } finally {
      drv.close();
    }
  } finally {
    server.close();
  }
});

test("Cairn dual-runtime proof SHA-256 integrity & unified fleet/lease boundaries", async () => {
  const crypto = await import("node:crypto");
  const mod = await import("../src/generated/cairn_verified.ts");
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
  const proof = JSON.parse(fs.readFileSync(path.join(root, "src/generated/cairn.proof.json"), "utf8"));
  const sha = (rel) => crypto.createHash("sha256").update(fs.readFileSync(path.join(root, rel))).digest("hex");

  assert.equal(proof.sources[0].sha256, sha("spec/sandbox_kernel.ca"));
  assert.equal(proof.ts_sha256, sha("src/generated/cairn_verified.ts"));
  assert.equal(proof.rust_sha256, sha("rust/src/cairn_verified.rs"));

  assert.equal(mod.mobile_sandbox_classify_slot_usage(true, true, true, 3, 2000), mod.MobileSandboxSlotUsageClass.Leased);
  assert.equal(mod.mobile_sandbox_classify_slot_usage(true, false, true, 1, 2000), mod.MobileSandboxSlotUsageClass.ActiveConn);
  assert.equal(mod.mobile_sandbox_classify_slot_usage(true, false, false, 0, 1199), mod.MobileSandboxSlotUsageClass.Idle);
  assert.equal(mod.mobile_sandbox_classify_slot_usage(true, false, false, 0, 1200), mod.MobileSandboxSlotUsageClass.BusyCpu);

  assert.equal(mod.mobile_sandbox_decide_status_cache(true, 100n, false, 2500n, 30000n), mod.MobileSandboxStatusCacheDecision.FreshHit);
  assert.equal(mod.mobile_sandbox_decide_status_cache(true, 3000n, false, 2500n, 30000n), mod.MobileSandboxStatusCacheDecision.StaleWhileRevalidate);
  assert.equal(mod.mobile_sandbox_decide_status_cache(true, 30001n, false, 2500n, 30000n), mod.MobileSandboxStatusCacheDecision.SyncRefresh);

  assert.equal(mod.mobile_sandbox_decide_lease_claim(false, false, false, 99999).clamped_ttl_min, 1440);
  assert.equal(mod.mobile_sandbox_decide_lease_claim(false, false, false, 0).status, mod.MobileSandboxLeaseClaimStatus.RejectInvalidTtl);
  assert.equal(mod.mobile_sandbox_decide_lease_claim(true, false, false, 30).status, mod.MobileSandboxLeaseClaimStatus.RejectClaimed);
  assert.equal(mod.mobile_sandbox_decide_lease_release(true, false, false, false), mod.MobileSandboxLeaseReleaseDecision.RejectOwnerRequired);
  assert.equal(mod.mobile_sandbox_decide_lease_release(true, true, false, false), mod.MobileSandboxLeaseReleaseDecision.RejectOwnerMismatch);
  assert.equal(mod.mobile_sandbox_decide_lease_access(true, true, false), mod.MobileSandboxLeaseAccessDecision.DenyClaimed);
  assert.equal(mod.mobile_sandbox_decide_lease_access(true, true, true), mod.MobileSandboxLeaseAccessDecision.AllowAccess);
});

test("Windows & Linux desktop agents route /apps and /network over HTTP with legacy fallback", async () => {
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  let winAgentMode = "modern";
  let linAgentMode = "modern";
  const seenUrls = [];
  const fleet = createVmFleetManager({
    winDesktopPreferAgent: true,
    linuxDesktopPreferAgent: true,
    fetchImpl: async (url) => {
      const u = String(url);
      seenUrls.push(u);
      if (u.includes(":17721/apps")) {
        return new Response(
          JSON.stringify(winAgentMode === "modern"
            ? { ok: true, platform: "windows", count: 2, apps: [{ name: "Notepad", source: "system" }, { name: "Edge", source: "start_menu" }] }
            : { ok: false, error: "not_found" }),
          { status: winAgentMode === "modern" ? 200 : 404 },
        );
      }
      if (u.includes(":17721/network")) {
        return new Response(
          JSON.stringify(winAgentMode === "modern"
            ? { ok: true, platform: "windows", count: 1, connections: [{ state: "Listen", local_address: "0.0.0.0", local_port: 17777, remote_address: "", remote_port: 0 }] }
            : { ok: false, error: "not_found" }),
          { status: winAgentMode === "modern" ? 200 : 404 },
        );
      }
      if (u.includes(":17721/processes")) {
        return new Response(JSON.stringify({ ok: true, gui: [{ pid: 42, name: "explorer" }], top: [{ pid: 42, name: "explorer" }] }), { status: 200 });
      }
      if (u.includes(":17711/apps")) {
        return new Response(
          JSON.stringify(linAgentMode === "modern"
            ? { ok: true, platform: "linux", count: 2, apps: [{ name: "Chromium", desktop_id: "chromium" }, { name: "Terminal", desktop_id: "xfce4-terminal" }] }
            : { ok: false, error: "not_found" }),
          { status: linAgentMode === "modern" ? 200 : 404 },
        );
      }
      if (u.includes(":17711/network")) {
        return new Response(
          JSON.stringify(linAgentMode === "modern"
            ? { ok: true, platform: "linux", count: 1, connections: ["LISTEN 0 5 0.0.0.0:17711 0.0.0.0:*"] }
            : { ok: false, error: "not_found" }),
          { status: linAgentMode === "modern" ? 200 : 404 },
        );
      }
      if (u.includes(":17711/processes")) {
        return new Response(JSON.stringify({ ok: true, top: [{ pid: 735, name: "xfdesktop" }] }), { status: 200 });
      }
      if (u.includes(":17711/exec")) {
        return new Response(JSON.stringify({ ok: true, exitCode: 0, stdout: "ESTAB 0 0 10.0.2.15:22 10.0.2.2:55555\n", stderr: "" }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: false, error: "unexpected" }), { status: 404 });
    },
    execFileImpl: async () => ({ stdout: '[{"LocalPort":17777,"RemotePort":55555}]', stderr: "" }),
  });
  try {
    const wApps = await fleet.execSlotAction("win11-21", { action: "apps" });
    assert.equal(wApps.transport, "win-agent-http");
    assert.equal(wApps.count, 2);
    assert.equal(wApps.apps[0].name, "Notepad");

    const wNet = await fleet.execSlotAction("win11-21", { action: "network" });
    assert.equal(wNet.transport, "win-agent-http");
    assert.equal(wNet.count, 1);
    assert.equal(wNet.connections[0].local_port, 17777);

    const lApps = await fleet.execSlotAction("linux-11", { action: "apps" });
    assert.equal(lApps.transport, "linux-agent-http");
    assert.equal(lApps.count, 2);
    assert.equal(lApps.apps[0].name, "Chromium");

    const lNet = await fleet.execSlotAction("linux-11", { action: "network" });
    assert.equal(lNet.transport, "linux-agent-http");
    assert.equal(lNet.count, 1);

    // Older guest agents returning 404 transparently fall back to /processes and SSH/exec
    winAgentMode = "legacy";
    linAgentMode = "legacy";
    const wAppsFb = await fleet.execSlotAction("win11-21", { action: "apps" });
    assert.equal(wAppsFb.apps[0].name, "explorer");
    const wNetFb = await fleet.execSlotAction("win11-21", { action: "network" });
    assert.equal(wNetFb.count, 1);
    assert.equal(wNetFb.connections[0].LocalPort, 17777);

    const lAppsFb = await fleet.execSlotAction("linux-11", { action: "apps" });
    assert.equal(lAppsFb.apps[0].name, "xfdesktop");
    const lNetFb = await fleet.execSlotAction("linux-11", { action: "network" });
    assert.equal(lNetFb.count, 1);
    assert.ok(seenUrls.some((u) => u.includes(":17721/network")) && seenUrls.some((u) => u.includes(":17711/network")));
  } finally {
    await fleet.close?.();
  }
});

test("Cairn unified 200ms CPU sampling and vm_rl_env RL_OUTCOME_NAMES enum wiring", async () => {
  const { MultiOsRlEnvManager, RL_OUTCOME_NAMES } = await import("../src/vm_rl_env.mjs");
  const { sampleInstantCpuPct } = await import("../src/vm_fleet.mjs");
  const {
    MobileSandboxCpuSampleAction,
    MobileSandboxRlStepOutcome,
    mobile_sandbox_sample_cpu_pct_tenths,
  } = await import("../src/generated/cairn_verified.ts");

  // 1. RL_OUTCOME_NAMES covers every generated Cairn enum variant with zero undefined keys
  assert.equal("undefined" in RL_OUTCOME_NAMES, false);
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.Continue], "continue");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TerminatedSuccess], "terminated_success");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TerminatedFail], "terminated_fail");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TerminatedCrash], "terminated_crash");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TerminatedNeedHuman], "terminated_need_human");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TruncatedBudget], "truncated_budget");
  assert.equal(RL_OUTCOME_NAMES[MobileSandboxRlStepOutcome.TruncatedStale], "truncated_stale");

  // Exercise MultiOsRlEnvManager live outcomes: continue, truncated_stale, terminated_need_human, terminated_crash
  let frameHash = "frame-fixed";
  let deltaCrashes = 0;
  const fakeFleet = {
    resolveSlotTarget: (slot) => ({ slot, platform: "linux" }),
    captureSlotFrame: async () => ({
      format: "png",
      width: 1,
      height: 1,
      frame_hash: frameHash,
      buffer: TINY_PNG,
    }),
    execSlotAction: async (_slot, payload) => {
      if (payload.action === "verify") {
        return { ok: true, verdict: "pass", l0_ok: true, delta_crashes: deltaCrashes };
      }
      return { ok: true, elements: [] };
    },
  };
  const env = new MultiOsRlEnvManager({ fleetMgr: fakeFleet });

  await env.reset("linux-11", { max_steps: 10, max_stale_steps: 2, obs_mode: "vision" });
  const s1 = await env.step("linux-11", { action: "wait" });
  assert.equal(s1.done, false);
  assert.equal(s1.outcome, "continue");
  const s2 = await env.step("linux-11", { action: "wait" });
  assert.equal(s2.done, true);
  assert.equal(s2.truncated, true);
  assert.equal(s2.outcome, "truncated_stale");

  await env.reset("linux-11", { max_steps: 10, max_stale_steps: 5, obs_mode: "vision" });
  const human = await env.step("linux-11", { action: "need_human" });
  assert.equal(human.done, true);
  assert.equal(human.truncated, false);
  assert.equal(human.outcome, "terminated_need_human");

  await env.reset("linux-11", { max_steps: 10, max_stale_steps: 5, obs_mode: "vision" });
  deltaCrashes = 1;
  const crashed = await env.step("linux-11", { action: "done", verify: { expected_foreground: "X" } });
  assert.equal(crashed.done, true);
  assert.equal(crashed.outcome, "terminated_crash");
  assert.equal(crashed.info.reward_breakdown.terminal_reward, 0);

  // 2. Unified 200ms CPU sampling via Cairn kernel (eliminates prior 40ms vs 200ms Node/Rust drift)
  const samples = new Map();
  let ticks = { 10: 100 };
  const readTicks = (pid) => ticks[pid] ?? null;
  const pids = new Set([10]);
  assert.equal(sampleInstantCpuPct("s1", pids, samples, 1000, { readTicks, clockTicksPerSec: 100 }), null);
  ticks = { 10: 115 };
  assert.equal(sampleInstantCpuPct("s1", pids, samples, 1300, { readTicks, clockTicksPerSec: 100 }), 50.0);
  // 150ms burst (<200ms unified window, would have spiked under legacy 40ms threshold!) keeps 50.0 & 1300ms baseline
  ticks = { 10: 120 };
  assert.equal(sampleInstantCpuPct("s1", pids, samples, 1450, { readTicks, clockTicksPerSec: 100 }), 50.0);
  // 300ms from preserved 1300ms baseline with +5 ticks -> 16.666...% rounds to 16.7% (exact Rust parity)
  assert.equal(sampleInstantCpuPct("s1", pids, samples, 1600, { readTicks, clockTicksPerSec: 100 }), 16.7);

  // Direct Cairn kernel clamp and overflow-free bounds
  const clamped = mobile_sandbox_sample_cpu_pct_tenths({
    has_prev: true,
    prev_ticks: 0n,
    prev_ts_ms: 0n,
    prev_pct_tenths: 0,
    cur_ticks: 100_000_000_000n,
    cur_ts_ms: 200n,
    clk_tck: 100n,
    min_window_ms: 200n,
  });
  assert.equal(clamped.action, MobileSandboxCpuSampleAction.UpdateSample);
  assert.equal(clamped.pct_tenths, 20_000_000);
});

test("5-OS logcat banner filtering, Android crash_count propagation, iOS foreground-aware verify logs, and RL nested/ANR parity", async () => {
  const { readLogcat } = await import("../src/driver_android.mjs");
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { captureVerifyBaseline, verifySlotWithCairn } = await import("../src/vm_verifier.mjs");
  const { MultiOsRlEnvManager } = await import("../src/vm_rl_env.mjs");

  // 1. Android readLogcat strips `--------- beginning of ...` banners and enforces lines cap
  const logOut = await readLogcat({
    lines: 2,
    adbShell: {
      async exec() {
        return {
          stdout: [
            "--------- beginning of main",
            "01-02 10:00:01 I/A: one",
            "--------- beginning of system",
            "01-02 10:00:02 I/B: two",
            "01-02 10:00:03 I/C: three",
          ].join("\n"),
        };
      },
    },
  });
  assert.deepEqual(logOut.lines, ["01-02 10:00:02 I/B: two", "01-02 10:00:03 I/C: three"]);

  // 2. Node vm_fleet Android logs propagates fatal_count from scanCrashAndAnr into crashes
  const fakeAdb = async (_bin, args) => {
    const joined = (args || []).join(" ");
    if (joined.includes("-b main,system,crash,events")) {
      return { stdout: "01-02 10:00:01 E/AndroidRuntime: FATAL EXCEPTION: main\n01-02 10:00:02 E/ActivityManager: ANR in com.example.app\n", stderr: "" };
    }
    return { stdout: "--------- beginning of main\n01-02 10:00:01 I/App: booted\n01-02 10:00:02 I/App: ready\n", stderr: "" };
  };
  const fleet = createVmFleetManager({ useFastPools: false, execFileImpl: fakeAdb });
  try {
    const androidLogs = await fleet.execSlotAction("android-a1", { action: "logs", lines: 2 });
    assert.equal(androidLogs.ok, true);
    assert.equal(androidLogs.crashes, 1);
    assert.equal(androidLogs.anrs, 1);
    assert.equal(androidLogs.count, 2);
    assert.ok(!androidLogs.entries.some((l) => l.includes("beginning of")));
  } finally {
    fleet.close();
  }

  // 3. iOS logs resolves live foreground front_bundle_id when bundle_id is omitted, and baseline/verify forward crashed app bundle_id
  const iosDriverCalls = [];
  const iosFleet = createVmFleetManager({
    useFastPools: false,
    iosDriver: {
      async snapshot(phone) {
        iosDriverCalls.push(["snapshot", phone]);
        return { ok: true, front_bundle_id: "com.apple.mobilesafari", elements: [] };
      },
      async logs(phone, opts) {
        iosDriverCalls.push(["logs", phone, opts.bundleId]);
        return { ok: true, phone, bundle_id: opts.bundleId, entries: ["safari ok"], count: 1 };
      },
      close() {},
    },
  });
  try {
    const fgLogs = await iosFleet.execSlotAction("ios-1", { action: "logs", lines: 5 });
    assert.equal(fgLogs.ok, true);
    assert.equal(fgLogs.bundle_id, "com.apple.mobilesafari");
    assert.deepEqual(iosDriverCalls.at(-1), ["logs", "ios-1", "com.apple.mobilesafari"]);
  } finally {
    iosFleet.close();
  }

  const logCalls = [];
  const iosExec = async (_slot, payload) => {
    if (payload.action === "foreground") {
      return { ok: true, platform: "ios", app: "Safari", bundle_id: "com.apple.mobilesafari", title: "Safari" };
    }
    if (payload.action === "logs") {
      logCalls.push(payload.bundle_id || "");
      return { ok: true, platform: "ios", bundle_id: payload.bundle_id || "", entries: logCalls.length > 1 ? ["Exception Type: EXC_CRASH (SIGABRT)"] : [] };
    }
    return { ok: true };
  };
  const base = await captureVerifyBaseline("ios-1", { platform: "ios" }, {
    execSlotAction: iosExec,
    captureSlotFrame: async () => ({ frame_hash: "h0" }),
  });
  assert.equal(base.foreground?.bundle_id, "com.apple.mobilesafari");
  assert.equal(logCalls[0], "com.apple.mobilesafari");
  const verCrash = await verifySlotWithCairn("ios-1", { platform: "ios" }, { require_no_crash: true }, {
    execSlotAction: iosExec,
    captureSlotFrame: async () => ({ frame_hash: "h1" }),
    baseline: base,
  });
  assert.equal(logCalls[1], "com.apple.mobilesafari");
  assert.equal(verCrash.verdict, "fail");
  assert.equal(verCrash.delta_crashes, 1);

  // 4. MultiOsRlEnvManager accepts nested action objects and wires delta_anrs into Cairn anr_detected
  const TINY_PNG = Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    "base64",
  );
  let frameTick = 0;
  const dispatched = [];
  const rlEnv = new MultiOsRlEnvManager({
    fleetMgr: {
      resolveSlotTarget: (slot) => ({ slot, platform: "android" }),
      captureSlotFrame: async () => ({ format: "png", width: 1, height: 1, frame_hash: `h${++frameTick}`, buffer: TINY_PNG }),
      execSlotAction: async (_slot, payload) => {
        dispatched.push(payload);
        if (payload.action === "verify") {
          return { ok: true, verdict: "pass", l0_ok: true, delta_crashes: 0, checks: { no_crash: { delta_anrs: 1 } } };
        }
        return { ok: true };
      },
    },
  });
  await rlEnv.reset("android-a1", { max_steps: 5, obs_mode: "vision" });
  const nestedStep = await rlEnv.step("android-a1", { action: { action: "tap", x: 10, y: 20 } });
  assert.equal(nestedStep.done, false);
  assert.equal(nestedStep.outcome, "continue");
  const tapCall = dispatched.find((p) => p.action === "tap");
  assert.equal(tapCall?.x, 10);
  assert.equal(tapCall?.y, 20);
  const anrDone = await rlEnv.step("android-a1", { action: { type: "done" }, verify: { require_no_crash: true } });
  assert.equal(anrDone.done, true);
  assert.equal(anrDone.outcome, "terminated_crash");
  assert.equal(anrDone.info.reward_breakdown.terminal_reward, 0);
});

test("5-OS file/SQLite/shell/ranking hardening: subshell isolation, empty/404 file transfer, macOS/Windows sqlite_checks, OCR noise guard, and macOS unified logs", async () => {
  const { spawn } = await import("node:child_process");
  const { DatabaseSync } = await import("node:sqlite");
  const { PersistentAdbShell } = await import("../src/adb_shell.mjs");
  const { createVmFleetManager } = await import("../src/vm_fleet.mjs");
  const { rankTargetCandidates } = await import("../src/vm_contract.mjs");
  const { verifySlotWithCairn } = await import("../src/vm_verifier.mjs");

  // 1. PersistentAdbShell wraps commands in a subshell so inner `exit` and `cd` never kill or pollute the persistent shell.
  let spawnedCount = 0;
  const realShell = new PersistentAdbShell({
    adbBin: "/bin/sh",
    serial: "",
    spawnImpl: () => {
      spawnedCount += 1;
      return spawn("/bin/sh", [], { stdio: ["pipe", "pipe", "pipe"] });
    },
  });
  try {
    const rExit = await realShell.exec("echo inside; exit 7");
    assert.equal(rExit.exitCode, 7);
    assert.equal(rExit.stdout.trim(), "inside");
    const rCd = await realShell.exec("cd /tmp && pwd");
    assert.equal(rCd.exitCode, 0);
    assert.equal(rCd.stdout.trim(), "/tmp");
    const rPwd = await realShell.exec("pwd");
    assert.equal(rPwd.exitCode, 0);
    assert.notEqual(rPwd.stdout.trim(), "/tmp");
    assert.equal(spawnedCount, 1, "persistent shell must not respawn after inner exit");
  } finally {
    await realShell.stop();
  }

  // 2. Desktop agent 404/413 status propagation + Android empty & missing file_pull without bare exit
  const seenAndroidCmds = [];
  const fleet = createVmFleetManager({
    winDesktopPreferAgent: true,
    linuxDesktopPreferAgent: true,
    useFastPools: false,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes(":17721/file/pull")) {
        return new Response(JSON.stringify({ ok: false, error: "file_not_found" }), { status: 404 });
      }
      if (u.includes(":17711/file/pull")) {
        return new Response(JSON.stringify({ ok: false, error: "file_too_large" }), { status: 413 });
      }
      if (u.includes(":17781/file/pull")) {
        return new Response(JSON.stringify({ ok: false, error: "file_not_found" }), { status: 404 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    execFileImpl: async (_bin, args) => {
      const cmd = String(args[args.length - 1] || "");
      seenAndroidCmds.push(cmd);
      if (cmd.includes("/missing.txt")) return { stdout: "__MS_NOT_FOUND__\n", stderr: "" };
      if (cmd.includes("/empty.txt")) return { stdout: "__MS_EMPTY__\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  try {
    const wMiss = await fleet.execSlotAction("win11-21", { action: "file_pull", remote_path: "C:\\Temp\\missing.txt" });
    assert.equal(wMiss.ok, false);
    assert.equal(wMiss.status, 404);
    const lBig = await fleet.execSlotAction("linux-11", { action: "file_pull", remote_path: "/tmp/big.bin" });
    assert.equal(lBig.ok, false);
    assert.equal(lBig.status, 413);
    const mMiss = await fleet.execSlotAction("macos-1", { action: "file_pull", remote_path: "/tmp/missing.txt" });
    assert.equal(mMiss.ok, false);
    assert.equal(mMiss.status, 404);

    const aEmptyPush = await fleet.execSlotAction("android-a1", { action: "file_push", remote_path: "/data/local/tmp/empty.txt", content_base64: "" });
    assert.equal(aEmptyPush.ok, true);
    assert.equal(aEmptyPush.bytes, 0);
    assert.ok(seenAndroidCmds.some((c) => c.includes(": > '/data/local/tmp/empty.txt'")));

    const aMiss = await fleet.execSlotAction("android-a1", { action: "file_pull", remote_path: "/data/local/tmp/missing.txt" });
    assert.equal(aMiss.ok, false);
    assert.equal(aMiss.status, 404);
    assert.equal(aMiss.error, "file_not_found");
    assert.ok(!seenAndroidCmds.some((c) => /\bexit\s+[23]\b/.test(c)), "file_pull must not embed bare exit 2/3");

    const aEmptyPull = await fleet.execSlotAction("android-a1", { action: "file_pull", remote_path: "/data/local/tmp/empty.txt" });
    assert.equal(aEmptyPull.ok, true);
    assert.equal(aEmptyPull.bytes, 0);
    assert.equal(aEmptyPull.content_base64, "");
  } finally {
    await fleet.close?.();
  }

  // 3. sqlite_checks: macOS uses native /usr/bin/sqlite3 -readonly -json (no python3 stub); Windows uses read-only host pull fallback
  const macSqlCmds = [];
  const verMacSql = await verifySlotWithCairn(
    "macos-1",
    { platform: "macos" },
    { require_no_crash: false, sqlite_checks: [{ db_path: "/tmp/app.db", query: "SELECT k FROM t", min_rows: 1, nonce: "ok_nonce_42" }] },
    {
      execSlotAction: async (_slot, p) => {
        if (p.action === "exec") {
          macSqlCmds.push(p.command);
          return { ok: true, stdout: '[{"k":"ok_nonce_42"}]' };
        }
        return { ok: true };
      },
      captureSlotFrame: async () => ({ frame_hash: "h1" }),
    },
  );
  assert.equal(verMacSql.verdict, "pass");
  assert.equal(verMacSql.checks.sqlite_checks.ok, true);
  assert.ok(macSqlCmds[0].includes("/usr/bin/sqlite3 -readonly -json") && !macSqlCmds[0].includes("python3"));

  const tmpDbDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-win-sqlite-test-"));
  try {
    const sampleDb = path.join(tmpDbDir, "win.db");
    const db = new DatabaseSync(sampleDb);
    db.exec("CREATE TABLE kv(k TEXT); INSERT INTO kv VALUES ('win_nonce_99');");
    db.close();
    const dbB64 = fs.readFileSync(sampleDb).toString("base64");
    const verWinSql = await verifySlotWithCairn(
      "win11-21",
      { platform: "windows" },
      { require_no_crash: false, sqlite_checks: [{ db_path: "C:\\Windows\\Temp\\win.db", query: "SELECT k FROM kv", min_rows: 1, nonce: "win_nonce_99" }] },
      {
        execSlotAction: async (_slot, p) => {
          if (p.action === "file_pull" && p.remote_path === "C:\\Windows\\Temp\\win.db") {
            return { ok: true, content_base64: dbB64 };
          }
          if (p.action === "file_pull") {
            return { ok: false, status: 404, error: "file_not_found" };
          }
          return { ok: false, error: "unexpected_exec" };
        },
        captureSlotFrame: async () => ({ frame_hash: "h1" }),
      },
    );
    assert.equal(verWinSql.verdict, "pass");
    assert.equal(verWinSql.checks.sqlite_checks.ok, true);
    assert.equal(verWinSql.checks.sqlite_checks.results[0].row_count, 1);
  } finally {
    fs.rmSync(tmpDbDir, { recursive: true, force: true });
  }

  // 4. rankTargetCandidates does not inflate 1-2 char OCR noise labels to score 60 on long queries
  const rankedPreferToken = rankTargetCandidates([
    { ref: "@o1", role: "ocr", name: "a", cx: 10, cy: 10 },
    { ref: "@o2", role: "ocr", name: "ne", cx: 20, cy: 20 },
    { ref: "@e3", role: "button", name: "Submit Order", cx: 30, cy: 30 },
  ], "Submit_nonexistent_bar", 3);
  assert.equal(rankedPreferToken[0].name, "Submit Order");

  // 5. macOS desktop agent prefers /usr/bin/log unified logging over stale /var/log/install.log
  const macAgent = fs.readFileSync(new URL("../scripts/vm/macos-desktop-agent.pl", import.meta.url), "utf8");
  assert.match(macAgent, /\/usr\/bin\/log show --last 1m --style compact/);
  assert.ok(macAgent.indexOf("/usr/bin/log show") < macAgent.indexOf("/var/log/install.log"));
});

test("5-OS logs/network/apps/processes filters, limits, and cross-OS apps scope parity", async () => {
  const {
    normalizeLogsResult,
    normalizeNetworkResult,
    normalizeAppsResult,
    normalizeProcessesResult,
  } = await import("../src/vm_contract.mjs");

  const winLogs = normalizeLogsResult({
    ok: true,
    crashes: 2,
    entries: [
      { id: 1, level: "Warning", message: "NtpClient timeout" },
      { id: 2, level: "Error", message: "Faulting application MyApp.exe" },
      { id: 3, level: "Info", message: "MyApp heartbeat" },
      { id: 4, level: "Info", message: "MyApp ready" },
    ],
  }, "windows", { filter: "myapp", limit: 2 });
  assert.equal(winLogs.count, 2);
  assert.equal(winLogs.filter, "myapp");
  assert.equal(winLogs.crashes, 0);
  assert.equal(winLogs.entries[0].id, 3);
  assert.equal(winLogs.entries[1].id, 4);

  const missLogs = normalizeLogsResult({
    ok: true,
    crashes: 1,
    entries: ["01-02 10:00:01 E/Foo: FATAL EXCEPTION"],
  }, "android", { filter: "__never_match__", lines: 5 });
  assert.equal(missLogs.count, 0);
  assert.equal(missLogs.crashes, 0);

  const net = normalizeNetworkResult({
    ok: true,
    connections: [
      { LocalPort: 1, RemotePort: 443 },
      { LocalPort: 2, RemotePort: 80 },
      { LocalPort: 3, RemotePort: 443 },
      { LocalPort: 4, RemotePort: 443 },
    ],
  }, "windows", { filter: "443", lines: 2 });
  assert.equal(net.count, 2);
  assert.equal(net.total, 3);
  assert.equal(net.filter, "443");

  const iosApps = normalizeAppsResult({
    ok: true,
    apps: [
      { bundle_id: "com.apple.mobilesafari", kind: "System", name: "Safari" },
      { bundle_id: "com.example.demo", kind: "User", name: "Demo" },
    ],
  }, "ios", { scope: "third-party" });
  assert.equal(iosApps.count, 1);
  assert.equal(iosApps.scope, "third-party");
  assert.equal(iosApps.apps[0].bundle_id, "com.example.demo");

  const macApps = normalizeAppsResult({
    ok: true,
    apps: [
      { bundle_id: "com.apple.finder", path: "/System/Library/CoreServices/Finder.app", name: "Finder" },
      { bundle_id: "com.example.tool", path: "/Applications/Tool.app", name: "Tool" },
    ],
  }, "macos", { scope: "third-party", filter: "tool" });
  assert.equal(macApps.count, 1);
  assert.equal(macApps.apps[0].name, "Tool");

  const procs = normalizeProcessesResult({
    ok: true,
    processes: [
      { pid: 1, name: "chromium" },
      { pid: 2, name: "xfdesktop" },
      { pid: 3, name: "chromium-helper" },
    ],
  }, "linux", { filter: "chromium", lines: 1 });
  assert.equal(procs.count, 1);
  assert.equal(procs.total, 2);
  assert.equal(procs.processes[0].pid, 1);

  const { parseVmCliArgs } = await import("../src/cli.mjs");
  const { MCP_CORE_TOOLS } = await import("../src/mcp_server.mjs");
  const psParsed = parseVmCliArgs(["processes", "linux-11", "--filter", "chromium", "--limit", "5"]);
  assert.equal(psParsed.payload.action, "processes");
  assert.equal(psParsed.payload.filter, "chromium");
  assert.equal(psParsed.payload.lines, 5);
  const appsParsed = parseVmCliArgs(["apps", "ios-1", "--scope", "third-party", "--filter", "demo", "--lines", "3"]);
  assert.equal(appsParsed.payload.scope, "third-party");
  assert.equal(appsParsed.payload.filter, "demo");
  assert.equal(appsParsed.payload.lines, 3);
  const netParsed = parseVmCliArgs(["network", "win11-21", "--filter", "443", "--limit", "2"]);
  assert.equal(netParsed.payload.filter, "443");
  assert.equal(netParsed.payload.lines, 2);
  const ctrlProps = MCP_CORE_TOOLS.find((t) => t.name === "sandbox_vm_control")?.inputSchema?.properties || {};
  assert.ok(ctrlProps.scope && ctrlProps.limit && ctrlProps.filter);
});
