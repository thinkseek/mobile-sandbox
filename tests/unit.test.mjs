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
  FrameChangeTracker,
  dumpAndroidHierarchy,
  dumpAndroidHierarchyDetailed,
  formatElementTable,
  parseUiHierarchy,
} from "../src/hybrid_perception.mjs";
import { AccountVault, redactSecrets } from "../src/vault.mjs";
import { applyPersona, injectSms, probeDeviceCapabilities, readSmsInbox } from "../src/driver_android.mjs";
import { SIMSLIM_KEEP_ALLOWLIST, buildSimctlArgs, buildSimslimArgs } from "../src/driver_ios.mjs";
import { createSandboxGateway } from "../src/gateway.mjs";
import { MCP_TOOLS, handleMcpRequest } from "../src/mcp_server.mjs";
import { launchAndroidPackage, parseAgentAction, runVerifiedLoop, runVisionTask } from "../src/vision_agent.mjs";
import { buildEvidenceBundle, decideVerifiedOutcome, findUnresolvedWriteErrors, runKernelInvariantChecks, verifyTask } from "../src/verifier.mjs";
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

  const tracker = new FrameChangeTracker();
  assert.equal(tracker.check(Buffer.from("a")).changed, true);
  assert.equal(tracker.check(Buffer.from("a")).changed, false);
  assert.equal(tracker.check(Buffer.from("b")).changed, true);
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

  // Verify slow/empty UIAutomator dump circuit-breaks to vision mode on step 1.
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
  assert.equal(dumpCalls, 1);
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
    assert.equal((await fetch(`${base}/apk/install`, { method: "POST", headers: auth, body: JSON.stringify({ path: "../../etc/evil.apk" }) })).status, 404);

    const h = await (await fetch(`${base}/hierarchy`, { headers: auth })).json();
    assert.equal(h.count, 2);

    const sms = await (await fetch(`${base}/sms/send`, { method: "POST", headers: auth, body: JSON.stringify({ sender: "10086", message: "OTP 123456" }) })).json();
    assert.equal(sms.ok, true);

    // MCP JSON-RPC 2.0 round-trip
    const init = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(init.result.serverInfo.name, "mobile-sandbox-mcp");
    assert.equal(init.result.serverInfo.version, "0.1.1");
    const tools = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, { gatewayUrl: base, token: "tok-xyz" });
    assert.equal(tools.result.tools.length, MCP_TOOLS.length);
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
  assert.equal(cal.passed, 8);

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

  // Per-serial stdout-unsupported cache: first call probes stdout then file (2 attempts);
  // second call for the same serial skips dead /dev/tty and goes straight to file (1 attempt).
  const { resetUiDumpCache } = await import("../src/hybrid_perception.mjs");
  resetUiDumpCache("emulator-5574");
  const d1 = await dumpAndroidHierarchyDetailed({ serial: "emulator-5574", execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  const d2 = await dumpAndroidHierarchyDetailed({ serial: "emulator-5574", execAdb, timeoutMs: 10, fileTimeoutMs: 20 });
  assert.equal(d1.attempts.length, 2);
  assert.equal(d2.attempts.length, 1);
  assert.equal(d2.method, "file");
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
  for (const name of ["android-launch.sh", "android-provision.sh", "android-clone.sh", "check-ci.sh"]) {
    execFileSync("bash", ["-n", path.join(scriptsDir, name)]);
  }
});
