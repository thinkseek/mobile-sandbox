#!/usr/bin/env node
// Zero-dependency stdio MCP JSON-RPC 2.0 server exposing mobile-sandbox tools
// to AI coding agents (Claude Code, Codex, Cursor, etc.). Thin adapter over the HTTP gateway.

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const PKG_VERSION = (() => {
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json");
    return String(JSON.parse(fs.readFileSync(pkgPath, "utf8")).version || "0.1.1");
  } catch {
    return "0.1.1";
  }
})();

export const MCP_TOOLS = Object.freeze([
  { name: "mobile_screenshot", description: "Capture current screen PNG (base64) + UI hierarchy summary.", inputSchema: { type: "object", properties: { phone: { type: "string" }, include_hierarchy: { type: "boolean" }, fresh: { type: "boolean" } } } },
  { name: "mobile_tap", description: "Tap coordinates (x, y) on the sandbox screen.", inputSchema: { type: "object", required: ["x", "y"], properties: { x: { type: "number" }, y: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_swipe", description: "Swipe from (x, y) to (x2, y2).", inputSchema: { type: "object", required: ["x", "y", "x2", "y2"], properties: { x: { type: "number" }, y: { type: "number" }, x2: { type: "number" }, y2: { type: "number" }, steps: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_type", description: "Type text or press a key (GoBack/GoHome/Enter/Backspace).", inputSchema: { type: "object", properties: { text: { type: "string" }, key: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_launch", description: "Launch an Android package or open an http(s) URL.", inputSchema: { type: "object", properties: { package: { type: "string" }, url: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_sms_send", description: "Inject a simulated SMS (e.g. OTP) into an authorized test emulator.", inputSchema: { type: "object", required: ["sender", "message"], properties: { sender: { type: "string" }, message: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_sms_inbox", description: "Read recent SMS messages from the test emulator inbox.", inputSchema: { type: "object", properties: { limit: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_snapshot", description: "List, save, load, or delete a named emulator snapshot.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["list", "save", "load", "delete"] }, name: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_persona", description: "Set emulator timezone, locale, or GPS coordinates.", inputSchema: { type: "object", properties: { timezone: { type: "string" }, locale: { type: "string" }, lat: { type: "number" }, lon: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_run_task", description: "Run the autonomous hybrid vision+UI-tree operator with need_human safety gate.", inputSchema: { type: "object", required: ["goal"], properties: { goal: { type: "string" }, max_steps: { type: "number" }, max_attempts: { type: "number", minimum: 1, maximum: 5 }, max_no_progress: { type: "number", minimum: 1, maximum: 5 }, perception: { type: "string", enum: ["hybrid", "vision"] }, verify: { type: "object", description: "Optional deterministic Android side-effect verification config." }, kv_cache: { type: "boolean" }, phone: { type: "string" } } } },
  { name: "mobile_verify", description: "Verify real Android side effects and persistence with the Cairn-verified decision kernel.", inputSchema: { type: "object", properties: { goal: { type: "string" }, nonce: { type: "string" }, expected_package: { type: "string" }, expected_activity: { type: "string" }, expected_timezone: { type: "string" }, expected_clipboard: { type: "string" }, expected_ui_text: { type: "array", items: { type: "string" } }, forbidden_ui_text: { type: "array", items: { type: "string" } }, expected_notifications: { type: "array", items: { type: "object" } }, file_checks: { type: "array", items: { type: "object" } }, content_queries: { type: "array", items: { type: "object" } }, require_no_crash: { type: "boolean" }, require_no_anr: { type: "boolean" }, expected_sender: { type: "string" }, check_sms: { type: "boolean" }, min_sms_date_ms: { type: "number" }, settings_keys: { type: "array", items: { type: "object" } }, phone: { type: "string" } } } },
  { name: "mobile_gesture", description: "Execute multi-touch or advanced gestures: double_tap, long_press, drag, pinch.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["double_tap", "long_press", "drag", "pinch"] }, x: { type: "number" }, y: { type: "number" }, x2: { type: "number" }, y2: { type: "number" }, cx: { type: "number" }, cy: { type: "number" }, start_dist: { type: "number" }, end_dist: { type: "number" }, ms: { type: "number" }, steps: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_clipboard", description: "Get or set emulator clipboard text over low-latency gRPC.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["get", "set"] }, text: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_app", description: "Manage Android apps: list, launch, force_stop, clear_data, uninstall, grant_permissions, revoke_permissions, intent.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["list", "launch", "force_stop", "clear_data", "uninstall", "grant_permissions", "revoke_permissions", "intent"] }, package: { type: "string" }, scope: { type: "string", enum: ["third-party", "system", "all"] }, permissions: { type: "array", items: { type: "string" } }, intent_action: { type: "string" }, data_uri: { type: "string" }, component: { type: "string" }, extras: { type: "object" }, keep_data: { type: "boolean" }, phone: { type: "string" } } } },
  { name: "mobile_device", description: "Inspect or control virtual hardware: status, battery, gps, fingerprint, phone, network, orientation, brightness, posture, animations, sensor, physical.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["status", "battery", "gps", "fingerprint", "phone", "network", "orientation", "brightness", "posture", "animations", "sensor", "physical"] }, params: { type: "object" }, phone: { type: "string" } } } },
  { name: "mobile_notifications", description: "List or clear Android system notifications.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["list", "clear"] }, limit: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_logcat", description: "Read logcat, clear logcat, or scan for crashes and ANRs.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["read", "clear", "crashes"] }, lines: { type: "number" }, filter: { type: "string" }, priority: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_env", description: "Gymnasium-style RL environment interface: reset, step, observe, trajectory, stats.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["reset", "step", "observe", "trajectory", "stats"] }, params: { type: "object" }, phone: { type: "string" } } } },
  { name: "sandbox_vm_fleet", description: "Inspect 5-platform VM fleet status/usage (Android, iOS, macOS, Windows, Linux) or claim/release a slot lease.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["status", "claim", "release"] }, slot: { type: "string" }, by: { type: "string" }, purpose: { type: "string" }, ttl_min: { type: "number" }, force: { type: "boolean" } } } },
  {
    name: "sandbox_vm_control",
    description: "Unified 5-platform control, observation, verification, checkpoints, and MP4 recording (Android, iOS, macOS, Windows, Linux): screenshot, UI tree snapshot, foreground, tap/click/double_click/right_click/swipe/scroll/drag, type/key/hotkey/button, launch app/URL, clipboard, location, logs/crashes, processes, apps, network, checkpoint (list/save/restore/delete), verify, record (start/stop/status), exec, batch.",
    inputSchema: {
      type: "object",
      required: ["slot", "action"],
      properties: {
        slot: { type: "string" },
        action: {
          type: "string",
          enum: [
            "screenshot", "snapshot", "foreground",
            "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
            "type", "key", "hotkey", "button", "launch", "clipboard", "location",
            "logs", "processes", "apps", "network",
            "checkpoint", "verify", "record", "exec", "batch",
          ],
        },
        target: { type: "string" },
        x: { type: "number" },
        y: { type: "number" },
        x2: { type: "number" },
        y2: { type: "number" },
        width: { type: "number" },
        height: { type: "number" },
        direction: { type: "string", enum: ["up", "down", "left", "right"] },
        amount: { type: "number" },
        format: { type: "string", enum: ["png", "jpeg"] },
        fresh: { type: "boolean" },
        after: { type: "string", enum: ["none", "diff", "full"] },
        text: { type: "string" },
        key: { type: "string" },
        keys: { type: "string" },
        name: { type: "string" },
        app: { type: "string" },
        package: { type: "string" },
        bundle_id: { type: "string" },
        url: { type: "string" },
        subaction: { type: "string" },
        lat: { type: "number" },
        lon: { type: "number" },
        lines: { type: "number" },
        filter: { type: "string" },
        max: { type: "number" },
        command: { type: "string" },
        button: { type: "string", enum: ["left", "right", "middle"] },
        expected_foreground: { type: "string" },
        expected_ui_text: { type: "array", items: { type: "string" } },
        forbidden_ui_text: { type: "array", items: { type: "string" } },
        expected_clipboard: { type: "string" },
        require_no_crash: { type: "boolean" },
        before_frame_hash: { type: "string" },
        out: { type: "string" },
        fps: { type: "number" },
        max_secs: { type: "number" },
        steps: { type: "array", items: { type: "object" } },
      },
    },
  },
]);

export async function handleMcpRequest(msg, {
  gatewayUrl = process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796",
  token = process.env.MOBILE_SANDBOX_TOKEN || "",
  fetchImpl = fetch,
} = {}) {
  const id = msg?.id ?? null;
  const method = msg?.method;
  const base = gatewayUrl.replace(/\/+$/, "");
  const headers = (isJson = false) => ({
    ...(isJson ? { "Content-Type": "application/json" } : {}),
    ...(token ? { "X-Sandbox-Token": token } : {}),
  });
  const qs = (p, extra = "") => {
    const q = new URLSearchParams();
    if (p?.phone) q.set("phone", String(p.phone));
    if (extra) for (const [k, v] of new URLSearchParams(extra)) q.set(k, v);
    const s = q.toString();
    return s ? `?${s}` : "";
  };

  if (method === "initialize") {
    return { jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "mobile-sandbox-mcp", version: PKG_VERSION } } };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (typeof method === "string" && method.startsWith("notifications/")) return null;
  if (msg?.id === undefined) return null;
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  if (method !== "tools/call") return { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } };

  const name = msg?.params?.name;
  const args = msg?.params?.arguments || {};
  const textOut = (obj, isError = false) => ({
    jsonrpc: "2.0", id,
    result: { isError, content: [{ type: "text", text: JSON.stringify(obj) }] },
  });
  const request = async (route, options) => {
    try {
      const r = await fetchImpl(`${base}${route}`, { ...options, redirect: "error" });
      let data;
      try {
        data = await r.json();
      } catch {
        return textOut({ ok: false, error: `invalid JSON response (HTTP ${r.status})` }, true);
      }
      return textOut(data, !r.ok);
    } catch (err) {
      return textOut({ error: String(err?.message || err) }, true);
    }
  };
  const get = (route, extra = "") => request(`${route}${qs(args, extra)}`, { headers: headers() });
  const post = (route, body = {}) => request(`${route}${qs(args)}`, { method: "POST", headers: headers(true), body: JSON.stringify(body) });

  const DEVICE_POST_ROUTES = Object.freeze({
    battery: "/device/battery",
    gps: "/device/gps",
    fingerprint: "/device/fingerprint",
    phone: "/device/phone",
    network: "/device/network",
    orientation: "/device/orientation",
    brightness: "/device/brightness",
    posture: "/device/posture",
    animations: "/device/animations",
    sensor: "/device/sensor",
    physical: "/device/physical",
  });
  const ENV_POST_ROUTES = Object.freeze({
    reset: "/env/reset",
    step: "/env/step",
    observe: "/env/observe",
  });
  const GESTURE_ACTIONS = new Set(["double_tap", "long_press", "drag", "pinch"]);
  const SNAPSHOT_ACTIONS = new Set(["list", "save", "load", "delete"]);
  const APP_POST_ACTIONS = new Set(["launch", "force_stop", "clear_data", "uninstall", "grant_permissions", "revoke_permissions", "intent"]);
  const VM_CONTROL_ACTIONS = new Set([
    "screenshot", "snapshot", "foreground",
    "tap", "click", "double_click", "right_click", "swipe", "scroll", "drag",
    "type", "key", "hotkey", "button", "launch", "clipboard", "location",
    "logs", "processes", "apps", "network",
    "checkpoint", "verify", "record", "exec", "batch",
  ]);
  const VM_SLOT_RE = /^[a-z0-9][a-z0-9_-]{1,40}$/;
  const invalidAction = (action) => textOut({ ok: false, error: "invalid_action", tool: name, action: action ?? "" }, true);

  try {
    if (name === "mobile_screenshot") {
      const frameP = fetchImpl(`${base}/frame.png${qs(args, args.fresh ? "fresh=1" : "")}`, { headers: headers(), redirect: "error" });
      const hierP = args.include_hierarchy !== false
        ? fetchImpl(`${base}/hierarchy${qs(args)}`, { headers: headers(), redirect: "error" }).catch(() => null)
        : Promise.resolve(null);
      const [fRes, hRes] = await Promise.all([frameP, hierP]);
      if (!fRes.ok) {
        try { await hRes?.body?.cancel?.(); } catch {}
        return textOut({ error: `HTTP ${fRes.status}` }, true);
      }
      const b64 = Buffer.from(await fRes.arrayBuffer()).toString("base64");
      const content = [{ type: "image", data: b64, mimeType: "image/png" }];
      if (hRes?.ok) {
        try { content.push({ type: "text", text: await hRes.text() }); } catch {}
      } else if (hRes) {
        try { await hRes.body?.cancel?.(); } catch {}
      }
      return { jsonrpc: "2.0", id, result: { isError: false, content } };
    }
    if (name === "mobile_tap") return post("/touch", { action: "tap", x: args.x, y: args.y });
    if (name === "mobile_swipe") return post("/touch", { action: "swipe", x: args.x, y: args.y, x2: args.x2, y2: args.y2, steps: args.steps });
    if (name === "mobile_gesture") {
      if (!GESTURE_ACTIONS.has(args.action)) return invalidAction(args.action);
      return post("/touch", args);
    }
    if (name === "mobile_type") return post("/key", args.text !== undefined ? { text: args.text } : { key: args.key });
    if (name === "mobile_clipboard") {
      if (args.action === "get") return get("/clipboard");
      if (args.action === "set") return post("/clipboard", { text: args.text ?? "" });
      return invalidAction(args.action);
    }
    if (name === "mobile_launch") return post("/launch", { package: args.package, url: args.url });
    if (name === "mobile_app") {
      if (args.action === "list") return get("/apps", args.scope ? `scope=${encodeURIComponent(args.scope)}` : "");
      if (!APP_POST_ACTIONS.has(args.action)) return invalidAction(args.action);
      return post("/apps/action", args);
    }
    if (name === "mobile_device") {
      if (args.action === "status") return get("/device/status");
      if (!Object.hasOwn(DEVICE_POST_ROUTES, args.action)) return invalidAction(args.action);
      return post(DEVICE_POST_ROUTES[args.action], args.params || {});
    }
    if (name === "mobile_notifications") {
      if (args.action === "list") return get("/notifications", args.limit ? `limit=${Number(args.limit)}` : "");
      if (args.action === "clear") return post("/notifications/clear", {});
      return invalidAction(args.action);
    }
    if (name === "mobile_logcat") {
      if (args.action === "clear") return post("/logcat/clear", {});
      if (args.action === "crashes") return get("/logcat/crashes", args.lines ? `lines=${Number(args.lines)}` : "");
      if (args.action === "read") {
        const q = new URLSearchParams();
        if (args.lines) q.set("lines", String(Number(args.lines)));
        if (args.filter) q.set("filter", String(args.filter));
        if (args.priority) q.set("priority", String(args.priority));
        return get("/logcat", q.toString());
      }
      return invalidAction(args.action);
    }
    if (name === "mobile_env") {
      if (args.action === "trajectory") return get("/env/trajectory");
      if (args.action === "stats") return get("/env/stats");
      if (!Object.hasOwn(ENV_POST_ROUTES, args.action)) return invalidAction(args.action);
      return post(ENV_POST_ROUTES[args.action], args.params || {});
    }
    if (name === "mobile_sms_send") return post("/sms/send", { sender: args.sender, message: args.message });
    if (name === "mobile_sms_inbox") return get("/sms/inbox", args.limit ? `limit=${Number(args.limit)}` : "");
    if (name === "mobile_snapshot") {
      if (!SNAPSHOT_ACTIONS.has(args.action)) return invalidAction(args.action);
      return post("/snapshot", { action: args.action, name: args.name });
    }
    if (name === "mobile_persona") return post("/persona", { timezone: args.timezone, locale: args.locale, lat: args.lat, lon: args.lon });
    if (name === "mobile_run_task") return post("/agent/run", { goal: args.goal, max_steps: args.max_steps, max_attempts: args.max_attempts, max_no_progress: args.max_no_progress, perception: args.perception || "hybrid", verify: args.verify, kv_cache: args.kv_cache });
    if (name === "mobile_verify") return post("/verify", args);
    if (name === "sandbox_vm_fleet") {
      if (args.action === "status") return request("/vms", { headers: headers() });
      if (args.action === "claim") return request("/vms/claim", { method: "POST", headers: headers(true), body: JSON.stringify({ slot: args.slot, by: args.by, purpose: args.purpose, ttl_min: args.ttl_min, force: Boolean(args.force) }) });
      if (args.action === "release") return request("/vms/release", { method: "POST", headers: headers(true), body: JSON.stringify({ slot: args.slot, by: args.by }) });
      return invalidAction(args.action);
    }
    if (name === "sandbox_vm_control") {
      const slot = String(args.slot || "").trim();
      if (!VM_SLOT_RE.test(slot)) return textOut({ ok: false, error: "invalid_slot", slot }, true);
      if (!VM_CONTROL_ACTIONS.has(args.action)) return invalidAction(args.action);
      if (args.action === "screenshot") {
        const q = new URLSearchParams({ slot });
        if (args.format === "jpeg") q.set("format", "jpeg");
        if (args.width) q.set("width", String(Number(args.width)));
        if (args.height) q.set("height", String(Number(args.height)));
        if (args.fresh) q.set("fresh", "1");
        const fRes = await fetchImpl(`${base}/vms/frame.png?${q.toString()}`, { headers: headers(), redirect: "error" });
        if (!fRes.ok) return textOut({ ok: false, error: `HTTP ${fRes.status}` }, true);
        const b64 = Buffer.from(await fRes.arrayBuffer()).toString("base64");
        const mimeType = args.format === "jpeg" ? "image/jpeg" : "image/png";
        return { jsonrpc: "2.0", id, result: { isError: false, content: [{ type: "image", data: b64, mimeType }] } };
      }
      return request("/vms/action", { method: "POST", headers: headers(true), body: JSON.stringify({ ...args, slot }) });
    }
    return textOut({ error: `unknown tool: ${name}` }, true);
  } catch (err) {
    return textOut({ error: String(err?.message || err) }, true);
  }
}

export async function runMcpStdio() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let msg;
    try { msg = JSON.parse(line); } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
      continue;
    }
    const resp = await handleMcpRequest(msg);
    if (resp) process.stdout.write(JSON.stringify(resp) + "\n");
  }
}

function isMainEntry() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
}

if (isMainEntry()) {
  runMcpStdio();
}
