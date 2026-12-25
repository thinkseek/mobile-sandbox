#!/usr/bin/env node
// Zero-dependency stdio MCP JSON-RPC 2.0 server exposing mobile-sandbox tools
// to AI coding agents (Claude Code, Codex, Cursor, etc.). Thin adapter over the HTTP gateway.

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";

const PKG_VERSION = (() => {
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json");
    return String(JSON.parse(fs.readFileSync(pkgPath, "utf8")).version || "0.1.1");
  } catch {
    return "0.1.1";
  }
})();

export const MCP_TOOLS = Object.freeze([
  { name: "mobile_screenshot", description: "Capture current screen PNG (base64) + UI hierarchy summary.", inputSchema: { type: "object", properties: { phone: { type: "string" }, include_hierarchy: { type: "boolean" } } } },
  { name: "mobile_tap", description: "Tap coordinates (x, y) on the sandbox screen.", inputSchema: { type: "object", required: ["x", "y"], properties: { x: { type: "number" }, y: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_swipe", description: "Swipe from (x, y) to (x2, y2).", inputSchema: { type: "object", required: ["x", "y", "x2", "y2"], properties: { x: { type: "number" }, y: { type: "number" }, x2: { type: "number" }, y2: { type: "number" }, steps: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_type", description: "Type text or press a key (GoBack/GoHome/Enter/Backspace).", inputSchema: { type: "object", properties: { text: { type: "string" }, key: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_launch", description: "Launch an Android package or open an http(s) URL.", inputSchema: { type: "object", properties: { package: { type: "string" }, url: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_sms_send", description: "Inject a simulated SMS (e.g. OTP) into an authorized test emulator.", inputSchema: { type: "object", required: ["sender", "message"], properties: { sender: { type: "string" }, message: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_sms_inbox", description: "Read recent SMS messages from the test emulator inbox.", inputSchema: { type: "object", properties: { limit: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_snapshot", description: "List, save, or load a named emulator snapshot.", inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["list", "save", "load"] }, name: { type: "string" }, phone: { type: "string" } } } },
  { name: "mobile_persona", description: "Set emulator timezone, locale, or GPS coordinates.", inputSchema: { type: "object", properties: { timezone: { type: "string" }, locale: { type: "string" }, lat: { type: "number" }, lon: { type: "number" }, phone: { type: "string" } } } },
  { name: "mobile_run_task", description: "Run the autonomous hybrid vision+UI-tree operator with need_human safety gate.", inputSchema: { type: "object", required: ["goal"], properties: { goal: { type: "string" }, max_steps: { type: "number" }, max_attempts: { type: "number", minimum: 1, maximum: 5 }, max_no_progress: { type: "number", minimum: 1, maximum: 5 }, perception: { type: "string", enum: ["hybrid", "vision"] }, verify: { type: "object", description: "Optional deterministic Android side-effect verification: nonce, expected_package, expected_timezone, expected_sender, check_sms, settings_keys." }, phone: { type: "string" } } } },
  { name: "mobile_verify", description: "Verify real Android side effects and persistence with the Cairn-verified decision kernel.", inputSchema: { type: "object", properties: { goal: { type: "string" }, nonce: { type: "string" }, expected_package: { type: "string" }, expected_timezone: { type: "string" }, expected_sender: { type: "string" }, check_sms: { type: "boolean" }, min_sms_date_ms: { type: "number" }, settings_keys: { type: "array", items: { type: "object" } }, phone: { type: "string" } } } },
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
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (typeof method === "string" && method.startsWith("notifications/")) return null;
  if (msg?.id === undefined) return null;
  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }
  if (method !== "tools/call") {
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } };
  }

  const name = msg?.params?.name;
  const args = msg?.params?.arguments || {};
  const textOut = (obj, isError = false) => ({
    jsonrpc: "2.0", id,
    result: { isError, content: [{ type: "text", text: JSON.stringify(obj) }] },
  });

  try {
    if (name === "mobile_screenshot") {
      const fRes = await fetchImpl(`${base}/frame.png${qs(args)}`, { headers: headers() });
      if (!fRes.ok) return textOut({ error: `HTTP ${fRes.status}` }, true);
      const b64 = Buffer.from(await fRes.arrayBuffer()).toString("base64");
      const content = [{ type: "image", data: b64, mimeType: "image/png" }];
      if (args.include_hierarchy !== false) {
        const hRes = await fetchImpl(`${base}/hierarchy${qs(args)}`, { headers: headers() });
        if (hRes.ok) content.push({ type: "text", text: await hRes.text() });
      }
      return { jsonrpc: "2.0", id, result: { isError: false, content } };
    }
    const post = async (route, body) => {
      const r = await fetchImpl(`${base}${route}${qs(args)}`, { method: "POST", headers: headers(true), body: JSON.stringify(body) });
      const data = await r.json().catch(() => ({ ok: false, error: `HTTP ${r.status}` }));
      return textOut(data, !r.ok);
    };
    if (name === "mobile_tap") return post("/touch", { action: "tap", x: args.x, y: args.y });
    if (name === "mobile_swipe") return post("/touch", { action: "swipe", x: args.x, y: args.y, x2: args.x2, y2: args.y2, steps: args.steps });
    if (name === "mobile_type") return post("/key", args.text !== undefined ? { text: args.text } : { key: args.key });
    if (name === "mobile_launch") return post("/launch", { package: args.package, url: args.url });
    if (name === "mobile_sms_send") return post("/sms/send", { sender: args.sender, message: args.message });
    if (name === "mobile_sms_inbox") {
      const r = await fetchImpl(`${base}/sms/inbox${qs(args, args.limit ? `limit=${Number(args.limit)}` : "")}`, { headers: headers() });
      return textOut(await r.json().catch(() => ({ ok: false })), !r.ok);
    }
    if (name === "mobile_snapshot") return post("/snapshot", { action: args.action, name: args.name });
    if (name === "mobile_persona") return post("/persona", { timezone: args.timezone, locale: args.locale, lat: args.lat, lon: args.lon });
    if (name === "mobile_run_task") return post("/agent/run", { goal: args.goal, max_steps: args.max_steps, max_attempts: args.max_attempts, max_no_progress: args.max_no_progress, perception: args.perception || "hybrid", verify: args.verify });
    if (name === "mobile_verify") {
      return post("/verify", {
        goal: args.goal,
        nonce: args.nonce,
        expected_package: args.expected_package,
        expected_timezone: args.expected_timezone,
        expected_sender: args.expected_sender,
        check_sms: args.check_sms,
        min_sms_date_ms: args.min_sms_date_ms,
        settings_keys: args.settings_keys,
        sms_limit: args.sms_limit,
      });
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

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  runMcpStdio();
}
