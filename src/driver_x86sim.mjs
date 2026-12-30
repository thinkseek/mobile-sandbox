// Zero-dependency Node 22 High-Performance x86Sim Driver for iOS 27.2 & macOS 27.3.1 on Linux.
// Dual-plane transport:
// - Fast Plane: Direct HTTP/1.1 Keep-Alive REST (/api/phones) + Streamable HTTP MCP (/mcp) to x86Sim Hub
//   (32-55ms screenshot/snapshot/pool_status vs 440-1370ms cold SSH CLI — 8x-30x faster!)
// - Fallback Plane: Local or SSH-proxied `x86sim` CLI when Hub or token is unavailable.

import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { buildSshArgs } from "./driver_desktop.mjs";

const execFileAsync = promisify(execFile);
const SAFE_TOKEN_RE = /^[A-Za-z0-9._:@/-]{1,96}$/;

export function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

export function validatePhoneName(name) {
  const s = String(name || "").trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(s)) throw new Error(`invalid x86sim device name: ${name}`);
  return s;
}

export function readHubControlToken(tokenPath) {
  if (!tokenPath) return "";
  try {
    if (!fs.existsSync(tokenPath)) return "";
    const txt = fs.readFileSync(tokenPath, "utf8");
    for (const re of [
      /control_token\s*[:=]\s*([A-Za-z0-9._~+/=-]{16,})/,
      /Bearer\s+([A-Za-z0-9._~+/=-]{16,})/,
      /[#?&]t=([A-Za-z0-9._~+/=-]{16,})/,
      /\b([A-Za-z0-9_-]{24,})\b/,
    ]) {
      const m = re.exec(txt);
      if (m) return m[1];
    }
  } catch {}
  return "";
}

function parseSseOrJson(raw) {
  const text = String(raw || "");
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("data: ")) {
      try { return JSON.parse(line.slice(6)); } catch {}
    }
  }
  return JSON.parse(text || "{}");
}

function createKeepAliveHttpClient(baseUrl, token) {
  const u = new URL(baseUrl);
  const agent = new http.Agent({ keepAlive: true, maxSockets: 8, keepAliveMsecs: 30_000 });
  const request = (method, reqPath, { body = null, headers = {}, timeoutMs = 15_000 } = {}) => new Promise((resolve, reject) => {
    const payload = body !== null ? Buffer.from(typeof body === "string" ? body : JSON.stringify(body), "utf8") : null;
    const req = http.request({
      hostname: u.hostname,
      port: Number(u.port) || 80,
      path: reqPath,
      method,
      agent,
      timeout: timeoutMs,
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(payload ? { "Content-Type": "application/json", "Content-Length": payload.length } : {}),
        Connection: "keep-alive",
        ...headers,
      },
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode || 0, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("timeout", () => { req.destroy(Object.assign(new Error(`x86Sim Hub timeout (${timeoutMs}ms)`), { code: "ETIMEDOUT" })); });
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
  return { request, close: () => agent.destroy() };
}

export function createX86SimDriver({
  sshHost = "127.0.0.1",
  sshPort = 0,
  sshUser = "tiger",
  sshKeyPath = "",
  hubUrl = "",
  hubToken = "",
  hubTokenPath = "",
  preferHub = true,
  x86simBin = "x86sim",
  env = {},
  execFileImpl = execFileAsync,
  fetchImpl = fetch,
} = {}) {
  let resolvedToken = String(hubToken || "").trim() || readHubControlToken(hubTokenPath);
  const httpClient = (preferHub && hubUrl && resolvedToken) ? createKeepAliveHttpClient(hubUrl, resolvedToken) : null;
  let mcpSessionId = "";
  let mcpInitPromise = null;
  let mcpReqId = 1;

  const ensureMcpSession = async () => {
    if (!httpClient) return "";
    if (mcpSessionId) return mcpSessionId;
    if (mcpInitPromise) return mcpInitPromise;
    mcpInitPromise = (async () => {
      const res = await httpClient.request("POST", "/mcp", {
        headers: { Accept: "application/json, text/event-stream" },
        body: {
          jsonrpc: "2.0", id: mcpReqId++, method: "initialize",
          params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "mobile-sandbox", version: "0.1.1" } },
        },
        timeoutMs: 8000,
      });
      if (res.status < 200 || res.status >= 300) throw new Error(`x86Sim Hub MCP init HTTP ${res.status}`);
      mcpSessionId = String(res.headers["mcp-session-id"] || "");
      return mcpSessionId;
    })().finally(() => { mcpInitPromise = null; });
    return mcpInitPromise;
  };

  const mcpCall = async (toolName, toolArgs = {}, { timeoutMs = 20_000 } = {}) => {
    if (!httpClient) return null;
    for (let attempt = 0; attempt < 2; attempt++) {
      const sid = await ensureMcpSession();
      const res = await httpClient.request("POST", "/mcp", {
        headers: { Accept: "application/json, text/event-stream", ...(sid ? { "Mcp-Session-Id": sid } : {}) },
        body: { jsonrpc: "2.0", id: mcpReqId++, method: "tools/call", params: { name: toolName, arguments: toolArgs } },
        timeoutMs,
      });
      if ((res.status === 404 || res.status === 400) && attempt === 0) {
        mcpSessionId = "";
        continue;
      }
      if (res.status < 200 || res.status >= 300) throw new Error(`x86Sim Hub MCP ${toolName} HTTP ${res.status}`);
      const parsed = parseSseOrJson(res.body.toString("utf8"));
      if (parsed?.error) throw new Error(parsed.error.message || `x86Sim MCP error (${toolName})`);
      return parsed?.result || {};
    }
    return null;
  };

  const run = async (args, { timeoutMs = 20_000 } = {}) => {
    if (sshPort > 0) {
      const envPrefix = Object.entries(env)
        .filter(([k]) => /^[A-Z0-9_]+$/.test(k))
        .map(([k, v]) => `${k}=${shellQuote(v)}`)
        .join(" ");
      const remoteCmd = `${envPrefix ? `${envPrefix} ` : ""}${shellQuote(x86simBin)} ${args.map(shellQuote).join(" ")}`;
      const sshArgs = [...buildSshArgs({ host: sshHost, port: sshPort, user: sshUser, keyPath: sshKeyPath }), remoteCmd];
      const { stdout, stderr } = await execFileImpl("ssh", sshArgs, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 });
      return { stdout: String(stdout || ""), stderr: String(stderr || "") };
    }
    const { stdout, stderr } = await execFileImpl(x86simBin, args, {
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      env: { ...process.env, ...env },
    });
    return { stdout: String(stdout || ""), stderr: String(stderr || "") };
  };

  const extractText = (mcpResult) => {
    const item = (mcpResult?.content || []).find((c) => c.type === "text");
    return String(item?.text || "");
  };

  return {
    get hubFastPath() { return Boolean(httpClient); },

    async listDevices() {
      if (httpClient) {
        try {
          const res = await httpClient.request("GET", "/api/phones", { timeoutMs: 8000 });
          if (res.status >= 200 && res.status < 300) {
            const parsed = JSON.parse(res.body.toString("utf8") || "{}");
            const phones = Array.isArray(parsed) ? parsed : (parsed.phones || parsed.devices || []);
            return { ok: true, phones, limits: parsed.limits || null, transport: "hub-http" };
          }
        } catch {}
      }
      const { stdout } = await run(["device", "list", "--json"]);
      const parsed = JSON.parse(stdout || "{}");
      const phones = Array.isArray(parsed) ? parsed : (parsed.phones || parsed.devices || []);
      return { ok: true, phones, limits: parsed.limits || null, transport: "cli" };
    },

    async poolStatus(pool = "ios") {
      const cleanPool = validatePhoneName(pool);
      if (httpClient) {
        try {
          const r = await mcpCall("pool_status", { pool: cleanPool }, { timeoutMs: 8000 });
          if (r && !r.isError) {
            const parsed = JSON.parse(extractText(r) || "{}");
            return { ok: true, pool: cleanPool, members: parsed.members || [], raw: parsed, transport: "hub-mcp" };
          }
        } catch {}
      }
      const { stdout } = await run(["pool", "status", "--pool", cleanPool, "--json"]);
      const parsed = JSON.parse(stdout || "{}");
      return { ok: true, pool: cleanPool, members: parsed.members || [], raw: parsed, transport: "cli" };
    },

    async poolTake(pool = "ios", { ttlSec = 600 } = {}) {
      const cleanPool = validatePhoneName(pool);
      const ttl = Math.max(30, Math.min(86_400, Math.trunc(Number(ttlSec) || 600)));
      if (httpClient) {
        try {
          const r = await mcpCall("phone_take", { pool: cleanPool, ttl }, { timeoutMs: 10_000 });
          if (r && !r.isError) {
            const txt = extractText(r).trim();
            try {
              const j = JSON.parse(txt);
              return { ok: true, pool: cleanPool, phone: j.phone || j.name || txt, transport: "hub-mcp" };
            } catch {
              return { ok: true, pool: cleanPool, phone: txt, transport: "hub-mcp" };
            }
          }
        } catch {}
      }
      const { stdout } = await run(["pool", "take", "--pool", cleanPool, "--ttl", String(ttl)]);
      return { ok: true, pool: cleanPool, phone: stdout.trim(), transport: "cli" };
    },

    async poolRelease(phone) {
      const clean = validatePhoneName(phone);
      if (httpClient) {
        try {
          const r = await mcpCall("phone_release", { phone: clean }, { timeoutMs: 10_000 });
          if (r && !r.isError) return { ok: true, phone: clean, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["pool", "release", clean]);
      return { ok: true, phone: clean, output: stdout.trim(), transport: "cli" };
    },

    async snapshot(phone, { compact = true, diff = false } = {}) {
      const clean = validatePhoneName(phone);
      if (httpClient) {
        try {
          const r = await mcpCall("snapshot", { phone: clean, compact: Boolean(compact), ...(diff ? { diff: true } : {}) }, { timeoutMs: 15_000 });
          if (r && !r.isError) return { ok: true, phone: clean, snapshot: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const args = ["--phone", clean, "snapshot", ...(compact ? ["--compact"] : [])];
      const { stdout } = await run(args, { timeoutMs: 25_000 });
      return { ok: true, phone: clean, snapshot: stdout.trim(), transport: "cli" };
    },

    async screenshot(phone, { format = "png", waitFreshMs = 0 } = {}) {
      const clean = validatePhoneName(phone);
      const fmt = format === "jpeg" ? "jpeg" : "png";
      if (httpClient) {
        try {
          const wms = Number(waitFreshMs) > 0 ? Math.min(5000, Math.trunc(Number(waitFreshMs))) : 0;
          const r = await mcpCall("screenshot", { phone: clean, format: fmt, ...(wms > 0 ? { fresh: wms } : {}) }, { timeoutMs: 15_000 });
          const img = (r?.content || []).find((c) => c.type === "image" && c.data);
          if (img) {
            const buf = Buffer.from(img.data, "base64");
            if (buf.length >= 32) return buf;
          }
        } catch {}
      }
      const id = crypto.randomBytes(6).toString("hex");
      const remoteTmp = `/tmp/ms-x86sim-${process.pid}-${id}.png`;
      if (sshPort > 0) {
        const envPrefix = Object.entries(env)
          .filter(([k]) => /^[A-Z0-9_]+$/.test(k))
          .map(([k, v]) => `${k}=${shellQuote(v)}`)
          .join(" ");
        const cmd = `${envPrefix ? `${envPrefix} ` : ""}${shellQuote(x86simBin)} --phone ${shellQuote(clean)} screenshot ${shellQuote(remoteTmp)} >/dev/null && base64 -w0 ${shellQuote(remoteTmp)}; rc=$?; rm -f ${shellQuote(remoteTmp)}; exit $rc`;
        const sshArgs = [...buildSshArgs({ host: sshHost, port: sshPort, user: sshUser, keyPath: sshKeyPath }), cmd];
        const { stdout } = await execFileImpl("ssh", sshArgs, { timeout: 30_000, maxBuffer: 32 * 1024 * 1024 });
        const png = Buffer.from(String(stdout || "").trim(), "base64");
        if (png.length < 32 || png[0] !== 0x89 || png[1] !== 0x50) throw new Error("invalid PNG returned by x86sim screenshot");
        return png;
      }
      const localTmp = path.join(os.tmpdir(), `ms-x86sim-${process.pid}-${id}.png`);
      try {
        await run(["--phone", clean, "screenshot", localTmp], { timeoutMs: 30_000 });
        return await fs.promises.readFile(localTmp);
      } finally {
        await fs.promises.unlink(localTmp).catch(() => {});
      }
    },

    async tap(phone, target, { after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      const t = String(target || "").trim();
      if (!t || t.length > 160) throw new Error("invalid tap target");
      if (httpClient) {
        try {
          const r = await mcpCall("tap", { phone: clean, target: t, after }, { timeoutMs: 15_000 });
          if (r && !r.isError) return { ok: true, phone: clean, target: t, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["--phone", clean, "tap", t]);
      return { ok: true, phone: clean, target: t, output: stdout.trim(), transport: "cli" };
    },

    async pointer(phone, { x, y, action = "click", button = "left" } = {}) {
      const clean = validatePhoneName(phone);
      if (!["click", "move", "right-click", "double-click"].includes(action)) throw new Error(`invalid pointer action: ${action}`);
      const nx = Math.round(Number(x)), ny = Math.round(Number(y));
      if (!Number.isFinite(nx) || !Number.isFinite(ny)) throw new Error("invalid pointer coordinates");
      if (httpClient) {
        try {
          const mcpAct = (action === "right-click" || action === "double-click") ? "click" : action;
          const btn = action === "right-click" ? "right" : button;
          const r = await mcpCall("sim_pointer", { phone: clean, action: mcpAct, x: nx, y: ny, button: btn }, { timeoutMs: 10_000 });
          if (action === "double-click" && r && !r.isError) {
            await mcpCall("sim_pointer", { phone: clean, action: "click", x: nx, y: ny, button: btn }, { timeoutMs: 10_000 });
          }
          if (r && !r.isError) return { ok: true, phone: clean, action, x: nx, y: ny, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["--phone", clean, "pointer", action, String(nx), String(ny)]);
      return { ok: true, phone: clean, action, x: nx, y: ny, output: stdout.trim(), transport: "cli" };
    },

    async type(phone, text) {
      const clean = validatePhoneName(phone);
      if (httpClient) {
        try {
          const r = await mcpCall("type", { phone: clean, text: String(text ?? "") }, { timeoutMs: 10_000 });
          if (r && !r.isError) return { ok: true, phone: clean, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["--phone", clean, "type", String(text ?? "")]);
      return { ok: true, phone: clean, output: stdout.trim(), transport: "cli" };
    },

    async key(phone, key) {
      const clean = validatePhoneName(phone);
      const k = String(key || "").trim();
      if (!SAFE_TOKEN_RE.test(k)) throw new Error(`invalid key: ${key}`);
      if (httpClient) {
        try {
          const r = await mcpCall("key", { phone: clean, key: k }, { timeoutMs: 10_000 });
          if (r && !r.isError) return { ok: true, phone: clean, key: k, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["--phone", clean, "key", k]);
      return { ok: true, phone: clean, key: k, output: stdout.trim(), transport: "cli" };
    },

    async batch(phone, steps, { after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      if (!Array.isArray(steps) || !steps.length) throw new Error("batch requires non-empty steps array");
      if (httpClient) {
        const r = await mcpCall("batch", { phone: clean, steps, after }, { timeoutMs: 25_000 });
        if (r && !r.isError) return { ok: true, phone: clean, output: extractText(r).trim(), transport: "hub-mcp" };
      }
      throw new Error("batch requires x86Sim Hub MCP fast path");
    },

    async probeHub() {
      if (!hubUrl) return { configured: false, reachable: false, status: 0 };
      try {
        const res = await fetchImpl(hubUrl, { method: "GET", signal: AbortSignal.timeout(3000) });
        return { configured: true, url: hubUrl, reachable: res.ok || res.status === 401, status: res.status, fast_path: Boolean(httpClient) };
      } catch (err) {
        return { configured: true, url: hubUrl, reachable: false, status: 0, fast_path: false, error: String(err?.message || err) };
      }
    },

    close() {
      httpClient?.close();
    },
  };
}
