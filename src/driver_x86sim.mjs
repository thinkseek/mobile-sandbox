// Zero-dependency Node 22 High-Performance x86Sim Driver for iOS 27.2 & macOS 27.3.1 on Linux.
// Dual-plane transport:
// - Fast Plane: Direct HTTP/1.1 Keep-Alive REST (/api/phones) + Streamable HTTP MCP (/mcp) to x86Sim Hub
//   (32-55ms screenshot/snapshot/pool_status vs 440-1370ms cold SSH CLI — 8x-30x faster!)
// - Fallback Plane: Local or SSH-proxied `x86sim` CLI when Hub or token is unavailable, plus
//   honest OCR+processes snapshot and HID key-synthesis fallbacks for retail macOS where AX/type
//   are not yet exposed upstream.

import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { buildSshArgs } from "./driver_desktop.mjs";
import { probeImageDimensions } from "./vm_contract.mjs";

const execFileAsync = promisify(execFile);
const SAFE_KEY_RE = /^(?:(?:cmd|ctrl|alt|shift)\+){0,3}(?:[A-Za-z0-9._:@/-]{1,32}|[!@#$%^&*()_+=[\]{}\\|;:'",.<>?`~-])$/;
const RETAIL_UNSUPPORTED_RE = /not on a retail device yet|not supported on retail/i;

const KEY_ALIAS_MAP = Object.freeze({
  command: "cmd",
  meta: "cmd",
  super: "cmd",
  win: "cmd",
  control: "ctrl",
  option: "alt",
  opt: "alt",
  esc: "escape",
  enter: "return",
  ret: "return",
  bksp: "delete",
  backspace: "delete",
  spc: "space",
  del: "forwarddelete",
});

const SHIFTED_US_MAP = Object.freeze({
  "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
  "_": "-", "+": "=", "{": "[", "}": "]", "|": "\\", ":": ";", '"': "'", "<": ",", ">": ".", "?": "/", "~": "`",
});

export function parseIosAxSnapshot(text) {
  const lines = String(text || "").split(/\r?\n/);
  let viewport = null;
  let orientation = "";
  let frontBundleId = "";
  const elements = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (!viewport && line.startsWith("device ")) {
      const dimM = /\b(\d+)x(\d+)\s*pt\b/i.exec(line);
      if (dimM) viewport = { width: Number(dimM[1]), height: Number(dimM[2]), unit: "pt" };
      const oriM = /\b(portrait|landscape)\b/i.exec(line);
      if (oriM) orientation = oriM[1].toLowerCase();
      const frontM = /\bfront\s+([A-Za-z0-9._-]+)/i.exec(line);
      if (frontM) frontBundleId = frontM[1];
      continue;
    }
    const elM = /^(@e\d+)\s+(\S+)\s*(.*)$/.exec(line);
    if (!elM) continue;
    const [, ref, role, rest] = elM;
    const coordM = /\((-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\)\s*$/.exec(rest);
    if (!coordM) continue;
    const cx = Math.round(Number(coordM[1]));
    const cy = Math.round(Number(coordM[2]));
    const pickQuoted = (k) => {
      const m = new RegExp(`\\b${k}="([^"]*)"`).exec(rest);
      return m ? m[1] : "";
    };
    const bareQuotedM = /^"((?:[^"\\]|\\.)*)"/.exec(rest);
    const bareLabel = bareQuotedM ? bareQuotedM[1].replace(/\\"/g, "\"") : "";
    const label = pickQuoted("label");
    const title = pickQuoted("title");
    const value = pickQuoted("value");
    const idM = /\bid=([^\s\[]+)/.exec(rest);
    const id = idM ? idM[1] : "";
    const name = label || bareLabel || title || value || id;
    elements.push({
      ref,
      role,
      name,
      ...(value ? { value } : {}),
      ...(id ? { id } : {}),
      ...(rest.includes("[covered]") ? { covered: true } : {}),
      cx,
      cy,
    });
  }
  return { elements, viewport, orientation, front_bundle_id: frontBundleId };
}

export function shellQuote(s) {
  return `'${String(s).replace(/'/g, "'\\''")}'`;
}

export function validatePhoneName(name) {
  const s = String(name || "").trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(s)) throw new Error(`invalid x86sim device name: ${name}`);
  return s;
}

export function mapX86SimKey(k) {
  const raw = String(k ?? "");
  if (raw.length === 1 && raw !== " " && raw !== "\n" && raw !== "\t") return raw;
  const low = raw.trim().toLowerCase();
  if (low.includes("+")) {
    return low.split("+").map((p) => KEY_ALIAS_MAP[p.trim()] || p.trim()).filter(Boolean).join("+");
  }
  return KEY_ALIAS_MAP[low] || low;
}

export function parseTsvOcr(tsvText, { minConf = 35, maxElements = 80, coordScale = 1 } = {}) {
  const lines = String(tsvText || "").split(/\r?\n/);
  if (lines.length < 2) return [];
  const cs = Number(coordScale) > 0 ? Number(coordScale) : 1;
  const elements = [];
  for (let i = 1; i < lines.length && elements.length < maxElements; i++) {
    const cols = lines[i].split("\t");
    if (cols.length < 12) continue;
    const text = cols[11].trim();
    const conf = Number(cols[10]);
    if (!text || !Number.isFinite(conf) || conf < minConf) continue;
    const rawX = Number(cols[6]), rawY = Number(cols[7]), rawW = Number(cols[8]), rawH = Number(cols[9]);
    if (!Number.isFinite(rawX) || !Number.isFinite(rawY) || rawW <= 0 || rawH <= 0) continue;
    const x = Math.round(rawX * cs);
    const y = Math.round(rawY * cs);
    const w = Math.round(rawW * cs);
    const h = Math.round(rawH * cs);
    elements.push({
      ref: `@o${elements.length + 1}`,
      role: "ocr_text",
      name: text.slice(0, 96),
      conf: Math.round(conf),
      x,
      y,
      w,
      h,
      cx: Math.round(x + w / 2),
      cy: Math.round(y + h / 2),
    });
  }
  return elements;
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

function tryJson(text) {
  try { return JSON.parse(String(text || "")); } catch { return null; }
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

function spawnPipe(bin, args, inputBuf, { timeoutMs = 12_000, spawnImpl = spawn, env = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const p = spawnImpl(bin, args, { stdio: ["pipe", "pipe", "pipe"], ...(env ? { env } : {}) });
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { p.kill(); } catch {}
      reject(new Error(`${bin} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    p.stdout.on("data", (c) => outChunks.push(c));
    p.stderr.on("data", (c) => errChunks.push(c));
    p.stdin.on("error", () => {});
    p.on("error", (err) => {
      if (!settled) { settled = true; clearTimeout(timer); reject(err); }
    });
    p.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(outChunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`${bin} exited ${code}: ${stderr.slice(0, 200)}`));
    });
    p.stdin.end(inputBuf);
  });
}

function findLocalTesseract() {
  for (const c of [
    process.env.MOBILE_SANDBOX_TESSERACT_BIN,
    "/data01/vm-tools/bin/tesseract",
    "/usr/bin/tesseract",
    "/usr/local/bin/tesseract",
  ].filter(Boolean)) {
    try {
      fs.accessSync(c, fs.constants.X_OK);
      return c;
    } catch {}
  }
  return "";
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
  tesseractBin = "",
  defaultWidth = 1280,
  defaultHeight = 800,
  env = {},
  execFileImpl = execFileAsync,
  spawnImpl = spawn,
  fetchImpl = fetch,
  mcpCallOverride = null,
  ocrImpl = null,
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
          params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "mobile-sandbox", version: "0.2.0" } },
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
    if (mcpCallOverride) return await mcpCallOverride(toolName, toolArgs, { timeoutMs });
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

  const hasMcp = () => Boolean(mcpCallOverride || httpClient);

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

  const localTess = tesseractBin || findLocalTesseract();
  const ocrCache = new Map();
  const retailNoAxPhones = new Set();
  const retailNoTypePhones = new Set();
  const procCache = new Map();
  const PROC_CACHE_TTL_MS = 5000;
  const ocrImageBuffer = async (imgBuf, { maxElements = 80, coordScale = 1 } = {}) => {
    const hash = crypto.createHash("sha256").update(imgBuf).digest("hex").slice(0, 16);
    const cacheKey = `${hash}:${maxElements}:${coordScale}`;
    const hit = ocrCache.get(cacheKey);
    if (hit) return hit;
    let els;
    if (ocrImpl) {
      els = parseTsvOcr(await ocrImpl(imgBuf), { maxElements, coordScale });
    } else if (localTess) {
      // Zero-SSH host-local tesseract (~70-110ms vs ~500-750ms over SSH).
      const { stdout } = await spawnPipe(localTess, ["stdin", "stdout", "--psm", "11", "tsv"], imgBuf, {
        timeoutMs: 12_000,
        spawnImpl,
        env: { ...process.env, OMP_THREAD_LIMIT: "2" },
      });
      els = parseTsvOcr(stdout, { maxElements, coordScale });
    } else {
      const cmd = "OMP_THREAD_LIMIT=1 tesseract stdin stdout --psm 11 tsv 2>/dev/null";
      if (sshPort > 0) {
        const sshArgs = [...buildSshArgs({ host: sshHost, port: sshPort, user: sshUser, keyPath: sshKeyPath }), cmd];
        const { stdout } = await spawnPipe("ssh", sshArgs, imgBuf, { timeoutMs: 12_000, spawnImpl });
        els = parseTsvOcr(stdout, { maxElements, coordScale });
      } else {
        const { stdout } = await spawnPipe("tesseract", ["stdin", "stdout", "--psm", "11", "tsv"], imgBuf, { timeoutMs: 12_000, spawnImpl });
        els = parseTsvOcr(stdout, { maxElements, coordScale });
      }
    }
    if (ocrCache.size > 16) ocrCache.clear();
    ocrCache.set(cacheKey, els);
    return els;
  };

  const sendKeyAction = async (clean, k, action = "press", { after = "none" } = {}) => {
    const mapped = mapX86SimKey(k);
    if (!mapped || !SAFE_KEY_RE.test(mapped)) throw new Error(`invalid key: ${k}`);
    if (hasMcp()) {
      const r = await mcpCall("key", { phone: clean, key: mapped, action, after }, { timeoutMs: 10_000 });
      if (r && !r.isError) return { ok: true, phone: clean, key: mapped, action, output: extractText(r).trim(), transport: "hub-mcp" };
      if (r?.isError) throw new Error(extractText(r).trim() || `key ${mapped} failed`);
    }
    const { stdout } = await run(["--phone", clean, "key", mapped]);
    return { ok: true, phone: clean, key: mapped, action, output: stdout.trim(), transport: "cli" };
  };

  const normCoord = (val, dim) => {
    const n = Number(val);
    if (!Number.isFinite(n)) throw new Error(`invalid coordinate: ${val}`);
    if (n >= 0 && n <= 1) return n;
    return Math.max(0, Math.min(1, n / Math.max(1, Number(dim) || 1)));
  };

  const driver = {
    get hubFastPath() { return hasMcp(); },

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
      if (hasMcp()) {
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
      if (hasMcp()) {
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
      if (hasMcp()) {
        try {
          const r = await mcpCall("phone_release", { phone: clean }, { timeoutMs: 10_000 });
          if (r && !r.isError) return { ok: true, phone: clean, output: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["pool", "release", clean]);
      return { ok: true, phone: clean, output: stdout.trim(), transport: "cli" };
    },

    async snapshot(phone, { compact = true, diff = false, ocr = false, maxElements = 80, includeProcesses = true } = {}) {
      const clean = validatePhoneName(phone);
      let retailErr = retailNoAxPhones.has(clean) ? "cached_retail_no_ax" : "";
      if (!retailErr && hasMcp()) {
        try {
          const r = await mcpCall("snapshot", {
            phone: clean,
            compact: Boolean(compact),
            ...(diff ? { diff: true } : {}),
            ...(ocr ? { ocr: true } : {}),
          }, { timeoutMs: 15_000 });
          if (r && !r.isError) {
            const snapText = extractText(r).trim();
            const parsed = parseIosAxSnapshot(snapText);
            return {
              ok: true,
              phone: clean,
              method: ocr ? "x86sim-ocr" : "ax-tree",
              count: parsed.elements.length,
              elements: parsed.elements,
              ...(parsed.viewport ? { viewport: parsed.viewport } : {}),
              ...(parsed.orientation ? { orientation: parsed.orientation } : {}),
              ...(parsed.front_bundle_id ? { front_bundle_id: parsed.front_bundle_id } : {}),
              snapshot: snapText,
              transport: "hub-mcp",
            };
          }
          if (r?.isError) {
            const errTxt = extractText(r).trim();
            if (RETAIL_UNSUPPORTED_RE.test(errTxt)) {
              retailErr = errTxt;
              retailNoAxPhones.add(clean);
            }
          }
        } catch {}
      }
      if (retailErr) {
        // Retail macOS fast fallback: scale=3 (853x533 JPEG, 2.25x fewer pixels, scaled x1.5 back to 1280x800) + frame-hash cache + cached GUI processes
        const cachedProc = procCache.get(clean);
        const procPromise = !includeProcesses
          ? Promise.resolve({ ok: true, processes: [] })
          : (cachedProc && Date.now() - cachedProc.at < PROC_CACHE_TTL_MS)
            ? Promise.resolve(cachedProc.res)
            : driver.processes(clean).then((res) => { procCache.set(clean, { at: Date.now(), res }); return res; }).catch(() => ({ ok: false, processes: [] }));
        const [imgBuf, procRes] = await Promise.all([
          driver.screenshot(clean, { format: "jpeg", scale: 3, settle: false }),
          procPromise,
        ]);
        const imgDims = probeImageDimensions(imgBuf, "jpeg");
        const coordScale = imgDims.width > 0 ? 1280 / imgDims.width : 1.5;
        const elements = await ocrImageBuffer(imgBuf, { maxElements, coordScale }).catch(() => []);
        const snapLines = elements.map((e) => `${e.ref} [${e.role}] "${e.name}" (${e.cx},${e.cy})`);
        const apps = (procRes.processes || [])
          .filter((p) => /\.app\/|Finder|Dock|WindowServer|SystemUIServer|Safari|Terminal|TextEdit|oge-native/i.test(`${p.name || ""} ${p.path || ""}`))
          .slice(0, 25);
        return {
          ok: true,
          phone: clean,
          method: "ocr+processes",
          limitation: "native_ax_unavailable_on_retail_macos",
          count: elements.length,
          elements,
          apps,
          snapshot: snapLines.join("\n"),
          transport: localTess ? "hub-mcp+local-ocr" : "hub-mcp+ocr",
        };
      }
      const args = ["--phone", clean, "snapshot", ...(compact ? ["--compact"] : [])];
      const { stdout } = await run(args, { timeoutMs: 25_000 });
      const snapText = stdout.trim();
      const parsed = parseIosAxSnapshot(snapText);
      return {
        ok: true,
        phone: clean,
        method: "ax-tree",
        count: parsed.elements.length,
        elements: parsed.elements,
        ...(parsed.viewport ? { viewport: parsed.viewport } : {}),
        ...(parsed.orientation ? { orientation: parsed.orientation } : {}),
        ...(parsed.front_bundle_id ? { front_bundle_id: parsed.front_bundle_id } : {}),
        snapshot: snapText,
        transport: "cli",
      };
    },

    async screenshot(phone, { format = "png", waitFreshMs = 0, settle = false, scale = 0 } = {}) {
      const clean = validatePhoneName(phone);
      const fmt = format === "jpeg" ? "jpeg" : "png";
      if (hasMcp()) {
        try {
          const wms = Number(waitFreshMs) > 0 ? Math.min(5000, Math.trunc(Number(waitFreshMs))) : 0;
          const sc = Number(scale) >= 1 ? Math.min(8, Math.trunc(Number(scale))) : 0;
          const r = await mcpCall("screenshot", {
            phone: clean,
            format: fmt,
            settle: Boolean(settle),
            ...(wms > 0 ? { fresh: wms } : {}),
            ...(sc > 0 ? { scale: sc } : {}),
          }, { timeoutMs: 15_000 });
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
      if (hasMcp()) {
        try {
          const r = await mcpCall("tap", { phone: clean, target: t, after }, { timeoutMs: 15_000 });
          if (r && !r.isError) return { ok: true, phone: clean, target: t, output: extractText(r).trim(), transport: "hub-mcp" };
          if (r?.isError) return { ok: false, phone: clean, target: t, error: extractText(r).trim(), transport: "hub-mcp" };
        } catch {}
      }
      const { stdout } = await run(["--phone", clean, "tap", t]);
      return { ok: true, phone: clean, target: t, output: stdout.trim(), transport: "cli" };
    },

    async swipe(phone, { direction = "", x1, y1, x2, y2, after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      const args = { phone: clean, after };
      if (direction) {
        args.direction = String(direction).toLowerCase();
      } else if ([x1, y1, x2, y2].every((v) => Number.isFinite(Number(v)))) {
        args.x1 = Math.round(Number(x1));
        args.y1 = Math.round(Number(y1));
        args.x2 = Math.round(Number(x2));
        args.y2 = Math.round(Number(y2));
      } else {
        args.direction = "up";
      }
      if (hasMcp()) {
        const r = await mcpCall("swipe", args, { timeoutMs: 15_000 });
        if (r && !r.isError) return { ok: true, phone: clean, ...args, output: extractText(r).trim(), transport: "hub-mcp" };
        if (r?.isError) return { ok: false, phone: clean, error: extractText(r).trim(), transport: "hub-mcp" };
      }
      const cliArgs = args.direction
        ? ["--phone", clean, "swipe", args.direction]
        : ["--phone", clean, "swipe", String(args.x1), String(args.y1), String(args.x2), String(args.y2)];
      const { stdout } = await run(cliArgs);
      return { ok: true, phone: clean, output: stdout.trim(), transport: "cli" };
    },

    async scroll(phone, { direction = "down", amount = 3, x, y, width = defaultWidth, height = defaultHeight, after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      const dir = String(direction || "down").toLowerCase();
      const amt = Math.max(1, Math.min(20, Math.trunc(Number(amount) || 3)));
      if (hasMcp()) {
        const args = {
          phone: clean,
          direction: dir,
          amount: amt,
          ...(Number.isFinite(Number(x)) ? { x: Math.round(Number(x)) } : {}),
          ...(Number.isFinite(Number(y)) ? { y: Math.round(Number(y)) } : {}),
          after,
        };
        const r = await mcpCall("scroll", args, { timeoutMs: 15_000 });
        if (r && !r.isError) return { ok: true, phone: clean, direction: dir, amount: amt, output: extractText(r).trim(), transport: "hub-mcp" };
        // Fallback for macOS / pointer scroll (positive dy scrolls down the page)
        if (Number.isFinite(Number(x)) && Number.isFinite(Number(y))) {
          await mcpCall("sim_pointer", { phone: clean, action: "at", x: normCoord(x, width), y: normCoord(y, height) }, { timeoutMs: 10_000 });
        }
        const dy = dir === "down" ? amt * 3 : dir === "up" ? -amt * 3 : 0;
        const dx = dir === "right" ? amt * 3 : dir === "left" ? -amt * 3 : 0;
        const pr = await mcpCall("sim_pointer", { phone: clean, action: "scroll", dx, dy }, { timeoutMs: 10_000 });
        if (pr && !pr.isError) return { ok: true, phone: clean, direction: dir, amount: amt, method: "sim_pointer-scroll", output: extractText(pr).trim(), transport: "hub-mcp" };
        return { ok: false, phone: clean, error: extractText(r || pr).trim(), transport: "hub-mcp" };
      }
      const { stdout } = await run(["--phone", clean, "scroll", dir]);
      return { ok: true, phone: clean, direction: dir, output: stdout.trim(), transport: "cli" };
    },

    async pointer(phone, { x, y, x2, y2, width = defaultWidth, height = defaultHeight, action = "click", button = "left", dx = 0, dy = 0, steps = 6 } = {}) {
      const clean = validatePhoneName(phone);
      const normAct = String(action || "click").replace(/_/g, "-");
      if (!["click", "move", "at", "down", "up", "right-click", "double-click", "drag", "scroll"].includes(normAct)) {
        throw new Error(`invalid pointer action: ${action}`);
      }
      if (hasMcp()) {
        if (normAct === "move" && !Number.isFinite(Number(x))) {
          const r = await mcpCall("sim_pointer", { phone: clean, action: "move", dx: Number(dx) || 0, dy: Number(dy) || 0 }, { timeoutMs: 10_000 });
          return { ok: !r?.isError, phone: clean, action: "move", dx, dy, output: extractText(r).trim(), transport: "hub-mcp" };
        }
        const nx = normCoord(x, width);
        const ny = normCoord(y, height);
        if (normAct === "at" || normAct === "move") {
          const r = await mcpCall("sim_pointer", { phone: clean, action: "at", x: nx, y: ny }, { timeoutMs: 10_000 });
          return { ok: !r?.isError, phone: clean, action: "at", x: nx, y: ny, output: extractText(r).trim(), transport: "hub-mcp" };
        }
        if (normAct === "drag") {
          const ex = normCoord(x2, width);
          const ey = normCoord(y2, height);
          const n = Math.max(2, Math.min(20, Math.trunc(Number(steps) || 6)));
          await mcpCall("sim_pointer", { phone: clean, action: "at", x: nx, y: ny }, { timeoutMs: 10_000 });
          await mcpCall("sim_pointer", { phone: clean, action: "down", button }, { timeoutMs: 10_000 });
          for (let i = 1; i <= n; i++) {
            await mcpCall("sim_pointer", { phone: clean, action: "at", x: nx + ((ex - nx) * i) / n, y: ny + ((ey - ny) * i) / n }, { timeoutMs: 10_000 });
          }
          const up = await mcpCall("sim_pointer", { phone: clean, action: "up", button }, { timeoutMs: 10_000 });
          return { ok: !up?.isError, phone: clean, action: "drag", x: nx, y: ny, x2: ex, y2: ey, transport: "hub-mcp" };
        }
        if (normAct === "scroll") {
          await mcpCall("sim_pointer", { phone: clean, action: "at", x: nx, y: ny }, { timeoutMs: 10_000 });
          const r = await mcpCall("sim_pointer", { phone: clean, action: "scroll", dx: Number(dx) || 0, dy: Number(dy) || 3 }, { timeoutMs: 10_000 });
          return { ok: !r?.isError, phone: clean, action: "scroll", x: nx, y: ny, dx, dy, output: extractText(r).trim(), transport: "hub-mcp" };
        }
        // Position cursor at normalized (0..1) screen point first, then issue button click/down/up!
        await mcpCall("sim_pointer", { phone: clean, action: "at", x: nx, y: ny }, { timeoutMs: 10_000 });
        const mcpAct = (normAct === "right-click" || normAct === "double-click") ? "click" : normAct;
        const btn = normAct === "right-click" ? "right" : button;
        const r = await mcpCall("sim_pointer", { phone: clean, action: mcpAct, button: btn }, { timeoutMs: 10_000 });
        if (normAct === "double-click" && r && !r.isError) {
          await mcpCall("sim_pointer", { phone: clean, action: "click", button: btn }, { timeoutMs: 10_000 });
        }
        if (r && !r.isError) return { ok: true, phone: clean, action: normAct, x: nx, y: ny, output: extractText(r).trim(), transport: "hub-mcp" };
        return { ok: false, phone: clean, action: normAct, error: extractText(r).trim(), transport: "hub-mcp" };
      }
      const { stdout } = await run(["--phone", clean, "pointer", normAct, String(Math.round(Number(x))), String(Math.round(Number(y)))]);
      return { ok: true, phone: clean, action: normAct, x: Number(x), y: Number(y), output: stdout.trim(), transport: "cli" };
    },

    async type(phone, text) {
      const clean = validatePhoneName(phone);
      const str = String(text ?? "");
      let retailErr = retailNoTypePhones.has(clean) ? "cached_retail_no_type" : "";
      if (!retailErr && hasMcp()) {
        try {
          const r = await mcpCall("type", { phone: clean, text: str }, { timeoutMs: 10_000 });
          if (r && !r.isError) return { ok: true, phone: clean, method: "native-type", output: extractText(r).trim(), transport: "hub-mcp" };
          if (r?.isError) {
            const errTxt = extractText(r).trim();
            if (RETAIL_UNSUPPORTED_RE.test(errTxt)) {
              retailErr = errTxt;
              retailNoTypePhones.add(clean);
            } else return { ok: false, phone: clean, error: errTxt, transport: "hub-mcp" };
          }
        } catch {}
      }
      if (retailErr) {
        // Honest HID key synthesis fallback for retail macOS: explicitly uses shift+<base> for shifted US chars
        // and paces keys by 18ms so macOS HID queue never drops or un-shifts characters.
        const pace = () => (mcpCallOverride ? Promise.resolve() : new Promise((r) => setTimeout(r, 18)));
        let typed = 0;
        let skippedNonAscii = 0;
        for (const ch of str) {
          if (ch === "\r") continue;
          if (ch === " ") { await sendKeyAction(clean, "space", "press"); typed++; await pace(); }
          else if (ch === "\n") { await sendKeyAction(clean, "return", "press"); typed++; await pace(); }
          else if (ch === "\t") { await sendKeyAction(clean, "tab", "press"); typed++; await pace(); }
          else if (/^[A-Z]$/.test(ch)) { await sendKeyAction(clean, `shift+${ch.toLowerCase()}`, "press"); typed++; await pace(); }
          else if (Object.hasOwn(SHIFTED_US_MAP, ch)) { await sendKeyAction(clean, `shift+${SHIFTED_US_MAP[ch]}`, "press"); typed++; await pace(); }
          else if (ch.charCodeAt(0) >= 33 && ch.charCodeAt(0) <= 126) {
            await sendKeyAction(clean, ch, "press");
            typed++;
            await pace();
          } else {
            skippedNonAscii++;
          }
        }
        return {
          ok: true,
          phone: clean,
          method: "hid-key-synth",
          typed_chars: typed,
          skipped_non_ascii: skippedNonAscii,
          ...(skippedNonAscii > 0 ? { limitation: "hid_key_synth_ascii_only_on_retail_macos" } : {}),
          transport: "hub-mcp",
        };
      }
      const { stdout } = await run(["--phone", clean, "type", str]);
      return { ok: true, phone: clean, output: stdout.trim(), transport: "cli" };
    },

    async key(phone, key, { action = "press", after = "none" } = {}) {
      return await sendKeyAction(validatePhoneName(phone), key, action, { after });
    },

    async hotkey(phone, keys, { after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      const combo = Array.isArray(keys)
        ? keys.map((k) => mapX86SimKey(k)).filter(Boolean).join("+")
        : mapX86SimKey(String(keys || "").trim().replace(/\s+/g, "+"));
      if (!combo) throw new Error("hotkey requires non-empty keys");
      // x86Sim Hub `key` natively supports modifier combinations like "cmd+space", "cmd+a", "shift+tab".
      const res = await sendKeyAction(clean, combo, "press", { after });
      return { ...res, keys: combo.split("+"), combo };
    },

    async launch(phone, { bundleId = "", url = "", args = [], after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      if (hasMcp()) {
        if (url) {
          const r = await mcpCall("open_url", { phone: clean, url: String(url), after }, { timeoutMs: 15_000 });
          return { ok: !r?.isError, phone: clean, url: String(url), output: extractText(r).trim(), transport: "hub-mcp" };
        }
        if (!bundleId) throw new Error("launch requires bundleId or url");
        const r = await mcpCall("app_launch", {
          phone: clean,
          bundle_id: String(bundleId),
          ...(Array.isArray(args) && args.length ? { args } : {}),
          after,
        }, { timeoutMs: 15_000 });
        return { ok: !r?.isError, phone: clean, bundle_id: String(bundleId), output: extractText(r).trim(), transport: "hub-mcp" };
      }
      if (url) {
        const { stdout } = await run(["--phone", clean, "open-url", String(url)]);
        return { ok: true, phone: clean, url: String(url), output: stdout.trim(), transport: "cli" };
      }
      const { stdout } = await run(["--phone", clean, "app", "launch", String(bundleId)]);
      return { ok: true, phone: clean, bundle_id: String(bundleId), output: stdout.trim(), transport: "cli" };
    },

    async button(phone, name, { ms } = {}) {
      const clean = validatePhoneName(phone);
      const btn = String(name || "home").trim().toLowerCase();
      if (!SAFE_KEY_RE.test(btn)) throw new Error(`invalid button: ${name}`);
      if (hasMcp()) {
        const r = await mcpCall("sim_button", { phone: clean, name: btn, ...(ms ? { ms: Math.trunc(Number(ms)) } : {}) }, { timeoutMs: 10_000 });
        return { ok: !r?.isError, phone: clean, button: btn, output: extractText(r).trim(), transport: "hub-mcp" };
      }
      const { stdout } = await run(["--phone", clean, "button", btn]);
      return { ok: true, phone: clean, button: btn, output: stdout.trim(), transport: "cli" };
    },

    async clipboard(phone, { action = "get", text = "" } = {}) {
      const clean = validatePhoneName(phone);
      const act = action === "set" ? "set" : "get";
      if (hasMcp()) {
        const r = await mcpCall("sim_pasteboard", { phone: clean, action: act, ...(act === "set" ? { text: String(text ?? "") } : {}) }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, action: act, error: out, transport: "hub-mcp" };
        const parsed = tryJson(out);
        const resolved = act === "get" ? (parsed && typeof parsed.text === "string" ? parsed.text : out) : String(text ?? "");
        return { ok: true, phone: clean, action: act, text: resolved, transport: "hub-mcp" };
      }
      throw new Error("clipboard requires x86Sim Hub MCP fast path");
    },

    async location(phone, { action = "set", lat, lon } = {}) {
      const clean = validatePhoneName(phone);
      if (hasMcp()) {
        const r = await mcpCall("sim_location", {
          phone: clean,
          action: String(action || "set"),
          ...(lat !== undefined ? { lat: Number(lat) } : {}),
          ...(lon !== undefined ? { lon: Number(lon) } : {}),
        }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        return { ok: !r?.isError, phone: clean, action, lat, lon, output: out, transport: "hub-mcp" };
      }
      throw new Error("location requires x86Sim Hub MCP fast path");
    },

    async apps(phone) {
      const clean = validatePhoneName(phone);
      if (hasMcp()) {
        const r = await mcpCall("app_list", { phone: clean }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, error: out, apps: [], transport: "hub-mcp" };
        const parsed = tryJson(out);
        const rawText = typeof parsed?.answer === "string" ? parsed.answer : out;
        const apps = rawText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).map((line) => {
          const m = /^(\S+)\s+(\S+)\s+(.*)$/.exec(line);
          return m ? { bundle_id: m[1], kind: m[2], name: m[3].trim() } : { bundle_id: line };
        });
        return { ok: true, phone: clean, count: apps.length, apps, transport: "hub-mcp" };
      }
      const { stdout } = await run(["--phone", clean, "app", "list"]);
      const apps = stdout.trim().split(/\r?\n/).filter(Boolean).map((l) => ({ bundle_id: l.trim() }));
      return { ok: true, phone: clean, count: apps.length, apps, transport: "cli" };
    },

    async processes(phone) {
      const clean = validatePhoneName(phone);
      if (hasMcp()) {
        const r = await mcpCall("sim_processes", { phone: clean }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, error: out, processes: [], transport: "hub-mcp" };
        const parsed = tryJson(out);
        if (Array.isArray(parsed?.processes)) {
          return { ok: true, phone: clean, count: parsed.processes.length, processes: parsed.processes, transport: "hub-mcp" };
        }
        const lines = out.split(/\r?\n/).filter((l) => l.trim());
        const processes = lines.slice(1).map((line) => {
          const m = /^\s*(\d+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
          return m ? { pid: Number(m[1]), name: m[2], raw: line.trim() } : { raw: line.trim() };
        });
        return { ok: true, phone: clean, count: processes.length, processes, transport: "hub-mcp" };
      }
      throw new Error("processes requires x86Sim Hub MCP fast path");
    },

    async logs(phone, { bundleId = "com.apple.Preferences", lines = 50, filter = "" } = {}) {
      const clean = validatePhoneName(phone);
      const effectiveBundle = String(bundleId || "com.apple.Preferences");
      const maxLines = Math.max(1, Math.min(200, Math.trunc(Number(lines) || 50)));
      if (hasMcp()) {
        const r = await mcpCall("app_logs", {
          phone: clean,
          bundle_id: effectiveBundle,
          lines: maxLines,
          ...(filter ? { filter: String(filter) } : {}),
        }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, bundle_id: effectiveBundle, error: out, transport: "hub-mcp" };
        const parsed = tryJson(out);
        const body = typeof parsed?.log === "string"
          ? parsed.log
          : (typeof parsed?.answer === "string" ? parsed.answer : out);
        const allEntries = body ? body.split(/\r?\n/).filter((l) => l.trim().length > 0) : [];
        const entries = allEntries.length > maxLines ? allEntries.slice(-maxLines) : allEntries;
        return { ok: true, phone: clean, bundle_id: effectiveBundle, count: entries.length, entries, transport: "hub-mcp" };
      }
      throw new Error("logs requires x86Sim Hub MCP fast path");
    },

    async network(phone, { lines = 50, limit = 0, filter = "" } = {}) {
      const clean = validatePhoneName(phone);
      if (hasMcp()) {
        const lim = Math.max(1, Math.min(200, Math.trunc(Number(limit || lines) || 50)));
        const r = await mcpCall("net_log", {
          phone: clean,
          limit: lim,
          ...(filter ? { filter: String(filter) } : {}),
        }, { timeoutMs: 10_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, error: out, transport: "hub-mcp" };
        return { ok: true, phone: clean, limit: lim, output: out, transport: "hub-mcp" };
      }
      throw new Error("network requires x86Sim Hub MCP fast path");
    },

    async saved(phone, { action = "list", name = "", newPhone = "", replace = true } = {}) {
      const clean = validatePhoneName(phone);
      const act = String(action || "list").toLowerCase();
      if (!["list", "save", "restore", "delete"].includes(act)) throw new Error(`invalid saved action: ${action}`);
      if (hasMcp()) {
        const args = {
          action: act,
          ...(act === "save" || act === "restore" ? { phone: clean } : {}),
          ...(name ? { name: String(name) } : {}),
          ...(act === "restore" ? { new_phone: String(newPhone || clean), replace: Boolean(replace) } : {}),
          ...(act === "save" && replace ? { replace: true } : {}),
        };
        const r = await mcpCall("sim_saved", args, { timeoutMs: 45_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, action: act, name, error: out, transport: "hub-mcp" };
        const parsed = tryJson(out);
        return { ok: true, phone: clean, action: act, name, data: parsed || out, transport: "hub-mcp" };
      }
      const cliArgs = act === "list"
        ? ["saved", "list", "--json"]
        : act === "save"
          ? ["saved", "save", clean, String(name), ...(replace ? ["--replace"] : [])]
          : act === "restore"
            ? ["saved", "restore", String(name), String(newPhone || clean), ...(replace ? ["--replace"] : [])]
            : ["saved", "delete", String(name)];
      const { stdout } = await run(cliArgs, { timeoutMs: 45_000 });
      return { ok: true, phone: clean, action: act, name, data: tryJson(stdout.trim()) || stdout.trim(), transport: "cli" };
    },

    async recordVideo(phone, { action = "status", path: outPath = "", secs = 0, maxSecs = 60, codec = "h264" } = {}) {
      const clean = validatePhoneName(phone);
      const act = String(action || "status").toLowerCase();
      if (!["start", "stop", "status"].includes(act)) throw new Error(`invalid recordVideo action: ${action}`);
      if (hasMcp()) {
        const r = await mcpCall("sim_record_video", {
          phone: clean,
          action: act,
          ...(outPath ? { path: String(outPath) } : {}),
          ...(secs > 0 ? { secs: Math.min(120, Number(secs)) } : {}),
          ...(act === "start" ? { max_secs: Math.min(120, Number(maxSecs) || 60), codec } : {}),
        }, { timeoutMs: 20_000 });
        const out = extractText(r).trim();
        if (r?.isError) return { ok: false, phone: clean, action: act, error: out, transport: "hub-mcp" };
        return { ok: true, phone: clean, action: act, data: tryJson(out) || out, transport: "hub-mcp" };
      }
      throw new Error("recordVideo requires x86Sim Hub MCP fast path");
    },

    async batch(phone, steps, { after = "none" } = {}) {
      const clean = validatePhoneName(phone);
      if (!Array.isArray(steps) || !steps.length) throw new Error("batch requires non-empty steps array");
      if (hasMcp()) {
        const r = await mcpCall("batch", { phone: clean, steps, after }, { timeoutMs: 25_000 });
        if (r && !r.isError) return { ok: true, phone: clean, output: extractText(r).trim(), transport: "hub-mcp" };
      }
      throw new Error("batch requires x86Sim Hub MCP fast path");
    },

    async probeHub() {
      if (!hubUrl) return { configured: false, reachable: false, status: 0 };
      try {
        const res = await fetchImpl(hubUrl, { method: "GET", signal: AbortSignal.timeout(3000) });
        return { configured: true, url: hubUrl, reachable: res.ok || res.status === 401, status: res.status, fast_path: hasMcp() };
      } catch (err) {
        return { configured: true, url: hubUrl, reachable: false, status: 0, fast_path: false, error: String(err?.message || err) };
      }
    },

    close() {
      httpClient?.close();
    },
  };
  return driver;
}
