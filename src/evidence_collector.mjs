// Real Side-Effect Evidence Collector (zero-dep Node 22 ESM).
// Uses built-in `node:sqlite` for deterministic table row diffs, HTTP write-status recording,
// optional headless Chrome CDP DOM+screenshot capture, and reload/restart persistence checks.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { frameDigest } from "./hybrid_perception.mjs";
import { buildEvidenceBundle, findUnresolvedWriteErrors } from "./verifier.mjs";

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function sha256(val) {
  return crypto.createHash("sha256").update(String(val ?? "")).digest("hex").slice(0, 16);
}

/**
 * Reads every user table in a SQLite file as deterministic sorted JSON rows.
 * Never mutates the database under test.
 */
export function snapshotSqlite(dbPath) {
  if (!dbPath || !fs.existsSync(dbPath)) return { tables: {}, total_rows: 0 };
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const tblRows = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all();
    const tables = {};
    let totalRows = 0;
    for (const { name } of tblRows) {
      if (!SAFE_IDENT_RE.test(name)) continue;
      const rows = db.prepare(`SELECT * FROM "${name}"`).all();
      const canonical = rows.map((r) => {
        const sorted = {};
        for (const k of Object.keys(r).sort()) sorted[k] = r[k];
        const json = JSON.stringify(sorted);
        return { hash: sha256(json), row: sorted, json };
      }).sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0));
      tables[name] = canonical;
      totalRows += canonical.length;
    }
    return { tables, total_rows: totalRows };
  } finally {
    db.close();
  }
}

/**
 * Computes exact row-level diff between two SQLite snapshots and optionally checks whether
 * a dynamic nonce appears inside any *newly persisted* row (prevents stale-row spoofing).
 */
export function diffSqlite(before, after, { nonce = "" } = {}) {
  const allTables = new Set([...Object.keys(before.tables || {}), ...Object.keys(after.tables || {})]);
  const changes = {};
  let inserted = 0;
  let deleted = 0;
  let nonceInAddedRows = false;

  for (const tbl of [...allTables].sort()) {
    const bList = before.tables?.[tbl] || [];
    const aList = after.tables?.[tbl] || [];
    const bCounts = new Map();
    for (const r of bList) bCounts.set(r.hash, (bCounts.get(r.hash) || 0) + 1);
    const added = [];
    for (const r of aList) {
      const c = bCounts.get(r.hash) || 0;
      if (c > 0) bCounts.set(r.hash, c - 1);
      else {
        added.push(r.row);
        if (nonce && r.json.includes(nonce)) nonceInAddedRows = true;
      }
    }
    const aCounts = new Map();
    for (const r of aList) aCounts.set(r.hash, (aCounts.get(r.hash) || 0) + 1);
    const removed = [];
    for (const r of bList) {
      const c = aCounts.get(r.hash) || 0;
      if (c > 0) aCounts.set(r.hash, c - 1);
      else removed.push(r.row);
    }
    if (added.length || removed.length) {
      changes[tbl] = { added, removed };
      inserted += added.length;
      deleted += removed.length;
    }
  }
  return {
    changed_tables: Object.keys(changes).length,
    inserted,
    deleted,
    total_rows_before: before.total_rows || 0,
    total_rows_after: after.total_rows || 0,
    nonce_in_added_rows: nonce ? nonceInAddedRows : null,
    changes,
  };
}

/**
 * Records HTTP side-effect metadata without storing raw auth headers or cookies.
 */
export class NetworkRecorder {
  constructor() { this.events = []; }
  record({ method, path: reqPath, status, body = "", okFlag = true }) {
    this.events.push({
      method: String(method || "GET").toUpperCase(),
      path: String(reqPath || "/"),
      status: Number(status) || 0,
      ok_flag: Boolean(okFlag),
      req_body_sha256: body ? sha256(body) : "",
      ts_ms: Date.now(),
    });
  }
  snapshot() { return [...this.events]; }
}

/**
 * Runs an action with pre-action, post-action, and post-restart SQLite snapshots to prove
 * real persistence and dynamic nonce binding independently of UI text.
 */
export async function captureEvidenceWithRestart({
  dbPath,
  recorder = null,
  nonce = "",
  expectWrite = false,
  runAction,
  restartAndRead,
  l0Checks = {},
}) {
  const beforeDb = snapshotSqlite(dbPath);
  const actionOut = (await runAction?.()) || {};
  const afterActionDb = snapshotSqlite(dbPath);
  const restartOut = (await restartAndRead?.()) || {};
  const afterRestartDb = snapshotSqlite(dbPath);

  const actionDiff = diffSqlite(beforeDb, afterActionDb, { nonce });
  const restartDiff = diffSqlite(beforeDb, afterRestartDb, { nonce });
  const lostAfterRestart = diffSqlite(afterActionDb, afterRestartDb).deleted > 0;
  const networkEvents = recorder ? recorder.snapshot() : (actionOut.networkEvents || []);
  const writeErrors = findUnresolvedWriteErrors(networkEvents).length > 0;
  const persistenceOk = !lostAfterRestart && !writeErrors && (!expectWrite || restartDiff.inserted > 0);
  const nonceVerified = !nonce || Boolean(restartDiff.nonce_in_added_rows);

  const beforeHash = actionOut.beforeScreenshot ? frameDigest(actionOut.beforeScreenshot) : "";
  const afterHash = restartOut.screenshot ? frameDigest(restartOut.screenshot) : (actionOut.afterScreenshot ? frameDigest(actionOut.afterScreenshot) : "");

  return {
    bundle: buildEvidenceBundle({
      l0Checks: { ...l0Checks, no_restart_data_loss: !lostAfterRestart },
      persistenceOk,
      nonceRequired: Boolean(nonce),
      nonceVerified,
      beforeHash,
      afterHash,
      dbDiff: restartDiff,
      networkEvents,
      uiText: restartOut.uiText || actionOut.uiText || "",
      preRestartUiText: actionOut.uiText || "",
      uiNodes: restartOut.uiNodes || [],
      smsInbox: restartOut.smsInbox || [],
    }),
    meta: {
      action_inserted: actionDiff.inserted,
      restart_inserted: restartDiff.inserted,
      lost_after_restart: lostAfterRestart,
      write_errors: writeErrors,
      before_png: actionOut.beforeScreenshot || null,
      after_png: restartOut.screenshot || null,
    },
  };
}

export function findChromiumBin() {
  for (const c of [
    process.env.MOBILE_SANDBOX_CHROMIUM_BIN,
    "/home/tiger/.local/bin/chromium",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
  ].filter(Boolean)) {
    try { if (fs.existsSync(c)) return c; } catch {}
  }
  return null;
}

class MinimalCdp {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.seq = 0;
    this.pending = new Map();
  }
  async connect() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
      }
    });
  }
  send(method, params = {}, timeoutMs = 8000) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() { try { this.ws?.close(); } catch {} }
}

/**
 * Starts a short-lived headless Chrome for Testing session to render real HTML pages,
 * click controls, reload pages, and return real DOM text + PNG screenshots.
 */
export async function withHeadlessChrome(fn, { chromiumBin = findChromiumBin() } = {}) {
  if (!chromiumBin) throw new Error("headless chromium binary not found");
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-chrome-"));
  const proc = spawn(chromiumBin, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
    "--noerrdialogs", "--no-first-run", "--ozone-platform=headless", "--use-angle=swiftshader-webgl",
    "--remote-debugging-port=0", `--user-data-dir=${profileDir}`,
    "--window-size=430,900", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  proc.stderr.on("data", (d) => { stderr += String(d); });
  const deadline = Date.now() + 10_000;
  let wsUrl = "";
  while (Date.now() < deadline && !wsUrl) {
    const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
    if (m) wsUrl = m[1];
    else await new Promise((r) => setTimeout(r, 80));
  }
  if (!wsUrl) {
    proc.kill("SIGKILL");
    fs.rmSync(profileDir, { recursive: true, force: true });
    throw new Error(`Chromium failed to expose DevTools WS: ${stderr.slice(0, 200)}`);
  }
  const port = new URL(wsUrl).port;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const pageTarget = targets.find((t) => t.type === "page") || targets[0];
  const cdp = new MinimalCdp(pageTarget.webSocketDebuggerUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  try {
    return await fn(cdp);
  } finally {
    cdp.close();
    proc.kill("SIGTERM");
    await new Promise((r) => {
      const t = setTimeout(() => { try { proc.kill("SIGKILL"); } catch {} r(); }, 2000);
      proc.once("exit", () => { clearTimeout(t); r(); });
    });
    try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 }); } catch {}
  }
}
