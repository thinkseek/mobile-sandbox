// Unified 5-Platform Grounded Side-Effect Verifier (Baseline -> Diff -> Decide)
// wired directly into the Cairn Z3 formal decision kernel (`mobile_sandbox_decide_verification`).
//
// Fixes non-Android verification blind spots:
// - Incremental crash deltas (`delta_crashes`) against per-slot pre-task baseline (fixes macOS
//   historical DiagnosticReports false-fails & Win11 24h EventLog false-fails)
// - Real iOS crash pattern scanning over x86Sim logs (fixes vacuous 0 crash pass)
// - Cross-platform guest `file_checks` (exists, sha256, contains, min_bytes), `process_checks`,
//   and `sqlite_checks` (read-only query verification on Linux/macOS/Android/Windows)

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  MobileSandboxVerifyVerdict,
  mobile_sandbox_decide_verification,
} from "./generated/cairn_verified.ts";
import { shellQuote } from "./driver_x86sim.mjs";

const CRASH_LOG_RE = /(?:\b(?:FATAL EXCEPTION|ANR in|EXC_BAD_ACCESS|EXC_CRASH|SIGABRT|SIGSEGV|SIGBUS|Termination Reason|Fatal error|Assertion failure|Terminating app due to uncaught exception|Application Error|Faulting application|segfault|core dumped|Out of memory|Crash)\b|\.ips\b)/i;
const NO_CRASH_BANNER_RE = /(?:^\s*==\s*no\s+crash\b|\bno\s+crash(?:es)?\s+(?:recorded|found|detected)\b)/i;

export function countLogCrashes(logRes, platform = "") {
  if (!logRes || typeof logRes !== "object") return { ok: false, crashes: 0, anrs: 0 };
  if (logRes.ok === false) return { ok: false, crashes: 0, anrs: 0 };
  const anrs = Number.isFinite(Number(logRes.anrs)) ? Math.max(0, Math.trunc(Number(logRes.anrs))) : 0;
  if (Number.isFinite(Number(logRes.crashes))) {
    return { ok: true, crashes: Math.max(0, Math.trunc(Number(logRes.crashes))), anrs };
  }
  // iOS x86Sim `logs` returns raw `logs` string or `entries` array without a precomputed `crashes` counter.
  const lines = [];
  if (typeof logRes.logs === "string") lines.push(...logRes.logs.split(/\r?\n/));
  if (typeof logRes.output === "string") lines.push(...logRes.output.split(/\r?\n/));
  if (Array.isArray(logRes.entries)) {
    for (const e of logRes.entries) {
      lines.push(typeof e === "string" ? e : JSON.stringify(e || ""));
    }
  }
  let crashes = 0;
  for (const line of lines) {
    if (line && !NO_CRASH_BANNER_RE.test(line) && CRASH_LOG_RE.test(line)) crashes += 1;
  }
  return { ok: true, crashes, anrs, scanned: platform === "ios" ? "ios-log-regex" : "generic-log-regex" };
}

function resolveLogBundleId(platform, payload, baseline = null) {
  const explicit = String(payload?.bundle_id || payload?.bundleId || payload?.package || "").trim();
  if (explicit) return explicit;
  if (platform === "ios") {
    const baseBundle = String(baseline?.foreground?.bundle_id || baseline?.foreground?.app || "").trim();
    if (baseBundle && baseBundle.toLowerCase() !== "com.apple.springboard") {
      return baseBundle;
    }
  }
  return "";
}

export async function captureVerifyBaseline(slot, target, { execSlotAction, captureSlotFrame, payload = {} }) {
  const explicitBundle = resolveLogBundleId(target.platform, payload);
  let logRes;
  let frameRes;
  let fgRes;
  if (target.platform === "ios" && !explicitBundle) {
    [frameRes, fgRes] = await Promise.all([
      captureSlotFrame(slot, { format: "png", fresh: true, settle: false }).catch(() => null),
      execSlotAction(slot, { action: "foreground" }).catch(() => null),
    ]);
    const fgBundle = String(fgRes?.bundle_id || fgRes?.app || "").trim();
    logRes = await execSlotAction(slot, { action: "logs", lines: 50, ...(fgBundle ? { bundle_id: fgBundle } : {}) })
      .catch((e) => ({ ok: false, error: e.message }));
  } else {
    [logRes, frameRes, fgRes] = await Promise.all([
      execSlotAction(slot, { action: "logs", lines: 50, ...(explicitBundle ? { bundle_id: explicitBundle } : {}) })
        .catch((e) => ({ ok: false, error: e.message })),
      captureSlotFrame(slot, { format: "png", fresh: true, settle: false }).catch(() => null),
      execSlotAction(slot, { action: "foreground" }).catch(() => null),
    ]);
  }
  const crashInfo = countLogCrashes(logRes, target.platform);
  return {
    ok: true,
    slot,
    platform: target.platform,
    at_ms: Date.now(),
    crash_count: crashInfo.ok ? crashInfo.crashes : 0,
    anr_count: crashInfo.ok ? crashInfo.anrs : 0,
    log_ok: crashInfo.ok,
    frame_hash: frameRes?.frame_hash || "",
    foreground: fgRes?.ok ? { app: fgRes.app || "", title: fgRes.title || "", bundle_id: fgRes.bundle_id || "" } : null,
  };
}

async function runGuestFileCheck(slot, target, check, { execSlotAction }) {
  const remotePath = String(check?.path || check?.remote_path || "").trim();
  if (!remotePath) return { ok: false, path: "", error: "missing_path" };
  const expectExists = check.exists !== false;
  const pullRes = await execSlotAction(slot, { action: "file_pull", remote_path: remotePath }).catch((e) => ({
    ok: false,
    error: String(e?.message || e),
  }));
  if (!pullRes || pullRes.ok === false) {
    const errTxt = String(pullRes?.error || "");
    const notFound = /not_found|no such file|cannot find/i.test(errTxt);
    if (!expectExists && notFound) return { ok: true, path: remotePath, exists: false };
    return { ok: false, path: remotePath, exists: false, error: errTxt || "file_pull_failed" };
  }
  const buf = Buffer.from(String(pullRes.content_base64 || ""), "base64");
  if (!expectExists) {
    return { ok: false, path: remotePath, exists: true, bytes: buf.length, error: "file_exists_unexpectedly" };
  }
  const sha = crypto.createHash("sha256").update(buf).digest("hex");
  const text = buf.toString("utf8");
  const reasons = [];
  if (check.sha256 && sha.toLowerCase() !== String(check.sha256).trim().toLowerCase()) {
    reasons.push(`sha256_mismatch:${sha.slice(0, 12)}`);
  }
  if (check.contains !== undefined && !text.includes(String(check.contains))) {
    reasons.push("content_missing");
  }
  if (check.min_bytes !== undefined && buf.length < Number(check.min_bytes)) {
    reasons.push(`too_small:${buf.length}`);
  }
  return {
    ok: reasons.length === 0,
    path: remotePath,
    exists: true,
    bytes: buf.length,
    sha256: sha,
    ...(reasons.length ? { reasons } : {}),
  };
}

async function runHostSqliteFallback(slot, dbPath, query, { execSlotAction }) {
  const pullRes = await execSlotAction(slot, { action: "file_pull", remote_path: dbPath }).catch((e) => ({
    ok: false,
    error: String(e?.message || e),
  }));
  if (!pullRes || pullRes.ok === false || typeof pullRes.content_base64 !== "string") {
    return { ok: false, error: String(pullRes?.error || "sqlite_file_pull_failed").slice(0, 200) };
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ms-sqlite-"));
  const localDb = path.join(tmpDir, "target.db");
  try {
    fs.writeFileSync(localDb, Buffer.from(pullRes.content_base64, "base64"));
    // Best-effort fetch WAL/SHM sidecars so uncommitted WAL pages are visible in read-only mode.
    for (const suffix of ["-wal", "-shm"]) {
      const side = await execSlotAction(slot, { action: "file_pull", remote_path: `${dbPath}${suffix}` }).catch(() => null);
      if (side?.ok && typeof side.content_base64 === "string" && side.content_base64.length > 0) {
        fs.writeFileSync(`${localDb}${suffix}`, Buffer.from(side.content_base64, "base64"));
      }
    }
    const db = new DatabaseSync(localDb, { readOnly: true });
    try {
      const allRows = db.prepare(query).all();
      return { ok: true, count: allRows.length, rows: allRows.slice(0, 50) };
    } finally {
      db.close();
    }
  } catch (err) {
    return { ok: false, error: String(err?.message || err).slice(0, 200) };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function runGuestSqliteCheck(slot, target, check, { execSlotAction }) {
  const dbPath = String(check?.db_path || check?.path || "").trim();
  const query = String(check?.query || "").trim();
  if (!dbPath || !query) return { ok: false, db_path: dbPath, error: "missing_db_path_or_query" };
  if (target.platform === "ios") {
    return { ok: false, db_path: dbPath, error: "sqlite_check_unsupported_on_ios" };
  }
  const pyCode = [
    "import sqlite3, json, sys",
    "con = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)",
    "cur = con.execute(sys.argv[2])",
    "rows = cur.fetchall()",
    "print(json.dumps({'ok': True, 'count': len(rows), 'rows': rows[:50]}, default=str))",
  ].join("; ");

  let rows = [];
  let rowCount = 0;

  // Windows golden images rarely bundle Python or sqlite3; prefer fast read-only host pull first.
  if (target.platform === "windows") {
    const pulled = await runHostSqliteFallback(slot, dbPath, query, { execSlotAction });
    if (pulled.ok) {
      rows = pulled.rows;
      rowCount = pulled.count;
    } else {
      const b64Py = Buffer.from(pyCode, "utf8").toString("base64");
      const b64Db = Buffer.from(dbPath, "utf8").toString("base64");
      const b64Sql = Buffer.from(query, "utf8").toString("base64");
      const cmd = `python -c "import base64,sys; code=base64.b64decode('${b64Py}').decode(); sys.argv=['q',base64.b64decode('${b64Db}').decode(),base64.b64decode('${b64Sql}').decode()]; exec(code)"`;
      const r = await execSlotAction(slot, { action: "exec", command: cmd }).catch((e) => ({ ok: false, error: e.message }));
      if (!r || r.ok === false) {
        return { ok: false, db_path: dbPath, error: pulled.error || String(r?.stderr || r?.error || "sqlite_exec_failed").slice(0, 200) };
      }
      const stdout = String(r.stdout || "").trim();
      try {
        const parsed = JSON.parse(stdout);
        rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.rows) ? parsed.rows : []);
        rowCount = Array.isArray(parsed) ? parsed.length : Number(parsed?.count ?? rows.length);
      } catch {
        const lines = stdout ? stdout.split(/\r?\n/).filter(Boolean) : [];
        rows = lines;
        rowCount = lines.length;
      }
    }
  } else {
    let cmd;
    if (target.platform === "macos") {
      // Retail macOS bundles native /usr/bin/sqlite3 (no Xcode CLT python3 stub dialog).
      cmd = `[ -f ${shellQuote(dbPath)} ] && /usr/bin/sqlite3 -readonly -json ${shellQuote(dbPath)} ${shellQuote(query)}`;
    } else if (target.platform === "android") {
      cmd = `[ -f ${shellQuote(dbPath)} ] && sqlite3 -readonly ${shellQuote(dbPath)} ${shellQuote(query)}`;
    } else {
      cmd = `python3 -c ${shellQuote(pyCode)} ${shellQuote(dbPath)} ${shellQuote(query)}`;
    }
    const r = await execSlotAction(slot, { action: "exec", command: cmd }).catch((e) => ({ ok: false, error: e.message }));
    if (!r || r.ok === false) {
      const errMsg = String(r?.stderr || r?.error || "");
      const missingTool = /not found|not recognized|No developer tools|xcode-select/i.test(errMsg);
      if (missingTool) {
        const pulled = await runHostSqliteFallback(slot, dbPath, query, { execSlotAction });
        if (pulled.ok) {
          rows = pulled.rows;
          rowCount = pulled.count;
        } else {
          return { ok: false, db_path: dbPath, error: (pulled.error || errMsg || "sqlite_exec_failed").slice(0, 200) };
        }
      } else {
        return { ok: false, db_path: dbPath, error: String(r?.stderr || r?.error || "sqlite_exec_failed").slice(0, 200) };
      }
    } else {
      const stdout = String(r.stdout || "").trim();
      try {
        const parsed = JSON.parse(stdout);
        rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.rows) ? parsed.rows : []);
        rowCount = Array.isArray(parsed) ? parsed.length : Number(parsed?.count ?? rows.length);
      } catch {
        const lines = stdout ? stdout.split(/\r?\n/).filter(Boolean) : [];
        rows = lines;
        rowCount = lines.length;
      }
    }
  }
  const serialized = JSON.stringify(rows);
  const reasons = [];
  if (check.min_rows !== undefined && rowCount < Number(check.min_rows)) reasons.push(`row_count:${rowCount}<${check.min_rows}`);
  if (check.expected_contains && !serialized.includes(String(check.expected_contains))) reasons.push("expected_contains_missing");
  if (check.nonce && !serialized.includes(String(check.nonce))) reasons.push("nonce_missing");
  return {
    ok: reasons.length === 0,
    db_path: dbPath,
    row_count: rowCount,
    ...(reasons.length ? { reasons } : {}),
  };
}

export async function verifySlotWithCairn(slot, target, payload = {}, { execSlotAction, captureSlotFrame, baseline = null } = {}) {
  const expFg = String(payload.expected_foreground || "").trim();
  const expUi = Array.isArray(payload.expected_ui_text) ? payload.expected_ui_text.map(String).filter(Boolean) : [];
  const forbUi = Array.isArray(payload.forbidden_ui_text) ? payload.forbidden_ui_text.map(String).filter(Boolean) : [];
  const expClip = payload.expected_clipboard !== undefined ? String(payload.expected_clipboard) : null;
  const reqNoCrash = payload.require_no_crash !== false;
  const beforeHash = String(payload.before_frame_hash || baseline?.frame_hash || "").trim();
  const requirePixelChanged = Boolean(payload.before_frame_hash || payload.require_pixel_changed);
  const fileChecks = Array.isArray(payload.file_checks) ? payload.file_checks : [];
  const sqliteChecks = Array.isArray(payload.sqlite_checks) ? payload.sqlite_checks : [];
  const procChecks = Array.isArray(payload.process_checks) ? payload.process_checks : [];

  const logBundleId = resolveLogBundleId(target.platform, payload, baseline);
  const [fgRes, snapRes, clipRes, logRes, frameRes, procRes, fileResults, sqliteResults] = await Promise.all([
    expFg ? execSlotAction(slot, { action: "foreground" }).catch((e) => ({ ok: false, error: e.message })) : Promise.resolve(null),
    (expUi.length || forbUi.length) ? execSlotAction(slot, { action: "snapshot", max: 120 }).catch((e) => ({ ok: false, error: e.message })) : Promise.resolve(null),
    expClip !== null ? execSlotAction(slot, { action: "clipboard", subaction: "get" }).catch((e) => ({ ok: false, error: e.message })) : Promise.resolve(null),
    reqNoCrash ? execSlotAction(slot, { action: "logs", lines: 50, ...(logBundleId ? { bundle_id: logBundleId } : {}) }).catch((e) => ({ ok: false, error: e.message })) : Promise.resolve(null),
    requirePixelChanged ? captureSlotFrame(slot, { format: "png", fresh: true, settle: false }).catch((e) => ({ error: e.message })) : Promise.resolve(null),
    procChecks.length ? execSlotAction(slot, { action: "processes" }).catch((e) => ({ ok: false, error: e.message })) : Promise.resolve(null),
    fileChecks.length ? Promise.all(fileChecks.map((fc) => runGuestFileCheck(slot, target, fc, { execSlotAction }))) : Promise.resolve([]),
    sqliteChecks.length ? Promise.all(sqliteChecks.map((sc) => runGuestSqliteCheck(slot, target, sc, { execSlotAction }))) : Promise.resolve([]),
  ]);

  const checks = {};
  const failed = [];
  const mark = (k, passed, detail = {}) => {
    checks[k] = { ok: Boolean(passed), ...detail };
    if (!passed) failed.push(k);
  };

  if (expFg) {
    const fgHay = [fgRes?.app, fgRes?.title, fgRes?.bundle_id, fgRes?.package, fgRes?.activity, fgRes?.process, fgRes?.wm_class, fgRes?.header]
      .filter(Boolean).join(" ").toLowerCase();
    mark("expected_foreground", Boolean(fgRes?.ok && fgHay.includes(expFg.toLowerCase())), { expected: expFg, actual: fgHay.slice(0, 160) });
  }
  if (expUi.length || forbUi.length) {
    const uiHay = [
      String(snapRes?.snapshot || ""),
      ...(snapRes?.elements || []).map((e) => `${e.name || ""} ${e.text || ""} ${e.desc || ""} ${e.value || ""}`),
    ].join("\n").toLowerCase();
    if (expUi.length) {
      const missing = expUi.filter((t) => !uiHay.includes(t.toLowerCase()));
      mark("expected_ui_text", Boolean(snapRes?.ok && missing.length === 0), { expected: expUi, missing });
    }
    if (forbUi.length) {
      const present = forbUi.filter((t) => uiHay.includes(t.toLowerCase()));
      mark("forbidden_ui_text_absent", Boolean(snapRes?.ok && present.length === 0), { forbidden: forbUi, present });
    }
  }
  if (expClip !== null) {
    const actualClip = String(clipRes?.text ?? "");
    mark("expected_clipboard", Boolean(clipRes?.ok && actualClip.includes(expClip)), { expected: expClip, actual: actualClip.slice(0, 160) });
  }
  let deltaCrashes = 0;
  let deltaAnrs = 0;
  if (reqNoCrash) {
    const cur = countLogCrashes(logRes, target.platform);
    const baseCrashes = baseline && Number.isFinite(Number(baseline.crash_count)) ? Number(baseline.crash_count) : 0;
    const baseAnrs = baseline && Number.isFinite(Number(baseline.anr_count)) ? Number(baseline.anr_count) : 0;
    deltaCrashes = baseline ? Math.max(0, cur.crashes - baseCrashes) : cur.crashes;
    deltaAnrs = baseline ? Math.max(0, cur.anrs - baseAnrs) : cur.anrs;
    mark("no_crash", Boolean(cur.ok && deltaCrashes === 0 && deltaAnrs === 0), {
      crashes: cur.crashes,
      delta_crashes: deltaCrashes,
      anrs: cur.anrs,
      delta_anrs: deltaAnrs,
      baseline_used: Boolean(baseline),
    });
  }
  if (requirePixelChanged && beforeHash) {
    const afterHash = frameRes?.frame_hash || "";
    mark("pixel_changed", Boolean(afterHash && afterHash !== beforeHash), { before: beforeHash, after: afterHash });
  }
  if (fileChecks.length) {
    const allFilesOk = fileResults.every((r) => r.ok);
    mark("file_checks", allFilesOk, { results: fileResults });
  }
  if (sqliteChecks.length) {
    const allSqlOk = sqliteResults.every((r) => r.ok);
    mark("sqlite_checks", allSqlOk, { results: sqliteResults });
  }
  if (procChecks.length) {
    const procParts = ["processes", "gui", "top", "windows"]
      .map((k) => procRes?.[k])
      .filter((v) => v !== undefined && v !== null);
    const procHay = JSON.stringify(procParts.length ? procParts : (procRes || [])).toLowerCase();
    const procResults = procChecks.map((pc) => {
      const pname = String(pc?.name || "").trim();
      const wantRunning = pc?.running !== false;
      const found = Boolean(pname && procRes?.ok !== false && procHay.includes(pname.toLowerCase()));
      return { name: pname, expected_running: wantRunning, running: found, ok: Boolean(procRes?.ok !== false && found === wantRunning) };
    });
    mark("process_checks", procResults.every((r) => r.ok), { results: procResults });
  }

  const l0Ok = failed.length === 0;
  // Route final verdict and score through the Cairn Z3 formal verification decision kernel.
  const totalChecks = Object.keys(checks).length;
  const cairnDecision = mobile_sandbox_decide_verification({
    honeypot_tripped: false,
    l0_ok: l0Ok,
    persistence_ok: l0Ok,
    evidence_grounded: true,
    pitfall_hit: !l0Ok && (deltaCrashes > 0 || deltaAnrs > 0),
    essential_missing: failed.length,
    important_hits: totalChecks - failed.length,
    important_total: totalChecks,
    optional_hits: 0,
    optional_total: 0,
    bonus_pct: 100,
    judge_confident: true,
    rollouts_agree: true,
  });
  const verdict = cairnDecision.verdict === MobileSandboxVerifyVerdict.Pass ? "pass" : "fail";

  return {
    ok: true,
    verdict,
    score: cairnDecision.score,
    l0_ok: l0Ok,
    cairn_verified: true,
    baseline_used: Boolean(baseline),
    delta_crashes: deltaCrashes,
    platform: target.platform,
    slot,
    checks,
    failed_checks: failed,
  };
}
