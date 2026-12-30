// Real Side-Effect Evidence Collector (zero-dep Node 22 ESM).
// Uses built-in `node:sqlite` for deterministic table row diffs, HTTP write-status recording,
// optional headless Chrome CDP DOM+screenshot capture, and reload/restart persistence checks.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { findAdbBin, runAdb } from "./grpc_client.mjs";
import {
  captureBatchedAndroidState,
  detectCrashesInLog,
  listNotifications,
  parseResumedActivity,
  queryContentProvider,
  readSmsInbox,
  statRemoteFile,
} from "./driver_android.mjs";
import { resolveHierarchyDumper } from "./fast_hierarchy.mjs";
import {
  dumpAndroidHierarchy,
  extractAllUiText,
  frameDigest,
  parseUiHierarchy,
} from "./hybrid_perception.mjs";
import { buildEvidenceBundle, findUnresolvedWriteErrors } from "./verifier.mjs";

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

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
        return { hash: frameDigest(json), row: sorted, json };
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
      req_body_sha256: body ? frameDigest(String(body)) : "",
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

const SETTINGS_NS_RE = /^(system|secure|global)$/;
const SETTINGS_KEY_RE = /^[A-Za-z0-9._-]{1,80}$/;

function smsSignature(m) {
  return `${String(m?.address || "")}\0${String(m?.body || "")}\0${Number(m?.date_ms || 0)}`;
}

function matchActivity(resumedActivity, target) {
  const t = String(target || "").trim();
  return Boolean(t && resumedActivity && (resumedActivity === t || resumedActivity.endsWith(t)));
}

function matchNotification(notifications, spec) {
  const target = String(spec?.contains ?? spec?.value ?? "");
  const pkg = String(spec?.package || "").trim();
  return Boolean(target && (notifications || []).some((n) => (!pkg || n.package === pkg) && `${n.title}\n${n.text}`.includes(target)));
}

function matchFileSpec(fileStats, spec) {
  const st = fileStats?.get(String(spec?.path || "").trim());
  if (!st || st.ok === false) return false;
  const wantExists = spec.exists !== false;
  return st.exists === wantExists
    && (!spec.sha256 || st.sha256 === String(spec.sha256))
    && (!spec.contains || String(st.text || "").includes(String(spec.contains)));
}

function matchSetting(settings, ns, key, expected) {
  const sk = `${String(ns || "")}:${String(key || "")}`;
  return Boolean(Object.hasOwn(settings, sk) && settings[sk] === String(expected ?? ""));
}

export function evaluateSubgoals(subgoals = [], ctx = {}) {
  const results = [];
  for (const sg of subgoals || []) {
    const id = String(sg?.id || "").trim();
    if (!id) continue;
    const weight = Number.isFinite(Number(sg.weight)) ? Number(sg.weight) : 1;
    const kind = String(sg.kind || "").trim().toLowerCase();
    let ok = false;
    if (kind === "package") ok = Boolean(ctx.resumedPackage && ctx.resumedPackage === String(sg.value || "").trim());
    else if (kind === "activity") ok = matchActivity(ctx.resumedActivity, sg.value);
    else if (kind === "timezone") ok = Boolean(ctx.timezone && ctx.timezone === String(sg.value || "").trim());
    else if (kind === "clipboard") {
      const target = String(sg.contains ?? sg.value ?? "");
      ok = Boolean(target && String(ctx.clipboardText || "").includes(target));
    } else if (kind === "ui_text") {
      const target = String(sg.contains ?? sg.value ?? "");
      ok = Boolean(target && String(ctx.combinedUiText || "").includes(target));
    } else if (kind === "notification") ok = matchNotification(ctx.notifications, sg);
    else if (kind === "setting") ok = matchSetting(ctx.settings || {}, sg.namespace, sg.key, sg.expected ?? sg.value);
    else if (kind === "file") ok = matchFileSpec(ctx.fileStats, sg);
    else if (kind === "sms") {
      const target = String(sg.contains ?? sg.value ?? "");
      ok = Boolean(target && (ctx.candidateSms || []).some((m) => String(m.body || "").includes(target)));
    }
    results.push({ id, kind, weight, ok });
  }
  return results;
}

/**
 * Captures real independent Android device side-effect evidence (gRPC screenshot frame digest,
 * batched dumpsys/props/settings/logcat, clipboard, UI hierarchy, notifications, files,
 * ContentProvider queries, and SMS inbox OTPs) and packages it into a fail-closed EvidenceBundle.
 */
export async function captureAndroidEvidence({
  grpc = null,
  adbBin = findAdbBin(),
  serial = "",
  execAdb = runAdb,
  adbShell = null,
  uiDaemon = null,
  dumpHierarchy = dumpAndroidHierarchy,
  nonce = "",
  expectedPackage = "",
  expectedActivity = "",
  expectedTimezone = "",
  expectedSender = "",
  expectedClipboard = "",
  expectedUiText = [],
  forbiddenUiText = [],
  expectedNotifications = [],
  fileChecks = [],
  contentQueries = [],
  requireNoCrash = false,
  requireNoAnr = false,
  subgoals = [],
  checkSms = false,
  smsLimit = 5,
  minSmsDateMs = 0,
  beforeSms = null,
  beforeSmsFailed = false,
  settingsKeys = [],
  beforePng = null,
  afterPng = null,
  l0Checks = {},
  uiText = "",
  uiXml = "",
  uiXmlFromFallback = false,
  uiNodes = [],
  dbDiff = null,
  networkEvents = [],
  deadlineMs = 0,
} = {}) {
  const cleanDeadline = Number.isFinite(Number(deadlineMs)) && Number(deadlineMs) > 0 ? Number(deadlineMs) : 0;
  const boundedTimeout = (baseMs) => {
    if (!cleanDeadline) return baseMs;
    const rem = cleanDeadline - Date.now();
    return rem <= 0 ? 0 : Math.max(1000, Math.min(baseMs, rem));
  };
  const safeAdb = async (args, timeoutMs = 8000) => {
    const t = boundedTimeout(timeoutMs);
    if (t <= 0) return { ok: false, stdout: "" };
    try {
      return { ok: true, stdout: (await execAdb(args, { adbBin, serial, timeoutMs: t })).stdout || "" };
    } catch {
      return { ok: false, stdout: "" };
    }
  };

  const validSettingEntries = [];
  for (const entry of settingsKeys || []) {
    const ns = String(entry?.namespace || "").trim();
    const key = String(entry?.key || "").trim();
    if (!SETTINGS_NS_RE.test(ns) || !SETTINGS_KEY_RE.test(key)) continue;
    validSettingEntries.push({ ns, key, expected: entry.expected });
  }
  const needCrashScan = Boolean(requireNoCrash || requireNoAnr);
  const expUiList = Array.isArray(expectedUiText) ? expectedUiText.map(String).filter(Boolean) : (expectedUiText ? [String(expectedUiText)] : []);
  const forbUiList = Array.isArray(forbiddenUiText) ? forbiddenUiText.map(String).filter(Boolean) : (forbiddenUiText ? [String(forbiddenUiText)] : []);
  const needUiTree = expUiList.length > 0 || forbUiList.length > 0 || subgoals.some((s) => s?.kind === "ui_text");
  const needClipboard = Boolean(expectedClipboard) || subgoals.some((s) => s?.kind === "clipboard");
  const expNotifs = Array.isArray(expectedNotifications) ? expectedNotifications : [];
  const needNotifications = expNotifs.length > 0 || subgoals.some((s) => s?.kind === "notification");
  const fChecks = Array.isArray(fileChecks) ? fileChecks : [];
  const subgoalFiles = subgoals.filter((s) => s?.kind === "file" && s.path).map((s) => ({ path: s.path, sha256: s.sha256, contains: s.contains }));
  const mergedFileSpecs = new Map();
  for (const fc of [...fChecks, ...subgoalFiles]) {
    const p = String(fc?.path || "").trim();
    if (!p) continue;
    const prev = mergedFileSpecs.get(p) || { path: p, needSha: false, needText: false };
    prev.needSha = prev.needSha || Boolean(fc.sha256);
    prev.needText = prev.needText || Boolean(fc.contains);
    mergedFileSpecs.set(p, prev);
  }
  const cQueries = Array.isArray(contentQueries) ? contentQueries : [];

  let resolvedUiNodes = Array.isArray(uiNodes) ? uiNodes : [];
  let combinedUiText = `${uiText || ""}\n${resolvedUiNodes.map((n) => `${n.text || ""} ${n.desc || ""}`).join("\n")}`.trim();
  let uiCaptured = Boolean(resolvedUiNodes.length > 0 || String(uiText || "").trim().length > 0);
  let uiTextComplete = Boolean(String(uiText || "").trim().length > 0);
  let uiCaptureError = "";
  const applyXml = (xml, { replaceNodes = false } = {}) => {
    const fullUi = extractAllUiText(xml);
    combinedUiText = fullUi.text;
    uiTextComplete = !fullUi.truncated;
    uiCaptureError = fullUi.truncated ? "ui_hierarchy_truncated" : "";
    if (replaceNodes || !resolvedUiNodes.length) {
      resolvedUiNodes = parseUiHierarchy(xml, {
        maxElements: 120,
        sourceWidth: grpc?.touchWidth || grpc?.width || 0,
        sourceHeight: grpc?.touchHeight || grpc?.height || 0,
      });
    }
    uiCaptured = true;
  };
  if (typeof uiXml === "string" && uiXml.trim()) {
    try {
      applyXml(uiXml);
    } catch (err) {
      uiCaptureError = String(err?.message || err).slice(0, 200);
    }
  }
  const alreadyTriedFallback = Boolean(
    uiXmlFromFallback
    && typeof uiXml === "string"
    && uiXml.trim()
    && !/<hierarchy\b[^>]*\btruncated="true"/i.test(uiXml),
  );
  const priorUiXmlTruncated = Boolean(typeof uiXml === "string" && uiXml.trim() && !uiTextComplete);
  if (needUiTree && alreadyTriedFallback && !uiCaptured && !uiCaptureError) {
    uiCaptureError = "empty_hierarchy_xml";
  }

  // Run all independent probes concurrently via Promise.all.
  const probeFrame = async () => {
    if (afterPng || !grpc?.getScreenshot) return afterPng;
    try { return await grpc.getScreenshot({ width: grpc.width || 540, height: grpc.height || 960, format: 0 }); } catch { return null; }
  };

  const probeDeviceState = async () => {
    let resumedActivity = "", resumedPackage = "", timezone = "", locale = "", tzOk = false, crashScan = null, batchedUsed = false;
    const settings = {}, settingL0 = {};
    if (adbShell || execAdb === runAdb) {
      try {
        const b = await captureBatchedAndroidState({
          adbBin, serial, execAdb, adbShell,
          settingsKeys: validSettingEntries.map(({ ns, key, expected }) => ({ namespace: ns, key, expected })),
          checkCrash: needCrashScan,
          timeoutMs: boundedTimeout(12_000) || 8_000,
        });
        if (b.batched) {
          batchedUsed = true;
          resumedActivity = b.resumed_activity;
          resumedPackage = b.resumed_package;
          timezone = b.timezone;
          tzOk = Boolean(b.timezone);
          locale = b.locale;
          crashScan = b.crash_scan;
          Object.assign(settings, b.settings);
          for (const e of validSettingEntries) {
            if (e.expected !== undefined) settingL0[`setting_${e.ns}_${e.key}`] = matchSetting(settings, e.ns, e.key, e.expected);
          }
        }
      } catch { /* fall through to parallel individual calls */ }
    }
    if (!batchedUsed) {
      const [activityRes, tzRes, localeRes, settingResults, logRes] = await Promise.all([
        safeAdb(["shell", "dumpsys", "activity", "activities"], 15_000),
        safeAdb(["shell", "getprop", "persist.sys.timezone"], 8_000),
        safeAdb(["shell", "getprop", "persist.sys.locale"], 8_000),
        Promise.all(validSettingEntries.map((e) => safeAdb(["shell", "settings", "get", e.ns, e.key], 10_000))),
        needCrashScan ? safeAdb(["shell", "logcat", "-d", "-b", "main,system,crash,events", "-v", "time", "-t", "200"], 8_000) : Promise.resolve(null),
      ]);
      resumedActivity = parseResumedActivity(activityRes.stdout);
      if (!resumedActivity && (expectedPackage || expectedActivity)) {
        const topRes = await safeAdb(["shell", "dumpsys", "activity", "top"], 10_000);
        resumedActivity = parseResumedActivity(topRes.stdout);
      }
      resumedPackage = resumedActivity ? resumedActivity.split("/")[0] : "";
      tzOk = tzRes.ok;
      timezone = tzRes.ok ? tzRes.stdout.trim() : "";
      locale = localeRes.ok ? localeRes.stdout.trim() : "";
      for (let i = 0; i < validSettingEntries.length; i += 1) {
        const { ns, key, expected } = validSettingEntries[i];
        const r = settingResults[i];
        if (r.ok) settings[`${ns}:${key}`] = r.stdout.trim();
        if (expected !== undefined) settingL0[`setting_${ns}_${key}`] = Boolean(r.ok && matchSetting(settings, ns, key, expected));
      }
      if (logRes?.ok) crashScan = detectCrashesInLog(logRes.stdout);
    } else if (!resumedActivity && (expectedPackage || expectedActivity)) {
      const topRes = await safeAdb(["shell", "dumpsys", "activity", "top"], 10_000);
      resumedActivity = parseResumedActivity(topRes.stdout);
      resumedPackage = resumedActivity ? resumedActivity.split("/")[0] : "";
    }
    return { resumedActivity, resumedPackage, timezone, locale, tzOk, crashScan, settings, settingL0, batchedUsed };
  };

  const probeShell = execAdb === runAdb ? adbShell : null;
  const probeSms = async () => {
    if (!checkSms && !subgoals.some((s) => s?.kind === "sms")) return [];
    const smsTimeout = boundedTimeout(15_000);
    if (smsTimeout <= 0) return [];
    try { return await readSmsInbox({ limit: smsLimit, adbBin, serial, execAdb, adbShell: probeShell, timeoutMs: smsTimeout }); }
    catch { return []; }
  };

  const probeUiTree = async () => {
    if (!needUiTree || alreadyTriedFallback || (uiCaptured && uiTextComplete)) return;
    const resolved = resolveHierarchyDumper({
      daemon: uiDaemon, adbBin, serial, execAdb, dumpHierarchy, canOwnDaemon: true,
    });
    try {
      const dump = await resolved.dump({ adbBin, serial, execAdb, requireComplete: true, skipDaemon: priorUiXmlTruncated });
      const xml = typeof dump === "string" ? dump : (dump?.xml || "");
      if (xml) applyXml(xml, { replaceNodes: true });
      else if (!uiCaptureError) uiCaptureError = "empty_hierarchy_xml";
    } catch (err) {
      if (!uiCaptureError) uiCaptureError = String(err?.message || err).slice(0, 200);
    } finally {
      await resolved.stop();
    }
  };

  const probeClipboard = async () => {
    if (!needClipboard || !grpc?.getClipboard) return "";
    try { return String(await grpc.getClipboard() || ""); } catch { return ""; }
  };

  const probeNotifications = async () => {
    if (!needNotifications) return [];
    try { return (await listNotifications({ limit: 30, adbBin, serial, execAdb, adbShell: probeShell })).notifications; } catch { return []; }
  };

  const probeFiles = async () => {
    const fileStats = new Map();
    if (!mergedFileSpecs.size) return fileStats;
    await Promise.all([...mergedFileSpecs.values()].map(async (spec) => {
      try {
        fileStats.set(spec.path, await statRemoteFile({
          remotePath: spec.path, sha256: spec.needSha, readTextMaxBytes: spec.needText ? 8192 : 0,
          adbBin, serial, execAdb, adbShell: probeShell,
        }));
      } catch {
        fileStats.set(spec.path, { ok: false, exists: false, size_bytes: 0, sha256: "", text: "" });
      }
    }));
    return fileStats;
  };

  const probeContentQueries = async () => Promise.all(cQueries.map(async (cq) => {
    try {
      const r = await queryContentProvider({
        uri: cq.uri, projection: cq.projection || [], where: cq.where || "", limit: cq.limit || 50,
        adbBin, serial, execAdb, adbShell: probeShell,
      });
      const minRows = Number.isInteger(Number(cq.min_rows)) ? Number(cq.min_rows) : 1;
      const containsOk = !cq.contains || r.raw.includes(String(cq.contains));
      return { uri: cq.uri, ok: r.count >= minRows && containsOk, count: r.count };
    } catch {
      return { uri: cq.uri, ok: false, count: 0 };
    }
  }));

  const [finalPng, devState, smsInbox, , clipboardText, notifications, fileStats, queryResults] = await Promise.all([
    probeFrame(),
    probeDeviceState(),
    probeSms(),
    probeUiTree(),
    probeClipboard(),
    probeNotifications(),
    probeFiles(),
    probeContentQueries(),
  ]);
  const { resumedActivity, resumedPackage, timezone, locale, tzOk, crashScan, settings, settingL0, batchedUsed } = devState;

  let candidateSms = smsInbox;
  if (beforeSmsFailed) {
    candidateSms = [];
  } else if (Array.isArray(beforeSms)) {
    const seen = new Map();
    for (const m of beforeSms) {
      const sig = smsSignature(m);
      seen.set(sig, (seen.get(sig) || 0) + 1);
    }
    candidateSms = [];
    for (const m of smsInbox) {
      const sig = smsSignature(m);
      const count = seen.get(sig) || 0;
      if (count > 0) seen.set(sig, count - 1);
      else candidateSms.push(m);
    }
  }
  const cleanMinDate = Number(minSmsDateMs) || 0;
  if (cleanMinDate > 0) candidateSms = candidateSms.filter((m) => Number(m.date_ms || 0) >= cleanMinDate);
  const cleanSender = String(expectedSender || "").trim();
  if (cleanSender) candidateSms = candidateSms.filter((m) => String(m.address || "").trim() === cleanSender);

  const cleanNonce = String(nonce || "").trim();
  const cleanExpectedPkg = String(expectedPackage || "").trim();
  const cleanExpectedAct = String(expectedActivity || "").trim();
  const cleanExpectedTz = String(expectedTimezone || "").trim();
  const smsNonceFound = Boolean(cleanNonce && candidateSms.some((m) => String(m.body || "").includes(cleanNonce)));
  const dbNonceFound = Boolean(cleanNonce && dbDiff?.nonce_in_added_rows);
  const nonceVerified = !cleanNonce || smsNonceFound || dbNonceFound;

  const computedL0 = { ...l0Checks, ...settingL0 };
  const needSmsFreshness = checkSms || Boolean(cleanNonce) || Boolean(cleanSender) || subgoals.some((s) => s?.kind === "sms");
  if (beforeSmsFailed && needSmsFreshness) computedL0.sms_baseline_available = false;
  if (cleanExpectedPkg) computedL0.expected_package_foreground = Boolean(resumedPackage === cleanExpectedPkg);
  if (cleanExpectedAct) computedL0.expected_activity_foreground = matchActivity(resumedActivity, cleanExpectedAct);
  if (cleanExpectedTz) computedL0.expected_timezone_applied = Boolean(tzOk && timezone === cleanExpectedTz);
  if (expectedClipboard) computedL0.expected_clipboard_match = clipboardText.includes(String(expectedClipboard));
  if (expUiList.length > 0) computedL0.expected_ui_text_present = Boolean(uiCaptured && expUiList.every((t) => combinedUiText.includes(t)));
  if (forbUiList.length > 0) computedL0.forbidden_ui_text_absent = Boolean(uiCaptured && uiTextComplete && forbUiList.every((t) => !combinedUiText.includes(t)));
  if (expNotifs.length > 0) computedL0.expected_notifications_present = expNotifs.every((spec) => matchNotification(notifications, spec));
  if (fChecks.length > 0) computedL0.file_checks_passed = fChecks.every((fc) => matchFileSpec(fileStats, fc));
  if (cQueries.length > 0) computedL0.content_queries_passed = queryResults.every((q) => q.ok);
  if (requireNoCrash) computedL0.no_crash_detected = Boolean(crashScan && !crashScan.crash_detected);
  if (requireNoAnr) computedL0.no_anr_detected = Boolean(crashScan && !crashScan.anr_detected);

  const subgoalResults = subgoals.length
    ? evaluateSubgoals(subgoals, { resumedPackage, resumedActivity, timezone, clipboardText, combinedUiText, notifications, settings, fileStats, candidateSms })
    : [];

  const beforeHash = beforePng?.length ? frameDigest(beforePng) : "";
  const afterHash = finalPng?.length ? frameDigest(finalPng) : "";
  const androidSummary = [
    resumedActivity ? `activity=${resumedActivity}` : "",
    timezone ? `timezone=${timezone}` : "",
    locale ? `locale=${locale}` : "",
    ...Object.entries(settings).map(([k, v]) => `setting:${k}=${v}`),
  ].filter(Boolean).join("\n");

  const resolvedUiText = combinedUiText || uiText || androidSummary;
  const bundle = buildEvidenceBundle({
    l0Checks: computedL0,
    persistenceOk: nonceVerified && Object.values(computedL0).every(Boolean),
    nonceRequired: Boolean(cleanNonce),
    nonceVerified,
    beforeHash,
    afterHash,
    dbDiff,
    networkEvents,
    uiNodes: resolvedUiNodes,
    uiText: resolvedUiText,
    preRestartUiText: resolvedUiText,
    smsInbox: candidateSms,
  });

  return {
    bundle,
    meta: {
      resumed_activity: resumedActivity,
      resumed_package: resumedPackage,
      timezone,
      locale,
      settings,
      sms_count: candidateSms.length,
      sms_nonce_found: smsNonceFound,
      clipboard_len: clipboardText.length,
      notifications_count: notifications.length,
      crash_scan: crashScan,
      content_queries: queryResults,
      subgoal_results: subgoalResults,
      batched_state: batchedUsed,
      frame_changed: bundle.frame_changed,
      ui_capture_ok: uiCaptured,
      ui_capture_complete: uiTextComplete,
      ui_capture_error: uiCaptureError,
    },
  };
}

export function findChromiumBin() {
  for (const c of [
    process.env.MOBILE_SANDBOX_CHROMIUM_BIN,
    path.join(os.homedir(), ".local/bin/chromium"),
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
