#!/usr/bin/env node
// Live 5-Platform Full Action & Observation Signal Matrix Audit.
// Exercises EVERY action and EVERY observation signal across Android 16.1, iOS 27.2,
// macOS 27.3.1, Windows 11 24H2, and Linux x86_64 with real ground-truth assertions
// (real pixel diffs, structured UI trees, foreground state, end-to-end Unicode typing +
// hotkey + clipboard roundtrip, app launch + clean teardown, crash/error logs, processes).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createVmFleetManager } from "../src/vm_fleet.mjs";
import { createSandboxGateway } from "../src/gateway.mjs";
import { handleMcpRequest } from "../src/mcp_server.mjs";
import { decodeBinaryRlPayload } from "../src/rl_env.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha16 = (buf) => crypto.createHash("sha256").update(buf || Buffer.alloc(0)).digest("hex").slice(0, 16);
const AUDIT_OWNER = `audit-5platforms-${process.pid}`;

const DEFAULT_SLOTS = {
  android: process.env.AUDIT_ANDROID_SLOT || "",
  ios: process.env.AUDIT_IOS_SLOT || "",
  macos: process.env.AUDIT_MACOS_SLOT || "",
  windows: process.env.AUDIT_WINDOWS_SLOT || "",
  linux: process.env.AUDIT_LINUX_SLOT || "",
};

async function pickAuditSlots(fleet) {
  const st = await fleet.getFleetStatus({ fresh: true });
  const pick = (explicit, candidates) => {
    if (explicit) return explicit;
    for (const c of candidates) {
      const row = (st.slots || []).find((s) => s.slot === c);
      if (row && !row.lease && ["active", "running", "running*", "ready"].includes(row.state)) return c;
    }
    return candidates[0];
  };
  return {
    android: pick(DEFAULT_SLOTS.android, ["android-a3", "android-a4", "android-a2", "android-a1"]),
    ios: pick(DEFAULT_SLOTS.ios, ["ios-1", "ios-2", "ios-3", "ios-4"]),
    macos: pick(DEFAULT_SLOTS.macos, ["macos-1", "macos-2"]),
    windows: pick(DEFAULT_SLOTS.windows, ["win11-21", "win11-22"]),
    linux: pick(DEFAULT_SLOTS.linux, ["linux-11"]),
  };
}

async function timed(fn) {
  const t0 = Date.now();
  try {
    const data = await fn();
    return { ok: true, ms: Date.now() - t0, data };
  } catch (err) {
    return { ok: false, ms: Date.now() - t0, error: String(err?.message || err) };
  }
}

async function frameHash(fleet, slot) {
  const f = await fleet.captureSlotFrame(slot, { fresh: true, format: "png" });
  return { hash: sha16(f.buffer), bytes: f.buffer.length, transport: f.transport, width: f.width || 0, height: f.height || 0 };
}

async function auditAndroid(fleet, slot) {
  const checks = {};
  const record = (k, status, detail = {}) => { checks[k] = { status, ...detail }; };

  // Clean start at Home and reset Settings (+ Search overlay) to root page for deterministic scrollability
  await fleet.execSlotAction(slot, { action: "baseline" }).catch(() => {});
  await fleet.execSlotAction(slot, { action: "exec", command: "am force-stop com.android.settings; am force-stop com.google.android.settings.intelligence" }).catch(() => {});
  await fleet.execSlotAction(slot, { action: "button", name: "home" });
  await sleep(500);

  // 1. Screenshot (PNG + RGB888)
  const fPng = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "png" }));
  const fRgb = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "rgb888" }));
  record("screenshot", fPng.ok && fRgb.ok && fPng.data.buffer.length > 5000 && fRgb.data.buffer.length > 100000 ? "PASS" : "FAIL", {
    ms: fPng.ms, png_bytes: fPng.data?.buffer?.length, rgb_bytes: fRgb.data?.buffer?.length, transport: fPng.data?.transport,
  });

  // 2. Launch Settings + foreground + pixel diff
  const beforeLaunch = await frameHash(fleet, slot);
  const launch = await timed(() => fleet.execSlotAction(slot, { action: "launch", package: "com.android.settings" }));
  await sleep(900);
  const afterLaunch = await frameHash(fleet, slot);
  const fg = await timed(() => fleet.execSlotAction(slot, { action: "foreground" }));
  record("launch_and_foreground", launch.ok && fg.ok && fg.data?.package === "com.android.settings" && beforeLaunch.hash !== afterLaunch.hash ? "PASS" : "FAIL", {
    ms: launch.ms, pixel_changed: beforeLaunch.hash !== afterLaunch.hash, foreground: fg.data?.package, activity: fg.data?.activity,
  });

  // 3. UI Tree snapshot (warm MsUiDaemon check: 1st warms daemon, 2nd measures warm ms-ui-daemon latency!)
  await fleet.execSlotAction(slot, { action: "snapshot", max: 60 });
  const snap = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", max: 60 }));
  record("snapshot_ui_tree", snap.ok && snap.data?.count > 5 ? "PASS" : "FAIL", {
    ms: snap.ms, transport: snap.data?.transport, count: snap.data?.count || 0,
    sample: (snap.data?.elements || []).slice(0, 4).map((e) => e.text || e.desc || e.role),
  });

  // 3b. Cross-platform semantic target tap (`@eN` or label)
  const semEl = (snap.data?.elements || []).find((e) => (e.text || e.desc) && e.bounds) || (snap.data?.elements || [])[0];
  const semTarget = semEl?.text || semEl?.desc || (semEl?.id !== undefined ? `@e${semEl.id}` : "@e1");
  const semTap = await timed(() => fleet.execSlotAction(slot, { action: "tap", target: semTarget }));
  await sleep(300);
  record("semantic_target_tap", semTap.ok && semTap.data?.ok && Number.isFinite(semTap.data?.matched?.cx) ? "PASS" : "FAIL", {
    ms: semTap.ms, target: semTarget, matched: semTap.data?.matched,
  });

  // 4. Swipe / scroll + pixel diff
  const beforeSwipe = await frameHash(fleet, slot);
  const sw = await timed(() => fleet.execSlotAction(slot, { action: "swipe", direction: "up" }));
  await sleep(450);
  const afterSwipe = await frameHash(fleet, slot);
  record("swipe_scroll", sw.ok && beforeSwipe.hash !== afterSwipe.hash ? "PASS" : "FAIL", {
    ms: sw.ms, pixel_changed: beforeSwipe.hash !== afterSwipe.hash,
  });

  // 5. Tap / double_click / right_click (longPress) / drag
  const tapR = await timed(() => fleet.execSlotAction(slot, { action: "tap", x: 270, y: 300 }));
  await sleep(300);
  const dblR = await timed(() => fleet.execSlotAction(slot, { action: "double_click", x: 270, y: 300 }));
  const longR = await timed(() => fleet.execSlotAction(slot, { action: "right_click", x: 270, y: 300 }));
  const dragR = await timed(() => fleet.execSlotAction(slot, { action: "drag", x: 270, y: 650, x2: 270, y2: 350, steps: 8 }));
  record("pointer_gestures", tapR.ok && dblR.ok && longR.ok && dragR.ok ? "PASS" : "FAIL", {
    tap_ms: tapR.ms, double_ms: dblR.ms, long_ms: longR.ms, drag_ms: dragR.ms,
  });

  // 6. Clipboard roundtrip (UTF-8 + Chinese)
  const clipVal = `ms-android-验证-${Date.now() % 10000}`;
  const cSet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "set", text: clipVal }));
  const cGet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  record("clipboard_utf8", cSet.ok && cGet.ok && cGet.data?.text === clipVal ? "PASS" : "FAIL", {
    ms: cSet.ms + cGet.ms, matched: cGet.data?.text === clipVal,
  });

  // 7. Type + Key + Button (Home returns from Settings)
  const typeR = await timed(() => fleet.execSlotAction(slot, { action: "type", text: "test" }));
  const keyR = await timed(() => fleet.execSlotAction(slot, { action: "key", key: "GoBack" }));
  const btnR = await timed(() => fleet.execSlotAction(slot, { action: "button", name: "home" }));
  await sleep(600);
  const fgHome = await fleet.execSlotAction(slot, { action: "foreground" });
  record("type_key_button", typeR.ok && keyR.ok && btnR.ok && fgHome.package !== "com.android.settings" ? "PASS" : "FAIL", {
    type_ms: typeR.ms, button_ms: btnR.ms, after_home_pkg: fgHome.package,
  });

  // 8. Location, Logs/Crash, Processes, Apps, Network, Exec
  const [loc, logs, procs, apps, net, ex] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "location", lat: 39.9042, lon: 116.4074 })),
    timed(() => fleet.execSlotAction(slot, { action: "logs", lines: 30 })),
    timed(() => fleet.execSlotAction(slot, { action: "processes" })),
    timed(() => fleet.execSlotAction(slot, { action: "apps", scope: "all" })),
    timed(() => fleet.execSlotAction(slot, { action: "network" })),
    timed(() => fleet.execSlotAction(slot, { action: "exec", command: "getprop ro.build.version.sdk_full" })),
  ]);
  record("location_gps", loc.ok ? "PASS" : "FAIL", { ms: loc.ms });
  record("logs_and_crashes", logs.ok && (logs.data?.count || 0) > 0 ? "PASS" : "FAIL", { ms: logs.ms, count: logs.data?.count, crashes: logs.data?.crashes, anrs: logs.data?.anrs });
  record("processes_and_apps", procs.ok && apps.ok && (procs.data?.count || 0) > 10 && (apps.data?.packages?.length || 0) > 50 ? "PASS" : "FAIL", {
    procs: procs.data?.count, apps: apps.data?.packages?.length,
  });
  record("network_and_exec", net.ok && ex.ok && String(ex.data?.stdout || "").trim().length > 0 ? "PASS" : "FAIL", {
    sdk_full: String(ex.data?.stdout || "").trim(),
  });

  // 9. File transfer roundtrip (push + pull UTF-8/Chinese + cleanup)
  const fpPath = `/data/local/tmp/ms-audit-fp-${process.pid}.txt`;
  const fpText = `android-file-验证-${Date.now()}`;
  const fPush = await timed(() => fleet.execSlotAction(slot, { action: "file_push", remote_path: fpPath, content_base64: Buffer.from(fpText, "utf8").toString("base64") }));
  const fPull = await timed(() => fleet.execSlotAction(slot, { action: "file_pull", remote_path: fpPath }));
  await fleet.execSlotAction(slot, { action: "exec", command: `rm -f ${fpPath}` }).catch(() => {});
  const fpDecoded = fPull.data?.content_base64 ? Buffer.from(fPull.data.content_base64, "base64").toString("utf8") : "";
  record("file_transfer_roundtrip", fPush.ok && fPush.data?.ok && fPull.ok && fPull.data?.ok && fpDecoded === fpText ? "PASS" : "FAIL", {
    ms: fPush.ms + fPull.ms, bytes: fPull.data?.bytes, matched: fpDecoded === fpText,
  });

  // 10. Checkpoint list + unified 5-platform verify
  const [cpList, verR] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "checkpoint", subaction: "list" })),
    timed(() => fleet.execSlotAction(slot, { action: "verify", expected_foreground: "launcher", require_no_crash: true })),
  ]);
  record("checkpoint_and_verify", cpList.ok && verR.ok && verR.data?.verdict === "pass" ? "PASS" : "FAIL", {
    checkpoints: (cpList.data?.checkpoints || []).length, verify_verdict: verR.data?.verdict,
  });

  return { slot, platform: "android", checks };
}

async function auditIos(fleet, slot) {
  const checks = {};
  const record = (k, status, detail = {}) => { checks[k] = { status, ...detail }; };

  // 1. Screenshot (PNG + JPEG)
  const fPng = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "png" }));
  const fJpg = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "jpeg" }));
  record("screenshot", fPng.ok && fJpg.ok && fPng.data.buffer.length > 5000 && fJpg.data.buffer.length > 3000 ? "PASS" : "FAIL", {
    ms: fPng.ms, png_bytes: fPng.data?.buffer?.length, jpg_bytes: fJpg.data?.buffer?.length, transport: fPng.data?.transport,
  });

  // Return to Home first to make launch diff deterministic
  await fleet.execSlotAction(slot, { action: "button", name: "home" });
  await sleep(600);

  // 2. Launch Preferences + foreground + pixel diff
  const beforeLaunch = await frameHash(fleet, slot);
  const launch = await timed(() => fleet.execSlotAction(slot, { action: "launch", bundle_id: "com.apple.Preferences" }));
  await sleep(800);
  const afterLaunch = await frameHash(fleet, slot);
  const fg = await timed(() => fleet.execSlotAction(slot, { action: "foreground" }));
  record("launch_and_foreground", launch.ok && launch.data?.ok && fg.ok && beforeLaunch.hash !== afterLaunch.hash ? "PASS" : "FAIL", {
    ms: launch.ms, pixel_changed: beforeLaunch.hash !== afterLaunch.hash, header: fg.data?.header?.slice(0, 100),
  });

  // 3. AX Tree snapshot + OCR snapshot
  const snap = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", compact: true }));
  const snapOcr = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", ocr: true }));
  const snapText = String(snap.data?.snapshot || "");
  record("snapshot_ui_tree", snap.ok && snapText.length > 80 && snapText.includes("@e") ? "PASS" : "FAIL", {
    ms: snap.ms, chars: snapText.length, ocr_ok: Boolean(snapOcr.ok && snapOcr.data?.snapshot), first_lines: snapText.split("\n").slice(0, 4),
  });

  // 4. Semantic Tap (pick an actionable button ref from structured AX elements, never a static heading) + pixel diff
  const beforeTap = await frameHash(fleet, slot);
  const iosEls = Array.isArray(snap.data?.elements) ? snap.data.elements : [];
  const iosBtn = iosEls.find((e) => e.role === "button" && /^general$/i.test(String(e.name || "")))
    || iosEls.find((e) => e.role === "button" && /^(about|settings|appearance|display|accessibility)$/i.test(String(e.name || "")))
    || iosEls.find((e) => e.role === "button" && e.id === "BackButton")
    || iosEls.find((e) => e.role === "button" && e.name)
    || iosEls.find((e) => e.role === "button");
  const tapTarget = iosBtn?.ref || iosBtn?.name || "@e3";
  const tapR = await timed(() => fleet.execSlotAction(slot, { action: "tap", target: tapTarget }));
  let afterTap = beforeTap;
  for (let attempt = 0; attempt < 4; attempt++) {
    await sleep(450);
    afterTap = await frameHash(fleet, slot);
    if (beforeTap.hash !== afterTap.hash) break;
  }
  record("semantic_tap", tapR.ok && tapR.data?.ok && beforeTap.hash !== afterTap.hash ? "PASS" : "FAIL", {
    ms: tapR.ms, target: tapTarget, label: iosBtn?.name || "", pixel_changed: beforeTap.hash !== afterTap.hash,
  });

  // 5. Swipe + Scroll
  const swR = await timed(() => fleet.execSlotAction(slot, { action: "swipe", direction: "up" }));
  const scR = await timed(() => fleet.execSlotAction(slot, { action: "scroll", direction: "down", amount: 2 }));
  record("swipe_scroll", swR.ok && swR.data?.ok && scR.ok && scR.data?.ok ? "PASS" : "FAIL", {
    swipe_ms: swR.ms, scroll_ms: scR.ms,
  });

  // 6. Clipboard roundtrip (UTF-8 + Chinese)
  const clipVal = `ms-ios-验证-${Date.now() % 10000}`;
  const cSet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "set", text: clipVal }));
  const cGet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  record("clipboard_utf8", cSet.ok && cSet.data?.ok && cGet.ok && cGet.data?.ok && String(cGet.data?.text || "").includes(clipVal) ? "PASS" : "FAIL", {
    ms: cSet.ms + cGet.ms, matched: String(cGet.data?.text || "").includes(clipVal), got: cGet.data?.text,
  });

  // 7. Key + Button (Home) + pixel diff
  const beforeHome = await frameHash(fleet, slot);
  const keyR = await timed(() => fleet.execSlotAction(slot, { action: "key", key: "escape" }));
  const btnR = await timed(() => fleet.execSlotAction(slot, { action: "button", name: "home" }));
  await sleep(700);
  const afterHome = await frameHash(fleet, slot);
  record("key_and_button", keyR.ok && btnR.ok && btnR.data?.ok && beforeHome.hash !== afterHome.hash ? "PASS" : "FAIL", {
    key_ms: keyR.ms, home_ms: btnR.ms, pixel_changed: beforeHome.hash !== afterHome.hash,
  });

  // 8. Location, Logs, Processes, Apps, Network
  const [loc, logs, procs, apps, net] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "location", lat: 39.9042, lon: 116.4074 })),
    timed(() => fleet.execSlotAction(slot, { action: "logs", bundle_id: "com.apple.Preferences", lines: 20 })),
    timed(() => fleet.execSlotAction(slot, { action: "processes" })),
    timed(() => fleet.execSlotAction(slot, { action: "apps" })),
    timed(() => fleet.execSlotAction(slot, { action: "network", lines: 20 })),
  ]);
  record("location_gps", loc.ok && loc.data?.ok ? "PASS" : "FAIL", { ms: loc.ms });
  record("logs", logs.ok && logs.data?.ok ? "PASS" : "FAIL", { ms: logs.ms, count: logs.data?.count });
  record("processes_and_apps", procs.ok && procs.data?.ok && apps.ok && apps.data?.ok && (procs.data?.count || 0) > 10 && (apps.data?.count || 0) > 10 ? "PASS" : "FAIL", {
    procs: procs.data?.count, apps: apps.data?.count,
  });
  record("network_log", net.ok && net.data?.ok ? "PASS" : "FAIL", { ms: net.ms });

  // 9. Checkpoint list + unified verify
  const [cpList, verR] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "checkpoint", subaction: "list" })),
    timed(() => fleet.execSlotAction(slot, { action: "verify", expected_clipboard: clipVal, require_no_crash: false })),
  ]);
  record("checkpoint_and_verify", cpList.ok && cpList.data?.ok && verR.ok && verR.data?.verdict === "pass" ? "PASS" : "FAIL", {
    cp_ms: cpList.ms, verify_verdict: verR.data?.verdict,
  });

  return { slot, platform: "ios", checks };
}

async function auditMacos(fleet, slot) {
  const checks = {};
  const record = (k, status, detail = {}) => { checks[k] = { status, ...detail }; };

  // Dismiss any stray overlay first
  await fleet.execSlotAction(slot, { action: "key", key: "escape" }).catch(() => {});
  await sleep(300);

  // 1. Screenshot (PNG + JPEG)
  const fPng = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "png" }));
  const fJpg = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "jpeg" }));
  record("screenshot", fPng.ok && fJpg.ok && fPng.data.buffer.length > 10000 ? "PASS" : "FAIL", {
    ms: fPng.ms, png_bytes: fPng.data?.buffer?.length, jpg_bytes: fJpg.data?.buffer?.length, transport: fPng.data?.transport,
  });

  // 2. Snapshot (fast scale=3 OCR + cache + native foreground via macOS agent)
  const snap = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", max: 60 }));
  const snapWarm = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", max: 60 }));
  const snapStatus = snap.ok && snap.data?.ok && (snap.data?.count || 0) > 0
    ? (snap.data?.method === "ocr+processes" ? "FALLBACK_PASS" : "PASS")
    : "FAIL";
  record("snapshot_ui_tree", snapStatus, {
    ms: snap.ms, warm_ms: snapWarm.ms, method: snap.data?.method, transport: snap.data?.transport, count: snap.data?.count || 0,
    window_count: snap.data?.window_count || 0,
    foreground_app: snap.data?.foreground?.app || null,
    sample: (snap.data?.elements || []).slice(0, 5).map((e) => `${e.name}@(${e.cx},${e.cy})`),
  });

  // 2b. Cross-platform semantic target click (`@oN` / OCR label) + clean Escape
  const macTarget = (snap.data?.elements || [])[0]?.ref || "@o1";
  const macSemClk = await timed(() => fleet.execSlotAction(slot, { action: "click", target: macTarget }));
  await sleep(250);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" }).catch(() => {});
  record("semantic_target_click", macSemClk.ok && macSemClk.data?.ok && Number.isFinite(macSemClk.data?.matched?.cx) ? "PASS" : "FAIL", {
    ms: macSemClk.ms, target: macTarget, matched: macSemClk.data?.matched,
  });

  // 3. Native Launch Calculator + Foreground + Pixel Diff + Clean Close
  const beforeLaunch = await frameHash(fleet, slot);
  const launch = await timed(() => fleet.execSlotAction(slot, { action: "launch", app: "Calculator" }));
  await sleep(1100);
  const afterLaunch = await frameHash(fleet, slot);
  const fg = await timed(() => fleet.execSlotAction(slot, { action: "foreground" }));
  const procs = await timed(() => fleet.execSlotAction(slot, { action: "processes" }));
  await fleet.execSlotAction(slot, { action: "exec", command: "pkill -x Calculator || true" }).catch(() => {});
  await sleep(400);
  const nativeFgOk = Boolean(fg.ok && fg.data?.ok && /calculator/i.test(`${fg.data?.app || ""} ${fg.data?.bundle_id || ""}`));
  record("launch_and_foreground", launch.ok && launch.data?.ok && nativeFgOk && beforeLaunch.hash !== afterLaunch.hash ? "PASS" : "FAIL", {
    ms: launch.ms, pixel_changed: beforeLaunch.hash !== afterLaunch.hash, app: fg.data?.app, bundle_id: fg.data?.bundle_id, proc_count: procs.data?.count,
  });

  // 4. Pointer click on Apple Menu (20, 12) + pixel diff + Escape close
  const beforeClick = await frameHash(fleet, slot);
  const clk = await timed(() => fleet.execSlotAction(slot, { action: "click", x: 20, y: 12 }));
  await sleep(850);
  const afterClick = await frameHash(fleet, slot);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" });
  await sleep(850);
  const afterEsc = await frameHash(fleet, slot);
  record("pointer_click_and_key", clk.ok && clk.data?.ok && beforeClick.hash !== afterClick.hash && afterClick.hash !== afterEsc.hash ? "PASS" : "FAIL", {
    ms: clk.ms, menu_opened_diff: beforeClick.hash !== afterClick.hash, menu_closed_diff: afterClick.hash !== afterEsc.hash,
  });

  // 5. Hotkey (cmd+space opens Spotlight) + HID typing + Escape close
  const beforeSpot = await frameHash(fleet, slot);
  const hk = await timed(() => fleet.execSlotAction(slot, { action: "hotkey", keys: "cmd+space" }));
  await sleep(750);
  const afterSpot = await frameHash(fleet, slot);
  const typ = await timed(() => fleet.execSlotAction(slot, { action: "type", text: "safari" }));
  await sleep(650);
  const afterType = await frameHash(fleet, slot);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" });
  await sleep(300);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" });
  await sleep(400);
  record("hotkey_and_type", hk.ok && typ.ok && typ.data?.ok && (beforeSpot.hash !== afterSpot.hash || afterSpot.hash !== afterType.hash) ? "PASS" : "FAIL", {
    hotkey_ms: hk.ms, type_ms: typ.ms, method: typ.data?.method, spotlight_diff: beforeSpot.hash !== afterSpot.hash, type_diff: afterSpot.hash !== afterType.hash,
  });

  // 6. Scroll + right_click + drag
  const sc = await timed(() => fleet.execSlotAction(slot, { action: "scroll", x: 640, y: 400, direction: "down", amount: 2 }));
  const rclk = await timed(() => fleet.execSlotAction(slot, { action: "right_click", x: 640, y: 400 }));
  await sleep(250);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" });
  const drag = await timed(() => fleet.execSlotAction(slot, { action: "drag", x: 500, y: 400, x2: 560, y2: 440, steps: 5 }));
  record("scroll_and_pointer_gestures", sc.ok && sc.data?.ok && rclk.ok && drag.ok ? "PASS" : "FAIL", {
    scroll_ms: sc.ms, rclick_ms: rclk.ms, drag_ms: drag.ms,
  });

  // 7. Native Clipboard UTF-8/Chinese roundtrip, Apps, Logs, Exec, Checkpoint, Verify!
  const clipVal = `ms-macos-验证-${Date.now() % 10000}`;
  const cSet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "set", text: clipVal }));
  const cGet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  record("clipboard_utf8", cSet.ok && cGet.ok && cGet.data?.text === clipVal ? "PASS" : "FAIL", {
    ms: cSet.ms + cGet.ms, matched: cGet.data?.text === clipVal, transport: cGet.data?.transport,
  });

  const [apps, logs, ex, cpList, verR] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "apps" })),
    timed(() => fleet.execSlotAction(slot, { action: "logs", lines: 15 })),
    timed(() => fleet.execSlotAction(slot, { action: "exec", command: "sw_vers -productVersion && uname -m" })),
    timed(() => fleet.execSlotAction(slot, { action: "checkpoint", subaction: "list" })),
    timed(() => fleet.execSlotAction(slot, { action: "verify", expected_clipboard: clipVal, require_no_crash: true })),
  ]);
  record("apps_and_logs", apps.ok && apps.data?.ok && (apps.data?.count || 0) > 20 && logs.ok && logs.data?.ok ? "PASS" : "FAIL", {
    apps_count: apps.data?.count, logs_count: logs.data?.count, crashes: logs.data?.crashes,
  });
  record("exec_checkpoint_verify", ex.ok && ex.data?.ok && cpList.ok && cpList.data?.ok && verR.ok && verR.data?.verdict === "pass" ? "PASS" : "FAIL", {
    exec_out: String(ex.data?.stdout || "").trim().replace(/\n/g, " "), verify_verdict: verR.data?.verdict,
  });

  // 8. File transfer roundtrip (push + pull UTF-8/Chinese + cleanup) + secondary macos-2 agent health
  const fpPath = `/tmp/ms-audit-fp-${process.pid}.txt`;
  const fpText = `macos-file-验证-${Date.now()}`;
  const fPush = await timed(() => fleet.execSlotAction(slot, { action: "file_push", remote_path: fpPath, content_base64: Buffer.from(fpText, "utf8").toString("base64") }));
  const fPull = await timed(() => fleet.execSlotAction(slot, { action: "file_pull", remote_path: fpPath }));
  await fleet.execSlotAction(slot, { action: "exec", command: `rm -f ${fpPath}` }).catch(() => {});
  const fpDecoded = fPull.data?.content_base64 ? Buffer.from(fPull.data.content_base64, "base64").toString("utf8") : "";
  record("file_transfer_roundtrip", fPush.ok && fPush.data?.ok && fPull.ok && fPull.data?.ok && fpDecoded === fpText ? "PASS" : "FAIL", {
    ms: fPush.ms + fPull.ms, bytes: fPull.data?.bytes, matched: fpDecoded === fpText,
  });

  const mac2Fg = await timed(() => fleet.execSlotAction("macos-2", { action: "foreground" }));
  record("macos_2_native_agent", mac2Fg.ok && mac2Fg.data?.ok && /macos-agent/.test(String(mac2Fg.data?.transport || "")) ? "PASS" : "FAIL", {
    ms: mac2Fg.ms, app: mac2Fg.data?.app, transport: mac2Fg.data?.transport,
  });

  return { slot, platform: "macos", checks };
}

async function auditWindows(fleet, slot) {
  const checks = {};
  const record = (k, status, detail = {}) => { checks[k] = { status, ...detail }; };

  // Ensure no leftover notepad
  await fleet.execSlotAction(slot, { action: "exec", command: "Stop-Process -Name notepad -Force -ErrorAction SilentlyContinue" }).catch(() => {});
  await sleep(300);

  // 1. Screenshot (PNG via VNC RFB)
  const fPng = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "png" }));
  record("screenshot", fPng.ok && fPng.data.buffer.length > 5000 ? "PASS" : "FAIL", {
    ms: fPng.ms, bytes: fPng.data?.buffer?.length, width: fPng.data?.width, height: fPng.data?.height, transport: fPng.data?.transport,
  });

  // 2. Launch Notepad in Console Session 1 + foreground + pixel diff
  const beforeLaunch = await frameHash(fleet, slot);
  const launch = await timed(() => fleet.execSlotAction(slot, { action: "launch", app: "notepad.exe" }));
  await sleep(1100);
  const afterLaunch = await frameHash(fleet, slot);
  const fg = await timed(() => fleet.execSlotAction(slot, { action: "foreground" }));
  record("launch_and_foreground", launch.ok && launch.data?.ok && fg.ok && /notepad/i.test(String(fg.data?.process || "")) && beforeLaunch.hash !== afterLaunch.hash ? "PASS" : "FAIL", {
    ms: launch.ms, pixel_changed: beforeLaunch.hash !== afterLaunch.hash, process: fg.data?.process, title: fg.data?.title, transport: launch.data?.transport,
  });

  // 3. UIAutomation structured tree snapshot
  const snap = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", max: 60 }));
  record("snapshot_ui_tree", snap.ok && snap.data?.ok && (snap.data?.count || 0) >= 5 ? "PASS" : "FAIL", {
    ms: snap.ms, session: snap.data?.session, count: snap.data?.count, windows: (snap.data?.windows || []).length,
    sample: (snap.data?.elements || []).slice(0, 5).map((e) => `${e.role}:${e.name}`),
  });

  // 3b. Cross-platform semantic target click (UIAutomation label/ref)
  const winEditEl = (snap.data?.elements || []).find((e) => /text editor|document|edit/i.test(`${e.name || ""} ${e.role || ""}`)) || (snap.data?.elements || [])[0];
  const winTarget = winEditEl?.name || winEditEl?.ref || "@e1";
  const winSemClk = await timed(() => fleet.execSlotAction(slot, { action: "click", target: winTarget }));
  await sleep(120);
  record("semantic_target_click", winSemClk.ok && winSemClk.data?.ok && Number.isFinite(winSemClk.data?.matched?.cx) ? "PASS" : "FAIL", {
    ms: winSemClk.ms, target: winTarget, matched: winSemClk.data?.matched,
  });

  // 4. End-to-end Unicode/Chinese Typing -> Ctrl+A -> Ctrl+C -> Read Clipboard!
  const token = `ms-win11-验证-${Date.now() % 10000}`;
  const fgRect = fg.data?.rect || { x: 400, y: 300, w: 600, h: 400 };
  const cx = Math.round(fgRect.x + fgRect.w / 2);
  const cy = Math.round(fgRect.y + fgRect.h / 2);
  const clk = await timed(() => fleet.execSlotAction(slot, { action: "click", x: cx, y: cy }));
  await sleep(150);
  const typ = await timed(() => fleet.execSlotAction(slot, { action: "type", text: token }));
  await sleep(250);
  const hkA = await timed(() => fleet.execSlotAction(slot, { action: "hotkey", keys: "ctrl+a" }));
  await sleep(120);
  const hkC = await timed(() => fleet.execSlotAction(slot, { action: "hotkey", keys: "ctrl+c" }));
  await sleep(180);
  const clipRead = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  const roundtripOk = String(clipRead.data?.text || "").includes(token);
  record("type_hotkey_clipboard_e2e", clk.ok && typ.ok && hkA.ok && hkC.ok && clipRead.ok && roundtripOk ? "PASS" : "FAIL", {
    type_ms: typ.ms, matched: roundtripOk, got: clipRead.data?.text,
  });

  // 5. Clipboard set/get direct
  const clipVal = `ms-win11-clip-直接-${Date.now() % 10000}`;
  const cSet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "set", text: clipVal }));
  const cGet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  record("clipboard_utf8", cSet.ok && cGet.ok && cGet.data?.text === clipVal ? "PASS" : "FAIL", {
    ms: cSet.ms + cGet.ms, matched: cGet.data?.text === clipVal,
  });

  // 6. Scroll, double_click, right_click, drag, key
  const sc = await timed(() => fleet.execSlotAction(slot, { action: "scroll", x: cx, y: cy, direction: "down", amount: 2 }));
  const dbl = await timed(() => fleet.execSlotAction(slot, { action: "double_click", x: cx, y: cy }));
  const rclk = await timed(() => fleet.execSlotAction(slot, { action: "right_click", x: cx, y: cy }));
  await sleep(150);
  const esc = await timed(() => fleet.execSlotAction(slot, { action: "key", key: "escape" }));
  const drag = await timed(() => fleet.execSlotAction(slot, { action: "drag", x: cx - 30, y: cy, x2: cx + 30, y2: cy, steps: 6 }));
  record("pointer_scroll_gestures", sc.ok && dbl.ok && rclk.ok && esc.ok && drag.ok ? "PASS" : "FAIL", {
    scroll_ms: sc.ms, dbl_ms: dbl.ms, drag_ms: drag.ms,
  });

  // 7. Logs (EventLog crashes), Processes, Network, Exec
  const [logs, procs, net, ex] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "logs", lines: 15 })),
    timed(() => fleet.execSlotAction(slot, { action: "processes" })),
    timed(() => fleet.execSlotAction(slot, { action: "network" })),
    timed(() => fleet.execSlotAction(slot, { action: "exec", command: "hostname" })),
  ]);
  record("logs_and_crashes", logs.ok && logs.data?.ok ? "PASS" : "FAIL", { ms: logs.ms, count: logs.data?.count, crashes: logs.data?.crashes });
  record("processes", procs.ok && procs.data?.ok && (procs.data?.top?.length || 0) > 10 ? "PASS" : "FAIL", {
    ms: procs.ms, gui_count: procs.data?.gui_count, top_count: procs.data?.top?.length,
  });
  record("network_and_exec", net.ok && ex.ok && /win11/i.test(String(ex.data?.stdout || "")) ? "PASS" : "FAIL", {
    hostname: String(ex.data?.stdout || "").trim(),
  });

  // 8. File transfer roundtrip (push + pull UTF-8/Chinese + cleanup)
  const fpPath = `C:\\Windows\\Temp\\ms-audit-fp-${process.pid}.txt`;
  const fpText = `win11-file-验证-${Date.now()}`;
  const fPush = await timed(() => fleet.execSlotAction(slot, { action: "file_push", remote_path: fpPath, content_base64: Buffer.from(fpText, "utf8").toString("base64") }));
  const fPull = await timed(() => fleet.execSlotAction(slot, { action: "file_pull", remote_path: fpPath }));
  await fleet.execSlotAction(slot, { action: "exec", command: `Remove-Item -Force -ErrorAction SilentlyContinue '${fpPath}'` }).catch(() => {});
  const fpDecoded = fPull.data?.content_base64 ? Buffer.from(fPull.data.content_base64, "base64").toString("utf8") : "";
  record("file_transfer_roundtrip", fPush.ok && fPush.data?.ok && fPull.ok && fPull.data?.ok && fpDecoded === fpText ? "PASS" : "FAIL", {
    ms: fPush.ms + fPull.ms, bytes: fPull.data?.bytes, matched: fpDecoded === fpText,
  });

  // 9. Checkpoint list + unified 5-platform verify (while Notepad is open!)
  await fleet.execSlotAction(slot, { action: "baseline" }).catch(() => {});
  const [cpList, verR] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "checkpoint", subaction: "list" })),
    timed(() => fleet.execSlotAction(slot, { action: "verify", expected_foreground: "notepad", expected_ui_text: ["Notepad"], expected_clipboard: clipVal, require_no_crash: true })),
  ]);
  record("checkpoint_and_verify", cpList.ok && verR.ok && verR.data?.verdict === "pass" ? "PASS" : "FAIL", {
    transport: fg.data?.transport, verify_verdict: verR.data?.verdict,
  });

  // Clean teardown: close Notepad without save prompt
  await fleet.execSlotAction(slot, { action: "exec", command: "Stop-Process -Name notepad -Force -ErrorAction SilentlyContinue" }).catch(() => {});
  return { slot, platform: "windows", checks };
}

async function auditLinux(fleet, slot) {
  const checks = {};
  const record = (k, status, detail = {}) => { checks[k] = { status, ...detail }; };

  // 1. Screenshot (PNG via VNC RFB)
  const fPng = await timed(() => fleet.captureSlotFrame(slot, { fresh: true, format: "png" }));
  record("screenshot", fPng.ok && fPng.data.buffer.length > 5000 ? "PASS" : "FAIL", {
    ms: fPng.ms, bytes: fPng.data?.buffer?.length, width: fPng.data?.width, height: fPng.data?.height, transport: fPng.data?.transport,
  });

  // 2. Launch xfce4-terminal + foreground + pixel diff
  const beforeLaunch = await frameHash(fleet, slot);
  const launch = await timed(() => fleet.execSlotAction(slot, { action: "launch", app: "xfce4-terminal" }));
  await sleep(900);
  const afterLaunch = await frameHash(fleet, slot);
  const fg = await timed(() => fleet.execSlotAction(slot, { action: "foreground" }));
  record("launch_and_foreground", launch.ok && launch.data?.ok && fg.ok && /terminal/i.test(`${fg.data?.title || ""} ${fg.data?.wm_class || ""}`) && beforeLaunch.hash !== afterLaunch.hash ? "PASS" : "FAIL", {
    ms: launch.ms, pixel_changed: beforeLaunch.hash !== afterLaunch.hash, title: fg.data?.title, wm_class: fg.data?.wm_class,
  });

  // 3. AT-SPI2 + X11 UI snapshot
  const snap = await timed(() => fleet.execSlotAction(slot, { action: "snapshot", max: 60 }));
  record("snapshot_ui_tree", snap.ok && snap.data?.ok && (snap.data?.count || 0) >= 4 ? "PASS" : "FAIL", {
    ms: snap.ms, count: snap.data?.count, windows: (snap.data?.windows || []).length,
    sample: (snap.data?.elements || []).slice(0, 5).map((e) => `${e.role}:${e.name}`),
  });

  // 3b. Cross-platform semantic target click (AT-SPI2 label/ref) — avoid sending Escape into active bash readline
  const linTermEl = (snap.data?.elements || []).find((e) => /terminal/i.test(`${e.role || ""} ${e.name || ""}`)) || (snap.data?.elements || [])[0];
  const linTarget = linTermEl?.ref || linTermEl?.name || "@e1";
  const linSemClk = await timed(() => fleet.execSlotAction(slot, { action: "click", target: linTarget }));
  await sleep(150);
  if (/menu/i.test(String(linTermEl?.role || ""))) {
    await fleet.execSlotAction(slot, { action: "key", key: "escape" }).catch(() => {});
  }
  record("semantic_target_click", linSemClk.ok && linSemClk.data?.ok && Number.isFinite(linSemClk.data?.matched?.cx) ? "PASS" : "FAIL", {
    ms: linSemClk.ms, target: linTarget, matched: linSemClk.data?.matched,
  });

  // 4. Clipboard roundtrip (UTF-8 + Chinese)
  const clipVal = `ms-linux-验证-${Date.now() % 10000}`;
  const cSet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "set", text: clipVal }));
  const cGet = await timed(() => fleet.execSlotAction(slot, { action: "clipboard", subaction: "get" }));
  record("clipboard_utf8", cSet.ok && cGet.ok && cGet.data?.text === clipVal ? "PASS" : "FAIL", {
    ms: cSet.ms + cGet.ms, matched: cGet.data?.text === clipVal,
  });

  // 5. Type command + Enter inside xfce4-terminal -> proves real keyboard input + pixel diff + file side effect!
  const marker = `/tmp/ms-audit-type-${process.pid}.txt`;
  const beforeType = await frameHash(fleet, slot);
  const typ = await timed(() => fleet.execSlotAction(slot, { action: "type", text: `echo linux-typed-ok > ${marker}` }));
  const ent = await timed(() => fleet.execSlotAction(slot, { action: "key", key: "enter" }));
  await sleep(450);
  const afterType = await frameHash(fleet, slot);
  const verifyFile = await fleet.execSlotAction(slot, { action: "exec", command: `cat ${marker} 2>/dev/null; rm -f ${marker}` });
  const typedOk = String(verifyFile.stdout || "").trim() === "linux-typed-ok";
  record("type_and_key_e2e", typ.ok && ent.ok && typedOk && beforeType.hash !== afterType.hash ? "PASS" : "FAIL", {
    type_ms: typ.ms, pixel_changed: beforeType.hash !== afterType.hash, side_effect_verified: typedOk,
  });

  // 6. Click, double_click, right_click, scroll, drag, hotkey (alt+f4 closes terminal cleanly!)
  const fgRect = fg.data?.rect || { x: 200, y: 200, w: 600, h: 400 };
  const cx = Math.round(fgRect.x + fgRect.w / 2);
  const cy = Math.round(fgRect.y + fgRect.h / 2);
  const clk = await timed(() => fleet.execSlotAction(slot, { action: "click", x: cx, y: cy }));
  const dbl = await timed(() => fleet.execSlotAction(slot, { action: "double_click", x: cx, y: cy }));
  const rclk = await timed(() => fleet.execSlotAction(slot, { action: "right_click", x: cx, y: cy }));
  await sleep(150);
  await fleet.execSlotAction(slot, { action: "key", key: "escape" });
  const sc = await timed(() => fleet.execSlotAction(slot, { action: "scroll", x: cx, y: cy, direction: "up", amount: 2 }));
  const drag = await timed(() => fleet.execSlotAction(slot, { action: "drag", x: cx - 30, y: cy, x2: cx + 30, y2: cy, steps: 6 }));
  const hk = await timed(() => fleet.execSlotAction(slot, { action: "hotkey", keys: "alt+f4" }));
  await sleep(400);
  const fgAfterClose = await fleet.execSlotAction(slot, { action: "foreground" });
  record("pointer_scroll_hotkey", clk.ok && dbl.ok && rclk.ok && sc.ok && drag.ok && hk.ok && !/terminal/i.test(String(fgAfterClose.wm_class || "")) ? "PASS" : "FAIL", {
    click_ms: clk.ms, scroll_ms: sc.ms, drag_ms: drag.ms, transport: clk.data?.transport, method: clk.data?.method, hotkey_closed_terminal: !/terminal/i.test(String(fgAfterClose.wm_class || "")),
  });

  // 7. Logs (journalctl + crash scan), Processes, Network, Exec
  const [logs, procs, net, ex] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "logs", lines: 20 })),
    timed(() => fleet.execSlotAction(slot, { action: "processes" })),
    timed(() => fleet.execSlotAction(slot, { action: "network" })),
    timed(() => fleet.execSlotAction(slot, { action: "exec", command: "uname -srm" })),
  ]);
  record("logs_and_crashes", logs.ok && logs.data?.ok ? "PASS" : "FAIL", { ms: logs.ms, count: logs.data?.count, crashes: logs.data?.crashes });
  record("processes", procs.ok && procs.data?.ok && (procs.data?.top?.length || 0) > 10 ? "PASS" : "FAIL", {
    ms: procs.ms, window_count: procs.data?.window_count, top_count: procs.data?.top?.length,
  });
  record("network_and_exec", net.ok && ex.ok && String(ex.data?.stdout || "").includes("Linux") ? "PASS" : "FAIL", {
    uname: String(ex.data?.stdout || "").trim(),
  });

  // 8. File transfer roundtrip (push + pull UTF-8/Chinese + cleanup)
  const fpPath = `/tmp/ms-audit-fp-${process.pid}.txt`;
  const fpText = `linux-file-验证-${Date.now()}`;
  const fPush = await timed(() => fleet.execSlotAction(slot, { action: "file_push", remote_path: fpPath, content_base64: Buffer.from(fpText, "utf8").toString("base64") }));
  const fPull = await timed(() => fleet.execSlotAction(slot, { action: "file_pull", remote_path: fpPath }));
  await fleet.execSlotAction(slot, { action: "exec", command: `rm -f ${fpPath}` }).catch(() => {});
  const fpDecoded = fPull.data?.content_base64 ? Buffer.from(fPull.data.content_base64, "base64").toString("utf8") : "";
  record("file_transfer_roundtrip", fPush.ok && fPush.data?.ok && fPull.ok && fPull.data?.ok && fpDecoded === fpText ? "PASS" : "FAIL", {
    ms: fPush.ms + fPull.ms, bytes: fPull.data?.bytes, matched: fpDecoded === fpText,
  });

  // 9. Checkpoint list + unified verify + unified MP4 recording check (1s clip, cleaned up!)
  await fleet.execSlotAction(slot, { action: "baseline" }).catch(() => {});
  const [cpList, verR] = await Promise.all([
    timed(() => fleet.execSlotAction(slot, { action: "checkpoint", subaction: "list" })),
    timed(() => fleet.execSlotAction(slot, { action: "verify", expected_clipboard: clipVal, require_no_crash: true })),
  ]);
  const recOut = `/data01/vm-tools/artifacts/audit-rec-linux-${process.pid}.mp4`;
  const recStart = await timed(() => fleet.execSlotAction(slot, { action: "record", subaction: "start", out: recOut, fps: 5, max_secs: 10 }));
  await sleep(1100);
  const recStop = await timed(() => fleet.execSlotAction(slot, { action: "record", subaction: "stop" }));
  try { (await import("node:fs")).unlinkSync(recOut); } catch {}
  record("checkpoint_verify_record", cpList.ok && verR.ok && verR.data?.verdict === "pass" && recStart.ok && recStop.ok && (recStop.data?.bytes || 0) > 2000 && (recStop.data?.frames || 0) >= 3 ? "PASS" : "FAIL", {
    verify_verdict: verR.data?.verdict, rec_frames: recStop.data?.frames, rec_bytes: recStop.data?.bytes,
  });

  return { slot, platform: "linux", checks };
}

async function auditMcpAndStage1To4(fleet, slots) {
  const mockGrpc = { width: 540, height: 960, async getVmState() { return { state: "RUNNING" }; }, close() {} };
  const gw = createSandboxGateway({ host: "127.0.0.1", port: 0, idlePauseMs: 0, grpc: mockGrpc, vmFleet: fleet });
  await new Promise((r) => gw.server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  const ownerHdrs = { "Content-Type": "application/json", "X-Sandbox-Owner": AUDIT_OWNER };
  const stageChecks = {};
  const rec = (k, ok, detail = {}) => { stageChecks[k] = { status: ok ? "PASS" : "FAIL", ...detail }; };
  try {
    // MCP 5-platform foreground via unified sandbox_vm_control with lease owner
    const mcpResults = {};
    for (const [plat, slot] of Object.entries(slots)) {
      const resp = await handleMcpRequest({
        jsonrpc: "2.0", id: plat, method: "tools/call",
        params: { name: "sandbox_vm_control", arguments: { slot, action: "foreground", owner: AUDIT_OWNER } },
      }, { gatewayUrl: base });
      const parsed = JSON.parse(resp?.result?.content?.[0]?.text || "{}");
      mcpResults[plat] = !resp?.result?.isError && Boolean(parsed.ok) ? "PASS" : "FAIL";
    }

    // Stage 1: Security & isolation guards
    const wrongOwner = await fetch(`${base}/vms/action`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Sandbox-Owner": "unauthorized-other" },
      body: JSON.stringify({ slot: slots.linux, action: "foreground" }),
    });
    rec("stage1_lease_guard_409", wrongOwner.status === 409, { http: wrongOwner.status });

    const hostMut = await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: "linux-13", action: "exec", command: "id" }),
    });
    rec("stage1_host_vm_guard_403", hostMut.status === 403, { http: hostMut.status });

    const remoteAct = await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: "arm64-1", action: "foreground" }),
    });
    rec("stage1_remote_slot_501", remoteAct.status === 501, { http: remoteAct.status });

    const jailPush = await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "file_push", local_path: "/etc/passwd", remote_path: "/tmp/blocked.txt" }),
    });
    rec("stage1_host_path_jail_403", jailPush.status === 403, { http: jailPush.status });

    const tokFile = path.join(fleet.config?.vmToolsDir || "/data01/vm-tools", "keys/vm-agent-token.txt");
    if (fs.existsSync(tokFile) && fs.readFileSync(tokFile, "utf8").trim()) {
      const unauthChecks = await Promise.all([
        fetch("http://127.0.0.1:17711/foreground", { signal: AbortSignal.timeout(3000) }).then((r) => r.status).catch(() => 0),
        fetch("http://127.0.0.1:17721/foreground", { signal: AbortSignal.timeout(3000) }).then((r) => r.status).catch(() => 0),
        fetch("http://127.0.0.1:17781/foreground", { signal: AbortSignal.timeout(3000) }).then((r) => r.status).catch(() => 0),
      ]);
      rec("stage1_guest_token_401", unauthChecks.every((s) => s === 401), { statuses: unauthChecks });
    }

    // Stage 2: Capabilities, norm1000, server-side 5-OS SoM, fuzzy target_not_found, single-RTT observe:"diff"
    const caps = await (await fetch(`${base}/vms/capabilities`)).json();
    rec("stage2_capabilities_5os", Boolean(caps?.ok && caps.platforms?.android && caps.platforms?.ios && caps.platforms?.macos && caps.platforms?.windows && caps.platforms?.linux), {
      platforms: Object.keys(caps?.platforms || {}),
    });

    const somRes = await fetch(`${base}/vms/frame?slot=${encodeURIComponent(slots.linux)}&som=1`, { headers: { "X-Sandbox-Owner": AUDIT_OWNER } });
    const somBuf = Buffer.from(await somRes.arrayBuffer());
    rec("stage2_server_som_frame", somRes.status === 200 && somRes.headers.get("x-frame-som") === "1" && somBuf.length > 5000, {
      http: somRes.status, som: somRes.headers.get("x-frame-som"), viewport_w: somRes.headers.get("x-viewport-width"), bytes: somBuf.length,
    });

    const missRes = await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "click", target: "__nonexistent_audit_target_xyz__" }),
    });
    const missBody = await missRes.json().catch(() => ({}));
    rec("stage2_fuzzy_target_not_found", missRes.status === 404 && missBody.error === "target_not_found" && Array.isArray(missBody.candidates), {
      http: missRes.status, error: missBody.error, candidate_count: missBody.candidates?.length || 0,
    });

    const envRes = await (await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "scroll", x: 500, y: 500, coord_space: "norm1000", direction: "up", amount: 1, observe: "diff", settle_ms: 80 }),
    })).json();
    rec("stage2_norm1000_observe_envelope", Boolean(envRes?.ok && envRes?.effect && Number.isFinite(envRes.effect.settled_ms) && envRes.effect.foreground), {
      settled_ms: envRes?.effect?.settled_ms, frame_changed: envRes?.effect?.frame_changed, foreground: envRes?.effect?.foreground?.app,
    });

    // Stage 3: Cairn Z3 5-OS baseline->verify (with macOS process_checks), QMP-frozen checkpoint, 5-OS mixed parallel binary RL VecEnv
    await fetch(`${base}/vms/action`, { method: "POST", headers: ownerHdrs, body: JSON.stringify({ slot: slots.macos, action: "baseline" }) });
    const cairnVer = await (await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.macos, action: "verify", process_checks: [{ name: "Finder", running: true }], require_no_crash: true }),
    })).json();
    rec("stage3_cairn_5os_verify", Boolean(cairnVer?.verdict === "pass" && cairnVer?.cairn_verified === true && cairnVer?.score === 100 && cairnVer?.baseline_used === true && cairnVer?.delta_crashes === 0), {
      verdict: cairnVer?.verdict, score: cairnVer?.score, cairn_verified: cairnVer?.cairn_verified, delta_crashes: cairnVer?.delta_crashes,
    });

    const cpName = `audit-qmp-${process.pid}`;
    const cpSave = await (await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "checkpoint", subaction: "save", name: cpName }),
    })).json();
    const cpList = await (await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "checkpoint", subaction: "list" }),
    })).json();
    const cpDel = await (await fetch(`${base}/vms/action`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({ slot: slots.linux, action: "checkpoint", subaction: "delete", name: cpName }),
    })).json();
    rec("stage3_qmp_frozen_checkpoint", Boolean(cpSave?.ok && cpSave?.qmp_frozen === true && (cpList?.checkpoints || []).some((c) => c.name === cpName) && cpDel?.ok), {
      qmp_frozen: cpSave?.qmp_frozen, bytes: cpSave?.bytes, deleted: cpDel?.ok,
    });

    const rlBatch = await (await fetch(`${base}/vms/env/batch`, {
      method: "POST", headers: ownerHdrs,
      body: JSON.stringify({
        ops: Object.values(slots).map((slot) => ({ slot, op: "reset", obs_mode: "tree", max_steps: 5 })),
      }),
    })).json();
    const binObsRes = await fetch(`${base}/vms/env/observe`, {
      method: "POST",
      headers: { ...ownerHdrs, Accept: "application/octet-stream" },
      body: JSON.stringify({ slot: slots.windows, obs_mode: "hybrid", som: true }),
    });
    const binDecoded = binObsRes.status === 200 ? decodeBinaryRlPayload(Buffer.from(await binObsRes.arrayBuffer())) : null;
    rec("stage3_5os_parallel_binary_rl", Boolean(
      rlBatch?.ok && rlBatch.count === 5 && (rlBatch.results || []).every((r) => r.ok && r.baseline_captured)
      && binDecoded?.ok && Buffer.isBuffer(binDecoded.obs?.frameBuffer) && binDecoded.obs.frameBuffer.length > 10000,
    ), {
      batch_count: rlBatch?.count, batch_ok: rlBatch?.ok, binary_frame_bytes: binDecoded?.obs?.frameBuffer?.length || 0,
    });

    return { mcpResults, stageChecks };
  } finally {
    await gw.close();
  }
}

async function main() {
  const fleet = createVmFleetManager({ statusCacheTtlMs: 2500, frameCacheMs: 500 });
  const slots = await pickAuditSlots(fleet);
  const claimed = [];
  try {
    for (const slot of Object.values(slots)) {
      fleet.claimSlot(slot, { by: AUDIT_OWNER, purpose: "5-platform full live matrix audit", ttl_min: 15 });
      claimed.push(slot);
    }
    const results = await Promise.all([
      auditAndroid(fleet, slots.android),
      auditIos(fleet, slots.ios),
      auditMacos(fleet, slots.macos),
      auditWindows(fleet, slots.windows),
      auditLinux(fleet, slots.linux),
    ]);
    const { mcpResults: mcpForeground, stageChecks } = await auditMcpAndStage1To4(fleet, slots);

    let pass = 0, fallbackPass = 0, upstreamUnsupported = 0, fail = 0;
    const summaryByPlatform = {};
    for (const r of results) {
      let pPass = 0, pFb = 0, pUp = 0, pFail = 0;
      for (const c of Object.values(r.checks)) {
        if (c.status === "PASS") { pass++; pPass++; }
        else if (c.status === "FALLBACK_PASS") { fallbackPass++; pFb++; }
        else if (c.status === "UPSTREAM_UNSUPPORTED") { upstreamUnsupported++; pUp++; }
        else { fail++; pFail++; }
      }
      summaryByPlatform[r.platform] = {
        slot: r.slot,
        pass: pPass,
        fallback_pass: pFb,
        upstream_unsupported: pUp,
        fail: pFail,
      };
    }
    for (const st of Object.values(mcpForeground)) {
      if (st === "PASS") pass++;
      else fail++;
    }
    for (const c of Object.values(stageChecks)) {
      if (c.status === "PASS") pass++;
      else fail++;
    }

    const report = {
      ok: fail === 0,
      slots,
      totals: { pass, fallback_pass: fallbackPass, upstream_unsupported: upstreamUnsupported, fail },
      summary_by_platform: summaryByPlatform,
      mcp_gateway_foreground_5platforms: mcpForeground,
      stage1_to_4_contract: stageChecks,
      details: Object.fromEntries(results.map((r) => [r.platform, r.checks])),
    };
    console.log(JSON.stringify(report, null, 2));
    if (fail > 0) process.exitCode = 1;
  } finally {
    for (const slot of claimed) {
      try { fleet.releaseSlot(slot, { by: AUDIT_OWNER }); } catch {}
    }
    fleet.close();
  }
}

main().catch((err) => {
  console.error("audit-5platforms-matrix FAILED:", err?.stack || err);
  process.exit(1);
});
