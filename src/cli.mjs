#!/usr/bin/env node
// Unified CLI for @thinkseek/mobile-sandbox (5 platforms: Android, iOS, macOS, Windows, Linux).
// Commands: init | doctor | vm | ios | macos | serve | mcp | hierarchy | sms | persona | snapshot | agent | vault | env | calibrate | honeypots

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { EmulatorGrpcClient } from "./grpc_client.mjs";
import {
  applyPersona,
  clearAppData,
  clearLogcat,
  clearNotifications,
  forceStopApp,
  injectSms,
  listNotifications,
  listPackages,
  probeAndroidHost,
  probeDeviceCapabilities,
  readLogcat,
  readSmsInbox,
  scanCrashAndAnr,
  setAnimationScales,
  setNetworkState,
  setOrientation,
} from "./driver_android.mjs";
import { probeIosHost } from "./driver_ios.mjs";
import { probeDesktopHost } from "./driver_desktop.mjs";
import { VM_PLATFORMS, createVmFleetManager, defaultVmToolsDir, formatFleetTable } from "./vm_fleet.mjs";
import { dumpAndroidHierarchy, formatElementTable, parseUiHierarchy } from "./hybrid_perception.mjs";
import { AccountVault } from "./vault.mjs";
import { runKernelInvariantChecks } from "./verifier.mjs";

const execFileAsync = promisify(execFile);
const NUM_RE = /^-?\d+(?:\.\d+)?$/;

export const ROOT_HELP = `Usage: mobile-sandbox <command> [options]

Top-level commands:
  init [--dir D --out F]  Auto-detect local KVM/ADB/QEMU/macOS hosts and generate a clean fleet.json
  doctor                  Probe all 5 platforms (KVM, QEMU/OVMF/swtpm, ADB, x86Sim Hubs, desktop goldens)
  vm <subcommand> ...     Unified 5-platform VM & simulator CLI (Android / iOS / macOS / Win11 / Linux)
                          Routes via warm gateway (:8796) when online; pass --direct to bypass gateway.
  serve [--host H --port P] Start multi-platform HTTP gateway + live /ui Web Console (default 127.0.0.1:8796)
  mcp                     Start stdio JSON-RPC 2.0 MCP server (default core 3 tools; MOBILE_SANDBOX_MCP_PROFILE=android|full)
  ios / macos <subcmd>    Direct x86Sim device/pool commands
  env <subcmd>            RL Gym/VecEnv HTTP client (reset | step | observe | batch | trajectory | stats)
  agent --goal <GOAL>     Hybrid vision + UI-tree Android agent (supports --verify-* closed loop)
  hierarchy | sms | persona | snapshot | clipboard | apps | device | notifications | logcat | capabilities
  vault | calibrate | honeypots

Run \`mobile-sandbox vm --help\` for the complete 5-platform semantic CLI reference.`;

export const VM_HELP = `Usage: mobile-sandbox vm <subcommand> [args] [global options]

Global options (valid on any vm subcommand):
  --gateway <URL>         Gateway base URL (default: $MOBILE_SANDBOX_URL or http://127.0.0.1:8796; alias --url except on launch)
  --owner <WHO>           Lease owner identity sent as X-Sandbox-Owner (default: $MOBILE_SANDBOX_OWNER)
  --direct                Bypass gateway and run directly via local VmFleetManager
  --json                  Output raw JSON on status (or pass JSON payload on action/batch)

Fleet & Leases:
  vm status [--fresh] [--json]
  vm capabilities [slot]
  vm claim <slot> --by <who> [--purpose <desc>] [--ttl <min>] [--force]
  vm release <slot> [--by <who>] [--force]

Observation & Capture:
  vm screenshot <slot> [--out <file>] [--format png|jpeg|rgb888] [--width W] [--height H] [--fresh] [--settle] [--som] [--source auto|vnc|qmp]
  vm snapshot <slot> [--max N] [--ocr] [--compact|--full] [--diff] [--table]
  vm foreground <slot>                       (alias: fg)
  vm logs <slot> [--lines N] [--filter STR] [--bundle ID]
  vm processes <slot> [--lines N] [--filter STR] (alias: ps)
  vm apps <slot> [--scope all|third-party|system] [--filter STR] [--lines N]
  vm network <slot> [--lines N] [--filter STR]

Semantic & Coordinate Input (all 5 platforms):
  vm tap <slot> <target | X Y> [--norm] [--after none|diff|full] [--observe none|diff|full] [--settle-ms MS]
  vm click <slot> <target | X Y> [--norm] [--double] [--right] [--button left|right|middle] [--after none|diff|full] [--observe none|diff|full] [--settle-ms MS]
  vm double-click <slot> <target | X Y>      (alias: double_click)
  vm right-click <slot> <target | X Y>       (alias: right_click)
  vm drag <slot> <x1> <y1> <x2> <y2> [--steps N] [--button left|right|middle]
  vm swipe <slot> <up|down|left|right | x1 y1 x2 y2> [--steps N]
  vm scroll <slot> <up|down|left|right> [--amount N] [--x X --y Y]
  vm type <slot> <text...>                   (UTF-8 / Chinese across all 5 platforms)
  vm key <slot> <key>                        (e.g. enter, escape, tab, GoBack)
  vm hotkey <slot> <combo>                   (e.g. cmd+space, ctrl+a, alt+f4)
  vm button <slot> <home|back|recent|power>
  vm launch <slot> <app|pkg|bundle|url> [--url U] [--app A] [--bundle B] [--package P] [-- <args...>]
  vm clipboard <slot> [get | set <text...>]
  vm location <slot> <lat> <lon>

Files, Checkpoints, Verification, Recording & Exec:
  vm push <slot> <local_file> <remote_path>  (or --base64 <b64>; max 8 MiB)
  vm pull <slot> <remote_path> [local_file]  (writes local_file if provided)
  vm checkpoint <slot> <list | save <name> | restore <name> [--no-wait] | delete <name>>
  vm baseline <slot>                         (capture pre-task crash/frame baseline for incremental verify)
  vm verify <slot> [--foreground STR] [--ui STR]... [--forbid STR]... [--clipboard STR] [--before-hash HEX] [--allow-crash]
  vm env <reset|step|observe|batch|trajectory|stats> [--slot SLOT] [--json '<payload>']
  vm record <slot> <start [--out FILE] [--fps N] [--max-secs S] | stop | status>
  vm exec <slot> [--] <command...>
  vm action <slot> --json '<payload>'
  vm batch --json '<ops-array>'

Target syntax for tap/click:
  - Semantic ref:   @e1 (Android/iOS/Win11/Linux UI tree), @o1 (macOS OCR), @w1 (macOS CGWindowList)
  - Semantic label: "Search Settings", "Text Editor", "General", "Allow" (auto-refreshes snapshot on miss)
  - Coordinates:    two numbers (e.g. 270 202) or explicit --x 270 --y 202`;

const VM_BOOL_FLAGS = new Set([
  "json", "fresh", "settle", "som", "norm", "direct", "force", "double", "right",
  "ocr", "compact", "full", "diff", "table", "allow-crash", "no-crash", "no-wait",
  "replace", "no-replace", "help", "h",
]);
const VM_MULTI_FLAGS = new Set(["ui", "forbid"]);

function tokenizeVmArgs(rawArgs, { valueFlags = new Set() } = {}) {
  const flags = {};
  const multi = { ui: [], forbid: [] };
  const positional = [];
  let extra = [];
  for (let i = 0; i < rawArgs.length; i++) {
    const tok = rawArgs[i];
    if (tok === "--") {
      extra = rawArgs.slice(i + 1);
      break;
    }
    if (tok === "-h" || tok === "--help") {
      flags.help = true;
      continue;
    }
    if (tok.startsWith("--") && tok.length > 2) {
      const eq = tok.indexOf("=");
      if (eq > 2) {
        const k = tok.slice(2, eq);
        const v = tok.slice(eq + 1);
        if (VM_MULTI_FLAGS.has(k)) multi[k].push(v);
        else flags[k] = v;
        continue;
      }
      const k = tok.slice(2);
      if (VM_BOOL_FLAGS.has(k) && !valueFlags.has(k)) {
        flags[k] = true;
        continue;
      }
      if (i + 1 >= rawArgs.length) throw new Error(`flag --${k} requires a value`);
      const v = rawArgs[++i];
      if (VM_MULTI_FLAGS.has(k)) multi[k].push(v);
      else flags[k] = v;
      continue;
    }
    positional.push(tok);
  }
  return { flags, multi, positional, extra };
}

function requireSlot(slot, sub) {
  const s = String(slot || "").trim();
  if (!s) throw new Error(`vm ${sub} requires <slot>`);
  return s;
}

function parseTargetOrCoords(pos, flags, sub) {
  if (flags.x !== undefined || flags.y !== undefined) {
    if (!NUM_RE.test(String(flags.x)) || !NUM_RE.test(String(flags.y))) {
      throw new Error(`vm ${sub}: --x and --y must be numbers`);
    }
    return { x: Number(flags.x), y: Number(flags.y) };
  }
  if (flags.target !== undefined) {
    const t = String(flags.target).trim();
    if (!t) throw new Error(`vm ${sub}: --target cannot be empty`);
    return { target: t };
  }
  if (pos.length === 2 && NUM_RE.test(pos[0]) && NUM_RE.test(pos[1])) {
    return { x: Number(pos[0]), y: Number(pos[1]) };
  }
  if (pos.length >= 1) {
    return { target: pos.join(" ").trim() };
  }
  throw new Error(`vm ${sub} requires <target> or <x> <y>`);
}

// Pure, side-effect-free parser for `mobile-sandbox vm ...` (unit-tested directly).
export function parseVmCliArgs(rawArgs, { cwd = process.cwd() } = {}) {
  const subRaw = rawArgs[0] || "status";
  if (subRaw === "-h" || subRaw === "--help" || subRaw === "help") {
    return { kind: "help" };
  }
  const sub = subRaw.toLowerCase();
  const valueFlags = (sub === "action" || sub === "batch" || sub === "env") ? new Set(["json"]) : new Set();
  const { flags, multi, positional, extra } = tokenizeVmArgs(rawArgs.slice(1), { valueFlags });
  if (flags.help) return { kind: "help" };

  const gatewayUrl = flags.gateway || (sub !== "launch" ? flags.url : "") || process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796";
  const transport = {
    direct: Boolean(flags.direct),
    url: String(gatewayUrl).replace(/\/+$/, ""),
    token: String(flags.token || process.env.MOBILE_SANDBOX_TOKEN || ""),
    owner: String(flags.owner || flags.by || process.env.MOBILE_SANDBOX_OWNER || "").trim(),
  };

  if (sub === "status" || sub === "--json") {
    return { kind: "status", fresh: Boolean(flags.fresh), json: sub === "--json" || Boolean(flags.json), transport };
  }
  if (sub === "capabilities" || sub === "caps") {
    return { kind: "capabilities", slot: String(positional[0] || "").trim(), transport };
  }
  if (sub === "claim") {
    const slot = requireSlot(positional[0], sub);
    const by = String(flags.by || "").trim();
    if (!by) throw new Error("vm claim requires --by <owner>");
    return {
      kind: "claim",
      slot,
      body: {
        slot,
        by,
        purpose: String(flags.purpose || "testing"),
        ttlMin: Number(flags.ttl || 120),
        force: Boolean(flags.force),
      },
      transport,
    };
  }
  if (sub === "release") {
    const slot = requireSlot(positional[0], sub);
    const by = String(flags.by || flags.owner || process.env.MOBILE_SANDBOX_OWNER || "").trim();
    return {
      kind: "release",
      slot,
      body: { slot, ...(by ? { by } : {}), ...(flags.force ? { force: true } : {}) },
      transport,
    };
  }
  if (sub === "screenshot" || sub === "frame") {
    const slot = requireSlot(positional[0], sub);
    const out = flags.out ? path.resolve(cwd, String(flags.out)) : "";
    return {
      kind: "screenshot",
      slot,
      out,
      opts: {
        format: String(flags.format || "png").toLowerCase(),
        width: Number(flags.width || 0),
        height: Number(flags.height || 0),
        fresh: Boolean(flags.fresh),
        settle: Boolean(flags.settle),
        som: Boolean(flags.som),
        source: String(flags.source || "auto").toLowerCase(),
      },
      transport,
    };
  }
  if (sub === "batch") {
    const rawJson = typeof flags.json === "string" ? flags.json : positional[0];
    if (!rawJson) throw new Error("vm batch requires --json '<ops-array>'");
    const parsed = JSON.parse(String(rawJson));
    const ops = Array.isArray(parsed) ? parsed : parsed?.ops;
    if (!Array.isArray(ops) || !ops.length) throw new Error("vm batch requires a non-empty ops array");
    return { kind: "batch", ops, transport };
  }
  if (sub === "env") {
    const envSub = String(positional[0] || "stats").toLowerCase();
    if (!["reset", "step", "observe", "batch", "trajectory", "stats"].includes(envSub)) {
      throw new Error(`invalid vm env subcommand: ${envSub}`);
    }
    const body = typeof flags.json === "string" ? JSON.parse(flags.json) : {};
    const envSlot = String(flags.slot || positional[1] || body.slot || "").trim();
    return { kind: "env", envSub, slot: envSlot, body: { ...body, ...(envSlot ? { slot: envSlot } : {}) }, transport };
  }

  // All remaining verbs map directly onto the unified `/vms/action` plane.
  const slot = requireSlot(positional[0], sub);
  const rest = positional.slice(1);
  const commonOpts = {
    ...(flags.norm || flags["coord-space"] ? { coord_space: flags.norm ? "norm1000" : String(flags["coord-space"]) } : {}),
    ...(flags.observe ? { observe: String(flags.observe) } : {}),
    ...(flags["settle-ms"] !== undefined ? { settle_ms: Number(flags["settle-ms"]) } : {}),
  };

  if (sub === "action") {
    const rawJson = typeof flags.json === "string" ? flags.json : rest[0];
    const body = JSON.parse(String(rawJson || "{}"));
    if (!body.action) throw new Error("vm action requires --json '{\"action\":...}'");
    return { kind: "action", slot, payload: body, transport };
  }
  if (sub === "snapshot") {
    return {
      kind: "action",
      slot,
      table: Boolean(flags.table),
      payload: {
        action: "snapshot",
        ...(flags.max !== undefined ? { max: Number(flags.max) } : {}),
        ...(flags.ocr ? { ocr: true } : {}),
        ...(flags.full ? { compact: false } : flags.compact ? { compact: true } : {}),
        ...(flags.diff ? { diff: true } : {}),
      },
      transport,
    };
  }
  if (sub === "foreground" || sub === "fg") {
    return { kind: "action", slot, payload: { action: "foreground" }, transport };
  }
  if (sub === "tap") {
    const loc = parseTargetOrCoords(rest, flags, sub);
    return {
      kind: "action",
      slot,
      payload: { action: "tap", ...loc, ...commonOpts, ...(flags.after ? { after: String(flags.after) } : {}) },
      transport,
    };
  }
  if (sub === "click" || sub === "double-click" || sub === "double_click" || sub === "right-click" || sub === "right_click") {
    const action = (sub === "double-click" || sub === "double_click" || flags.double)
      ? "double_click"
      : (sub === "right-click" || sub === "right_click" || flags.right)
        ? "right_click"
        : "click";
    const loc = parseTargetOrCoords(rest, flags, sub);
    return {
      kind: "action",
      slot,
      payload: {
        action,
        ...loc,
        ...commonOpts,
        ...(flags.button ? { button: String(flags.button) } : {}),
        ...(flags.width !== undefined ? { width: Number(flags.width) } : {}),
        ...(flags.height !== undefined ? { height: Number(flags.height) } : {}),
      },
      transport,
    };
  }
  if (sub === "drag") {
    if (rest.length < 4 || !rest.slice(0, 4).every((v) => NUM_RE.test(v))) {
      throw new Error("vm drag requires <slot> <x1> <y1> <x2> <y2>");
    }
    return {
      kind: "action",
      slot,
      payload: {
        action: "drag",
        ...commonOpts,
        x: Number(rest[0]),
        y: Number(rest[1]),
        x2: Number(rest[2]),
        y2: Number(rest[3]),
        ...(flags.steps !== undefined ? { steps: Number(flags.steps) } : {}),
        ...(flags.button ? { button: String(flags.button) } : {}),
      },
      transport,
    };
  }
  if (sub === "swipe") {
    if (rest.length >= 4 && rest.slice(0, 4).every((v) => NUM_RE.test(v))) {
      return {
        kind: "action",
        slot,
        payload: {
          action: "swipe",
          ...commonOpts,
          x: Number(rest[0]),
          y: Number(rest[1]),
          x2: Number(rest[2]),
          y2: Number(rest[3]),
          ...(flags.steps !== undefined ? { steps: Number(flags.steps) } : {}),
        },
        transport,
      };
    }
    const direction = String(flags.direction || rest[0] || "up").toLowerCase();
    return {
      kind: "action",
      slot,
      payload: { action: "swipe", ...commonOpts, direction, ...(flags.steps !== undefined ? { steps: Number(flags.steps) } : {}) },
      transport,
    };
  }
  if (sub === "scroll") {
    const direction = String(flags.direction || rest[0] || "down").toLowerCase();
    return {
      kind: "action",
      slot,
      payload: {
        action: "scroll",
        ...commonOpts,
        direction,
        ...(flags.amount !== undefined ? { amount: Number(flags.amount) } : {}),
        ...(flags.x !== undefined ? { x: Number(flags.x) } : {}),
        ...(flags.y !== undefined ? { y: Number(flags.y) } : {}),
      },
      transport,
    };
  }
  if (sub === "type") {
    const text = flags.text !== undefined ? String(flags.text) : [...rest, ...extra].join(" ");
    if (!text) throw new Error("vm type requires <slot> <text>");
    return { kind: "action", slot, payload: { action: "type", ...commonOpts, text }, transport };
  }
  if (sub === "key") {
    const key = String(flags.key || rest[0] || "").trim();
    if (!key) throw new Error("vm key requires <slot> <key>");
    return { kind: "action", slot, payload: { action: "key", ...commonOpts, key }, transport };
  }
  if (sub === "hotkey") {
    const keys = String(flags.keys || rest.join("+") || "").trim();
    if (!keys) throw new Error("vm hotkey requires <slot> <combo>");
    return { kind: "action", slot, payload: { action: "hotkey", ...commonOpts, keys }, transport };
  }
  if (sub === "button") {
    const name = String(flags.name || rest[0] || "home").trim();
    return {
      kind: "action",
      slot,
      payload: { action: "button", ...commonOpts, name, ...(flags.ms !== undefined ? { ms: Number(flags.ms) } : {}) },
      transport,
    };
  }
  if (sub === "launch") {
    const payload = { action: "launch", ...commonOpts };
    if (flags.url) payload.url = String(flags.url);
    if (flags.app) payload.app = String(flags.app);
    if (flags.bundle) payload.bundle_id = String(flags.bundle);
    if (flags.package) payload.package = String(flags.package);
    if (!payload.url && !payload.app && !payload.bundle_id && !payload.package) {
      const target = String(rest[0] || "").trim();
      if (!target) throw new Error("vm launch requires <slot> <app|pkg|bundle|url>");
      if (/^https?:\/\//i.test(target)) payload.url = target;
      else if (/^(?:android|ios)-/i.test(slot)) {
        payload.package = target;
        payload.bundle_id = target;
      } else {
        payload.app = target;
      }
      const tailArgs = [...rest.slice(1), ...extra];
      if (tailArgs.length) payload.args = tailArgs;
    } else if (extra.length) {
      payload.args = extra;
    }
    return { kind: "action", slot, payload, transport };
  }
  if (sub === "clipboard") {
    const mode = String(rest[0] || (flags.text !== undefined ? "set" : "get")).toLowerCase();
    if (mode === "set") {
      const text = flags.text !== undefined ? String(flags.text) : [...rest.slice(1), ...extra].join(" ");
      return { kind: "action", slot, payload: { action: "clipboard", subaction: "set", text }, transport };
    }
    if (mode !== "get") throw new Error("vm clipboard usage: vm clipboard <slot> [get | set <text>]");
    return { kind: "action", slot, payload: { action: "clipboard", subaction: "get" }, transport };
  }
  if (sub === "location") {
    const latStr = flags.lat ?? rest[0];
    const lonStr = flags.lon ?? rest[1];
    if (!NUM_RE.test(String(latStr)) || !NUM_RE.test(String(lonStr))) {
      throw new Error("vm location requires <slot> <lat> <lon>");
    }
    return { kind: "action", slot, payload: { action: "location", lat: Number(latStr), lon: Number(lonStr) }, transport };
  }
  if (sub === "push" || sub === "file_push") {
    if (flags.base64 !== undefined) {
      const remotePath = String(flags.remote || rest[0] || "").trim();
      if (!remotePath) throw new Error("vm push --base64 requires <remote_path>");
      return { kind: "action", slot, payload: { action: "file_push", remote_path: remotePath, content_base64: String(flags.base64) }, transport };
    }
    const localFile = String(flags.local || rest[0] || "").trim();
    const remotePath = String(flags.remote || rest[1] || "").trim();
    if (!localFile || !remotePath) throw new Error("vm push requires <slot> <local_file> <remote_path>");
    return {
      kind: "action",
      slot,
      payload: { action: "file_push", local_path: path.resolve(cwd, localFile), remote_path: remotePath },
      transport,
    };
  }
  if (sub === "pull" || sub === "file_pull") {
    const remotePath = String(flags.remote || rest[0] || "").trim();
    if (!remotePath) throw new Error("vm pull requires <slot> <remote_path> [local_file]");
    const localFile = String(flags.local || flags.out || rest[1] || "").trim();
    return {
      kind: "action",
      slot,
      payload: {
        action: "file_pull",
        remote_path: remotePath,
        ...(localFile ? { local_path: path.resolve(cwd, localFile) } : {}),
      },
      transport,
    };
  }
  if (sub === "logs") {
    const ln = flags.lines !== undefined ? Number(flags.lines) : (flags.limit !== undefined ? Number(flags.limit) : undefined);
    return {
      kind: "action",
      slot,
      payload: {
        action: "logs",
        ...(ln !== undefined ? { lines: ln } : {}),
        ...(flags.filter ? { filter: String(flags.filter) } : {}),
        ...(flags.bundle ? { bundle_id: String(flags.bundle) } : {}),
      },
      transport,
    };
  }
  if (sub === "processes" || sub === "ps") {
    const ln = flags.lines !== undefined ? Number(flags.lines) : (flags.limit !== undefined ? Number(flags.limit) : undefined);
    return {
      kind: "action",
      slot,
      payload: {
        action: "processes",
        ...(ln !== undefined ? { lines: ln } : {}),
        ...(flags.filter ? { filter: String(flags.filter) } : {}),
      },
      transport,
    };
  }
  if (sub === "apps") {
    const ln = flags.lines !== undefined ? Number(flags.lines) : (flags.limit !== undefined ? Number(flags.limit) : undefined);
    return {
      kind: "action",
      slot,
      payload: {
        action: "apps",
        ...(flags.scope ? { scope: String(flags.scope) } : {}),
        ...(flags.filter ? { filter: String(flags.filter) } : {}),
        ...(ln !== undefined ? { lines: ln } : {}),
      },
      transport,
    };
  }
  if (sub === "network") {
    const ln = flags.lines !== undefined ? Number(flags.lines) : (flags.limit !== undefined ? Number(flags.limit) : undefined);
    return {
      kind: "action",
      slot,
      payload: {
        action: "network",
        ...(ln !== undefined ? { lines: ln } : {}),
        ...(flags.filter ? { filter: String(flags.filter) } : {}),
      },
      transport,
    };
  }
  if (sub === "baseline") {
    return { kind: "action", slot, payload: { action: "baseline" }, transport };
  }
  if (sub === "checkpoint") {
    const subaction = String(rest[0] || "list").toLowerCase();
    const name = String(flags.name || rest[1] || "").trim();
    if (subaction !== "list" && !name) throw new Error(`vm checkpoint ${subaction} requires <name>`);
    return {
      kind: "action",
      slot,
      payload: {
        action: "checkpoint",
        subaction,
        ...(name ? { name } : {}),
        ...(flags["no-wait"] ? { wait_ready: false } : {}),
      },
      transport,
    };
  }
  if (sub === "verify") {
    return {
      kind: "action",
      slot,
      payload: {
        action: "verify",
        ...(flags.foreground ? { expected_foreground: String(flags.foreground) } : {}),
        ...(multi.ui.length ? { expected_ui_text: multi.ui } : {}),
        ...(multi.forbid.length ? { forbidden_ui_text: multi.forbid } : {}),
        ...(flags.clipboard !== undefined ? { expected_clipboard: String(flags.clipboard) } : {}),
        ...(flags["before-hash"] ? { before_frame_hash: String(flags["before-hash"]) } : {}),
        require_no_crash: !flags["allow-crash"],
      },
      transport,
    };
  }
  if (sub === "record") {
    const subaction = String(rest[0] || "status").toLowerCase();
    const out = flags.out ? path.resolve(cwd, String(flags.out)) : "";
    return {
      kind: "action",
      slot,
      payload: {
        action: "record",
        subaction,
        ...(out ? { out } : {}),
        ...(flags.fps !== undefined ? { fps: Number(flags.fps) } : {}),
        ...(flags["max-secs"] !== undefined ? { max_secs: Number(flags["max-secs"]) } : {}),
      },
      transport,
    };
  }
  if (sub === "exec") {
    const command = (extra.length ? extra : rest).join(" ").trim();
    if (!command) throw new Error("vm exec requires <slot> [--] <command...>");
    return { kind: "action", slot, payload: { action: "exec", command }, transport };
  }

  throw new Error(`unknown vm subcommand: ${subRaw}\nRun \`mobile-sandbox vm --help\` for supported commands.`);
}

async function tryGatewayCall(transport, reqPath, { method = "GET", body = null, rawBinary = false, fetchImpl = fetch } = {}) {
  if (transport.direct) return { fallback: true };
  const headers = {
    ...(transport.token ? { "X-Sandbox-Token": transport.token } : {}),
    ...(transport.owner ? { "X-Sandbox-Owner": transport.owner } : {}),
    ...(body !== null ? { "Content-Type": "application/json" } : {}),
  };
  let res;
  try {
    res = await fetchImpl(`${transport.url}${reqPath}`, {
      method,
      headers,
      ...(body !== null ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(45_000),
    });
  } catch (err) {
    const code = err?.cause?.code || err?.code || "";
    if (code === "ECONNREFUSED" || code === "ECONNRESET" || /fetch failed/i.test(String(err?.message || ""))) {
      return { fallback: true };
    }
    throw err;
  }
  if (rawBinary) {
    if (!res.ok) {
      const txt = await res.text().catch(() => "");
      let parsed = null;
      try { parsed = JSON.parse(txt); } catch {}
      throw Object.assign(new Error(parsed?.message || parsed?.error || `gateway HTTP ${res.status}`), { status: res.status, body: parsed });
    }
    return {
      fallback: false,
      buffer: Buffer.from(await res.arrayBuffer()),
      format: res.headers.get("x-frame-format") || "png",
      transport: res.headers.get("x-frame-transport") || "gateway",
      cached: res.headers.get("x-frame-cached") === "1",
    };
  }
  const data = await res.json().catch(() => ({ ok: false, error: `gateway HTTP ${res.status}` }));
  if (!res.ok) {
    return { fallback: false, status: res.status, data };
  }
  return { fallback: false, status: res.status, data };
}

export async function runVmCli(rawArgs, { cwd = process.cwd(), fetchImpl = fetch, createFleet = createVmFleetManager, stdout = console.log, stderr = console.error } = {}) {
  const parsed = parseVmCliArgs(rawArgs, { cwd });
  if (parsed.kind === "help") {
    stdout(VM_HELP);
    return { ok: true, exitCode: 0 };
  }

  // 1. Try warm gateway fast path first (unless --direct)
  let fellBackFromGateway = false;
  if (!parsed.transport.direct) {
    if (parsed.kind === "status") {
      const gw = await tryGatewayCall(parsed.transport, `/vms${parsed.fresh ? "?fresh=1" : ""}`, { fetchImpl });
      if (!gw.fallback) {
        stdout(parsed.json ? JSON.stringify(gw.data, null, 2) : formatFleetTable(gw.data));
        return { ok: gw.data?.ok !== false, exitCode: gw.data?.ok === false ? 1 : 0, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "capabilities") {
      const q = parsed.slot ? `?slot=${encodeURIComponent(parsed.slot)}` : "";
      const gw = await tryGatewayCall(parsed.transport, `/vms/capabilities${q}`, { fetchImpl });
      if (!gw.fallback) {
        stdout(JSON.stringify(gw.data, null, 2));
        return { ok: gw.data?.ok !== false, exitCode: gw.data?.ok === false ? 1 : 0, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "claim") {
      const gw = await tryGatewayCall(parsed.transport, "/vms/claim", { method: "POST", body: parsed.body, fetchImpl });
      if (!gw.fallback) {
        stdout(JSON.stringify(gw.data, null, 2));
        return { ok: Boolean(gw.data?.ok), exitCode: gw.data?.ok ? 0 : 1, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "release") {
      const gw = await tryGatewayCall(parsed.transport, "/vms/release", { method: "POST", body: parsed.body, fetchImpl });
      if (!gw.fallback) {
        stdout(JSON.stringify(gw.data, null, 2));
        return { ok: Boolean(gw.data?.ok), exitCode: gw.data?.ok ? 0 : 1, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "screenshot") {
      const q = new URLSearchParams({ slot: parsed.slot, format: parsed.opts.format });
      if (parsed.opts.width > 0) q.set("width", String(parsed.opts.width));
      if (parsed.opts.height > 0) q.set("height", String(parsed.opts.height));
      if (parsed.opts.fresh) q.set("fresh", "1");
      if (parsed.opts.settle) q.set("settle", "1");
      if (parsed.opts.som) q.set("som", "1");
      if (parsed.opts.source && parsed.opts.source !== "auto") q.set("source", parsed.opts.source);
      const gw = await tryGatewayCall(parsed.transport, `/vms/frame?${q.toString()}`, { rawBinary: true, fetchImpl });
      if (!gw.fallback) {
        if (parsed.out) {
          fs.mkdirSync(path.dirname(parsed.out), { recursive: true });
          fs.writeFileSync(parsed.out, gw.buffer);
          stdout(JSON.stringify({ ok: true, slot: parsed.slot, out: parsed.out, format: gw.format, bytes: gw.buffer.length, cached: gw.cached, transport: gw.transport, via: "gateway" }, null, 2));
        } else {
          stdout(JSON.stringify({ ok: true, slot: parsed.slot, format: gw.format, bytes: gw.buffer.length, cached: gw.cached, transport: gw.transport, via: "gateway", data_base64: gw.buffer.toString("base64") }));
        }
        return { ok: true, exitCode: 0, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "batch") {
      const gw = await tryGatewayCall(parsed.transport, "/vms/batch", { method: "POST", body: { ops: parsed.ops }, fetchImpl });
      if (!gw.fallback) {
        stdout(JSON.stringify(gw.data, null, 2));
        return { ok: Boolean(gw.data?.ok), exitCode: gw.data?.ok ? 0 : 1, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "env") {
      const isGet = parsed.envSub === "stats" || parsed.envSub === "trajectory";
      const q = parsed.envSub === "trajectory" && parsed.slot ? `?slot=${encodeURIComponent(parsed.slot)}` : "";
      const gw = await tryGatewayCall(parsed.transport, `/vms/env/${parsed.envSub}${q}`, {
        method: isGet ? "GET" : "POST",
        ...(isGet ? {} : { body: parsed.body }),
        fetchImpl,
      });
      if (!gw.fallback) {
        stdout(JSON.stringify(gw.data, null, 2));
        return { ok: gw.status < 400 && gw.data?.ok !== false, exitCode: gw.status < 400 && gw.data?.ok !== false ? 0 : 1, via: "gateway" };
      }
      fellBackFromGateway = true;
    } else if (parsed.kind === "action") {
      // Always encode/decode client-side local files so gateway stays strictly jailed on local_path.
      let reqPayload = parsed.payload;
      let pullOutLocal = "";
      if (reqPayload.action === "file_push" && reqPayload.local_path) {
        const buf = fs.readFileSync(reqPayload.local_path);
        const { local_path: _lp, ...restPayload } = reqPayload;
        reqPayload = { ...restPayload, content_base64: buf.toString("base64") };
      } else if (reqPayload.action === "file_pull" && reqPayload.local_path) {
        pullOutLocal = reqPayload.local_path;
        const { local_path: _lp, ...restPayload } = reqPayload;
        reqPayload = restPayload;
      }
      const gw = await tryGatewayCall(parsed.transport, "/vms/action", { method: "POST", body: { slot: parsed.slot, ...reqPayload }, fetchImpl });
      if (!gw.fallback) {
        if (pullOutLocal && gw.data?.ok !== false && typeof gw.data?.content_base64 === "string") {
          fs.mkdirSync(path.dirname(pullOutLocal), { recursive: true });
          fs.writeFileSync(pullOutLocal, Buffer.from(gw.data.content_base64, "base64"));
          gw.data = { ...gw.data, local_path: pullOutLocal };
        }
        if (parsed.table && typeof gw.data?.snapshot === "string") stdout(gw.data.snapshot);
        else stdout(JSON.stringify(gw.data, null, 2));
        const failed = gw.status >= 400 || gw.data?.ok === false || gw.data?.verdict === "fail";
        return { ok: !failed, exitCode: failed ? 1 : 0, via: "gateway" };
      }
      fellBackFromGateway = true;
    }
  }

  if (fellBackFromGateway) {
    stderr(`[mobile-sandbox] gateway unreachable at ${parsed.transport.url}; falling back to direct mode`);
  }
  if (parsed.kind === "action" && parsed.payload?.action === "record" && String(parsed.payload?.subaction || "").toLowerCase() === "start") {
    const errObj = {
      ok: false,
      error: "record_start_requires_gateway",
      message: "vm record start requires a running gateway (e.g. `mobile-sandbox serve`) so ffmpeg stays alive across CLI invocations",
    };
    stdout(JSON.stringify(errObj, null, 2));
    return { ok: false, exitCode: 1, via: "direct" };
  }

  // 2. Fallback (or --direct): local VmFleetManager
  const fleet = createFleet({ jailHostPaths: false });
  try {
    if (parsed.kind === "status") {
      const report = await fleet.getFleetStatus({ fresh: parsed.fresh });
      stdout(parsed.json ? JSON.stringify(report, null, 2) : formatFleetTable(report));
      return { ok: true, exitCode: 0, via: "direct" };
    }
    if (parsed.kind === "capabilities") {
      const caps = fleet.getCapabilities(parsed.slot);
      stdout(JSON.stringify(caps, null, 2));
      return { ok: true, exitCode: 0, via: "direct" };
    }
    if (parsed.kind === "claim") {
      const r = fleet.claimSlot(parsed.slot, parsed.body);
      stdout(JSON.stringify(r, null, 2));
      return { ok: Boolean(r?.ok), exitCode: r?.ok ? 0 : 1, via: "direct" };
    }
    if (parsed.kind === "release") {
      const r = fleet.releaseSlot(parsed.slot, parsed.body);
      stdout(JSON.stringify(r, null, 2));
      return { ok: Boolean(r?.ok), exitCode: r?.ok ? 0 : 1, via: "direct" };
    }
    if (parsed.kind === "screenshot") {
      const frame = await fleet.captureSlotFrame(parsed.slot, parsed.opts);
      if (parsed.out) {
        fs.mkdirSync(path.dirname(parsed.out), { recursive: true });
        fs.writeFileSync(parsed.out, frame.buffer);
        stdout(JSON.stringify({ ok: true, slot: parsed.slot, out: parsed.out, format: frame.format, bytes: frame.buffer.length, cached: frame.cached, transport: frame.transport, via: "direct" }, null, 2));
      } else {
        stdout(JSON.stringify({ ok: true, slot: parsed.slot, format: frame.format, bytes: frame.buffer.length, cached: frame.cached, transport: frame.transport, via: "direct", data_base64: frame.buffer.toString("base64") }));
      }
      return { ok: true, exitCode: 0, via: "direct" };
    }
    if (parsed.kind === "batch") {
      const out = await fleet.execBatch(parsed.ops);
      stdout(JSON.stringify(out, null, 2));
      return { ok: Boolean(out?.ok), exitCode: out?.ok ? 0 : 1, via: "direct" };
    }
    const res = await fleet.execSlotAction(parsed.slot, parsed.payload);
    if (parsed.table && typeof res?.snapshot === "string") stdout(res.snapshot);
    else stdout(JSON.stringify(res, null, 2));
    const failed = res?.ok === false || res?.verdict === "fail";
    return { ok: !failed, exitCode: failed ? 1 : 0, via: "direct" };
  } finally {
    fleet.close();
  }
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0] || "doctor";

  const flag = (name, fallback = "") => {
    const i = argv.indexOf(name);
    return i >= 0 && i + 1 < argv.length ? argv[i + 1] : fallback;
  };

  if (cmd === "-h" || cmd === "--help" || cmd === "help") {
    console.log(ROOT_HELP);
    return;
  }
  if (cmd === "init") {
    const dir = path.resolve(String(flag("--dir", defaultVmToolsDir())));
    const outPath = path.resolve(String(flag("--out", path.join(dir, "fleet.json"))));
    const force = argv.includes("--force");
    const [android, desktop] = await Promise.all([probeAndroidHost(), probeDesktopHost()]);
    const subdirs = ["keys", "state", "files", "artifacts", "images", "instances", "android-avd"];
    for (const s of subdirs) fs.mkdirSync(path.join(dir, s), { recursive: true });
    const androidPoolSlots = [];
    try {
      for (const name of fs.readdirSync(path.join(dir, "android-avd"))) {
        const m = /^pool_android16_(\d+)\.avd$/.exec(name);
        if (m) androidPoolSlots.push(Number(m[1]));
      }
    } catch {}
    androidPoolSlots.sort((a, b) => a - b);
    const win11VmIds = [];
    const linuxVms = [];
    try {
      for (const name of fs.readdirSync(path.join(dir, "instances"))) {
        const m = /^vm-(\d+)$/.exec(name);
        if (!m) continue;
        const vmid = Number(m[1]);
        const metaPath = path.join(dir, "instances", name, "meta.env");
        const meta = fs.existsSync(metaPath) ? fs.readFileSync(metaPath, "utf8") : "";
        if (/VM_OS=win/i.test(meta) || vmid >= 20) win11VmIds.push(vmid);
        else linuxVms.push({ vmid, slot: `linux-${vmid}`, os: "Linux KVM", role: "" });
      }
    } catch {}
    win11VmIds.sort((a, b) => a - b);
    linuxVms.sort((a, b) => a.vmid - b.vmid);
    const detectedAdb = [];
    if (android?.adb) {
      try {
        const { stdout } = await execFileAsync(android.adb, ["devices"], { timeout: 3000 });
        for (const line of String(stdout || "").split("\n").slice(1)) {
          const parts = line.trim().split(/\s+/);
          if (parts[1] === "device") detectedAdb.push(parts[0]);
        }
      } catch {}
    }
    const user = (() => { try { return os.userInfo().username || "user"; } catch { return "user"; } })();
    const fleetCfg = {
      hostName: os.hostname() || "localhost",
      vmToolsDir: dir,
      sshUser: user,
      winSshUser: "Administrator",
      mobileSandboxUrl: process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796",
      androidProd: [],
      androidPoolSlots,
      win11VmIds,
      linuxVms,
      iosHost: { hubUrl: process.env.MOBILE_SANDBOX_IOS_HUB_URL || "", slots: [] },
      macosHost: { hubUrl: process.env.MOBILE_SANDBOX_MACOS_HUB_URL || "", slots: [] },
      arm64Remote: [],
    };
    let wrote = false;
    if (!fs.existsSync(outPath) || force) {
      fs.writeFileSync(outPath, `${JSON.stringify(fleetCfg, null, 2)}\n`, { mode: 0o644 });
      wrote = true;
    }
    console.log(JSON.stringify({
      ok: true,
      wrote,
      fleet_config: outPath,
      vm_tools_dir: dir,
      host: {
        hostname: fleetCfg.hostName,
        platform: process.platform,
        kvm_ready: Boolean(desktop?.kvm?.accessible || android?.kvm),
        adb_bin: android?.adb || null,
        adb_devices: detectedAdb,
        qemu_available: Boolean(desktop?.qemu?.available),
      },
      discovered: {
        android_pool_slots: androidPoolSlots,
        win11_vm_ids: win11VmIds,
        linux_vms: linuxVms.map((v) => v.slot),
      },
      next_steps: [
        `export MOBILE_SANDBOX_FLEET_CONFIG=${outPath}`,
        "mobile-sandbox doctor",
        "mobile-sandbox serve --host 127.0.0.1 --port 8796  # Live Web Console at http://127.0.0.1:8796/ui",
      ],
    }, null, 2));
    return;
  }
  if (cmd === "doctor") {
    const gwUrl = String(flag("--gateway", flag("--url", process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796"))).replace(/\/+$/, "");
    const fleet = createVmFleetManager();
    try {
      const [android, ios, macos, desktop, gwHealth] = await Promise.all([
        probeAndroidHost(),
        probeIosHost(),
        fleet.macosDriver.probeHub(),
        probeDesktopHost(),
        fetch(`${gwUrl}/vms`, { signal: AbortSignal.timeout(3000) })
          .then(async (r) => ({ reachable: r.ok, status: r.status, total_slots: r.ok ? Number((await r.json())?.total || 0) : 0 }))
          .catch((e) => ({ reachable: false, error: String(e?.message || e) })),
      ]);
      const kvmOk = Boolean(desktop?.kvm?.accessible || android?.kvm);
      const ok = kvmOk && Boolean(gwHealth.reachable || android?.adb || desktop?.qemu?.available);
      console.log(JSON.stringify({ ok, kvm_ready: kvmOk, gateway: { url: gwUrl, ...gwHealth }, platforms: VM_PLATFORMS, android, ios, macos, desktop }, null, 2));
      if (!ok) process.exit(1);
    } finally {
      fleet.close();
    }
    return;
  }
  if (cmd === "vm") {
    const r = await runVmCli(argv.slice(1));
    if (r.exitCode !== 0) process.exit(r.exitCode);
    return;
  }
  if (cmd === "ios" || cmd === "macos") {
    const fleet = createVmFleetManager();
    try {
      const drv = cmd === "ios" ? fleet.iosDriver : fleet.macosDriver;
      const sub = argv[1] || "devices";
      if (sub === "devices" || sub === "list") { console.log(JSON.stringify(await drv.listDevices(), null, 2)); return; }
      if (sub === "hub") { console.log(JSON.stringify(await drv.probeHub(), null, 2)); return; }
      if (sub === "pool-status") { console.log(JSON.stringify(await drv.poolStatus(flag("--pool", "ios")), null, 2)); return; }
      if (sub === "pool-take") { console.log(JSON.stringify(await drv.poolTake(flag("--pool", "ios"), { ttlSec: Number(flag("--ttl", "600")) }), null, 2)); return; }
      if (sub === "pool-release") { console.log(JSON.stringify(await drv.poolRelease(argv[2]), null, 2)); return; }
      if (sub === "snapshot") { console.log(JSON.stringify(await drv.snapshot(argv[2]), null, 2)); return; }
      if (sub === "screenshot") {
        const format = flag("--format", "png");
        const img = await drv.screenshot(argv[2], { format });
        const out = flag("--out", "");
        if (out) { fs.writeFileSync(out, img); console.log(JSON.stringify({ ok: true, phone: argv[2], format, out, bytes: img.length }, null, 2)); }
        else console.log(JSON.stringify({ ok: true, phone: argv[2], format, bytes: img.length, data_base64: img.toString("base64") }));
        return;
      }
      if (sub === "tap") { console.log(JSON.stringify(await drv.tap(argv[2], argv.slice(3).join(" ")), null, 2)); return; }
      if (sub === "click") { console.log(JSON.stringify(await drv.pointer(argv[2], { x: Number(argv[3]), y: Number(argv[4]), action: "click" }), null, 2)); return; }
      if (sub === "type") { console.log(JSON.stringify(await drv.type(argv[2], argv.slice(3).join(" ")), null, 2)); return; }
      if (sub === "key") { console.log(JSON.stringify(await drv.key(argv[2], argv[3]), null, 2)); return; }
      throw new Error(`usage: mobile-sandbox ${cmd} <devices | hub | pool-status | pool-take | pool-release PHONE | snapshot PHONE | screenshot PHONE [--format png|jpeg] [--out FILE] | tap PHONE TARGET | click PHONE X Y | type PHONE TEXT | key PHONE KEY>`);
    } finally {
      fleet.close();
    }
  }
  if (cmd === "serve") {
    const { createSandboxGateway } = await import("./gateway.mjs");
    const host = flag("--host", process.env.MOBILE_SANDBOX_HOST || "127.0.0.1");
    const port = Number(flag("--port", process.env.MOBILE_SANDBOX_PORT || "8796"));
    const gw = createSandboxGateway({ host, port, vmFleetBackgroundRefreshMs: 2500 });
    await new Promise((r) => gw.server.listen(port, host, r));
    console.log(`mobile-sandbox gateway listening on http://${host}:${port}`);
    gw.vmFleet?.prewarm?.().catch(() => {});
    for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { gw.close().then(() => process.exit(0)); });
    return;
  }
  if (cmd === "mcp") {
    const { runMcpStdio } = await import("./mcp_server.mjs");
    await runMcpStdio();
    return;
  }
  if (cmd === "capabilities") {
    console.log(JSON.stringify(await probeDeviceCapabilities({ serial: flag("--serial") }), null, 2));
    return;
  }
  if (cmd === "hierarchy") {
    const xml = await dumpAndroidHierarchy({ serial: flag("--serial") });
    const nodes = parseUiHierarchy(xml, { maxElements: Number(flag("--max", "60")) });
    if (argv.includes("--table")) console.log(formatElementTable(nodes));
    else console.log(JSON.stringify({ count: nodes.length, elements: nodes }, null, 2));
    return;
  }
  if (cmd === "sms") {
    const sub = argv[1];
    if (sub === "send") {
      console.log(JSON.stringify(await injectSms({ sender: flag("--from"), message: flag("--text"), serial: flag("--serial") }), null, 2));
    } else if (sub === "inbox") {
      console.log(JSON.stringify(await readSmsInbox({ limit: Number(flag("--limit", "10")), serial: flag("--serial") }), null, 2));
    } else throw new Error("usage: mobile-sandbox sms <send --from N --text MSG | inbox>");
    return;
  }
  if (cmd === "persona") {
    const lat = flag("--lat"), lon = flag("--lon");
    console.log(JSON.stringify(await applyPersona({
      timezone: flag("--tz"), locale: flag("--locale"),
      lat: lat ? Number(lat) : null, lon: lon ? Number(lon) : null,
      serial: flag("--serial"),
    }), null, 2));
    return;
  }
  if (cmd === "snapshot") {
    const sub = argv[1];
    const grpc = new EmulatorGrpcClient();
    try {
      if (sub === "list") console.log(JSON.stringify(await grpc.listSnapshots(), null, 2));
      else if (sub === "save") console.log(JSON.stringify(await grpc.saveSnapshot(argv[2]), null, 2));
      else if (sub === "load") console.log(JSON.stringify(await grpc.loadSnapshot(argv[2]), null, 2));
      else if (sub === "delete") console.log(JSON.stringify(await grpc.deleteSnapshot(argv[2]), null, 2));
      else throw new Error("usage: mobile-sandbox snapshot <list | save NAME | load NAME | delete NAME>  (legacy Android checkpoint; prefer `mobile-sandbox vm checkpoint`)");
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "clipboard") {
    const sub = argv[1] || "get";
    const grpc = new EmulatorGrpcClient();
    try {
      if (sub === "get") console.log(JSON.stringify({ ok: true, text: await grpc.getClipboard() }));
      else if (sub === "set") { await grpc.setClipboard(flag("--text", argv[2] || "")); console.log(JSON.stringify({ ok: true })); }
      else throw new Error("usage: mobile-sandbox clipboard <get | set --text TEXT>");
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "apps") {
    const sub = argv[1] || "list";
    const serial = flag("--serial");
    if (sub === "list") console.log(JSON.stringify(await listPackages({ scope: flag("--scope", "third-party"), serial }), null, 2));
    else if (sub === "force-stop") console.log(JSON.stringify(await forceStopApp(argv[2], { serial }), null, 2));
    else if (sub === "clear-data") console.log(JSON.stringify(await clearAppData(argv[2], { serial }), null, 2));
    else throw new Error("usage: mobile-sandbox apps <list | force-stop PKG | clear-data PKG>");
    return;
  }
  if (cmd === "device") {
    const sub = argv[1] || "status";
    const serial = flag("--serial");
    if (sub === "status") {
      const grpc = new EmulatorGrpcClient();
      try {
        console.log(JSON.stringify({ ok: true, status: await grpc.getStatus(), battery: await grpc.getBattery(), gps: await grpc.getGps() }, null, 2));
      } finally { grpc.close(); }
    } else if (sub === "animations") console.log(JSON.stringify(await setAnimationScales(Number(argv[2] ?? 0), { serial }), null, 2));
    else if (sub === "orientation") console.log(JSON.stringify(await setOrientation(argv[2] || "portrait", { serial }), null, 2));
    else if (sub === "network") console.log(JSON.stringify(await setNetworkState({
      ...(argv.includes("--airplane-on") ? { airplane: true } : argv.includes("--airplane-off") ? { airplane: false } : {}),
      ...(argv.includes("--wifi-on") ? { wifi: true } : argv.includes("--wifi-off") ? { wifi: false } : {}),
      ...(argv.includes("--data-on") ? { mobileData: true } : argv.includes("--data-off") ? { mobileData: false } : {}),
      serial,
    }), null, 2));
    else throw new Error("usage: mobile-sandbox device <status | animations SCALE | orientation MODE | network [--wifi-on|--wifi-off|--airplane-on|--airplane-off|--data-on|--data-off]>");
    return;
  }
  if (cmd === "notifications") {
    const sub = argv[1] || "list";
    const serial = flag("--serial");
    if (sub === "list") console.log(JSON.stringify(await listNotifications({ limit: Number(flag("--limit", "20")), serial }), null, 2));
    else if (sub === "clear") console.log(JSON.stringify(await clearNotifications({ serial }), null, 2));
    else throw new Error("usage: mobile-sandbox notifications <list | clear>");
    return;
  }
  if (cmd === "logcat") {
    const sub = argv[1] || "read";
    const serial = flag("--serial");
    if (sub === "read") console.log(JSON.stringify(await readLogcat({ lines: Number(flag("--lines", "100")), filter: flag("--filter"), priority: flag("--priority"), serial }), null, 2));
    else if (sub === "clear") console.log(JSON.stringify(await clearLogcat({ serial }), null, 2));
    else if (sub === "crashes") console.log(JSON.stringify(await scanCrashAndAnr({ lines: Number(flag("--lines", "250")), serial }), null, 2));
    else throw new Error("usage: mobile-sandbox logcat <read | clear | crashes>");
    return;
  }
  if (cmd === "env") {
    const sub = argv[1] || "stats";
    const base = flag("--url", process.env.MOBILE_SANDBOX_URL || "http://127.0.0.1:8796").replace(/\/+$/, "");
    const tok = process.env.MOBILE_SANDBOX_TOKEN || "";
    const hdrs = { "Content-Type": "application/json", ...(tok ? { "X-Sandbox-Token": tok } : {}) };
    const payload = flag("--json", "{}");
    const method = (sub === "stats" || sub === "trajectory") ? "GET" : "POST";
    const r = await fetch(`${base}/env/${sub}`, { method, headers: hdrs, ...(method === "POST" ? { body: payload } : {}) });
    console.log(await r.text());
    if (!r.ok) process.exit(1);
    return;
  }
  if (cmd === "agent") {
    const strictFlag = (name) => {
      const i = argv.indexOf(name);
      if (i < 0) return "";
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--") || !next.trim()) {
        throw new Error(`flag ${name} requires a non-empty value`);
      }
      return next.trim();
    };
    const parseLoopInt = (name, fallback) => {
      if (!argv.includes(name)) return fallback;
      const raw = strictFlag(name);
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > 5) {
        throw new Error(`${name} must be an integer between 1 and 5`);
      }
      return n;
    };
    const goalFlag = flag("--goal", "");
    const goal = (goalFlag || argv.slice(1).filter((a, idx, arr) => !a.startsWith("--") && !(idx > 0 && arr[idx - 1].startsWith("--"))).join(" ")).trim();
    if (!goal) throw new Error("usage: mobile-sandbox agent --goal <GOAL>");
    const adbSerial = flag("--serial");
    const verifyRequested = [
      "--verify-package", "--verify-tz", "--verify-nonce", "--verify-sms",
    ].some((name) => argv.includes(name));
    const maxAttempts = parseLoopInt("--max-attempts", verifyRequested ? 3 : 1);
    const maxNoProgress = parseLoopInt("--max-no-progress", 2);
    if (!verifyRequested && maxAttempts > 1) {
      throw new Error("--max-attempts > 1 requires at least one --verify-* assertion");
    }
    const grpc = new EmulatorGrpcClient();
    const [{ runVerifiedLoop, runVisionTask }, { captureAndroidEvidence }, { verifyTask }] = await Promise.all([
      import("./vision_agent.mjs"),
      import("./evidence_collector.mjs"),
      import("./verifier.mjs"),
    ]);
    try {
      if (verifyRequested) {
        const expectedPackage = strictFlag("--verify-package");
        const expectedTimezone = strictFlag("--verify-tz");
        const nonce = strictFlag("--verify-nonce");
        if (!expectedPackage && !expectedTimezone && !nonce) {
          throw new Error("at least one verification assertion is required (--verify-package, --verify-tz, or --verify-nonce)");
        }
        const checkSms = argv.includes("--verify-sms") || Boolean(nonce);
        let beforeSms = null;
        let beforeSmsFailed = false;
        if (checkSms) {
          try {
            beforeSms = await readSmsInbox({ limit: 5, serial: adbSerial });
          } catch {
            beforeSms = null;
            beforeSmsFailed = true;
          }
        }
        const result = await runVerifiedLoop({
          goal,
          maxAttempts,
          maxNoProgress,
          maxSteps: Number(flag("--max-steps", "8")),
          perception: flag("--perception", "hybrid"),
          grpc,
          adbSerial,
          verifyAttempt: async ({ beforePng, afterPng, uiDaemon }) => {
            const captured = await captureAndroidEvidence({
              grpc,
              serial: adbSerial,
              uiDaemon,
              nonce,
              expectedPackage,
              expectedTimezone,
              checkSms,
              beforeSms,
              beforeSmsFailed,
              beforePng,
              afterPng,
            });
            const verification = await verifyTask({
              goal,
              rubric: {},
              bundle: captured.bundle,
              swapCheck: false,
            });
            return { verification, evidence: captured.bundle, meta: captured.meta };
          },
        });
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(JSON.stringify(await runVisionTask({
          goal, maxSteps: Number(flag("--max-steps", "8")), perception: flag("--perception", "hybrid"),
          grpc, adbSerial,
        }), null, 2));
      }
    } finally { grpc.close(); }
    return;
  }
  if (cmd === "calibrate") {
    const report = runKernelInvariantChecks();
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exit(1);
    return;
  }
  if (cmd === "honeypots") {
    const { runHoneypotScenarios } = await import("../benchmarks/web_honeypots.mjs");
    const count = Number(flag("--count", "40"));
    const seed = Number(flag("--seed", "20261225"));
    const scenarios = await runHoneypotScenarios({
      count,
      seed,
      saveScreenshotsDir: flag("--screenshots"),
      captureScreenshots: !argv.includes("--no-screenshots"),
    });
    console.log(JSON.stringify(scenarios.map((s) => ({
      id: s.id, family: s.family, kind: s.kind, ground_truth: s.ground_truth,
      l0_ok: s.bundle.l0_ok, failed_l0: s.bundle.failed_l0,
      persistence_ok: s.bundle.persistence_ok, nonce_verified: s.bundle.nonce_verified,
      inserted: s.meta.restart_inserted,
    })), null, 2));
    return;
  }
  if (cmd === "vault") {
    const vault = new AccountVault(flag("--file", process.env.MOBILE_SANDBOX_VAULT || "./vault.json"));
    const sub = argv[1];
    if (sub === "list") console.log(JSON.stringify(vault.list(), null, 2));
    else if (sub === "set") {
      console.log(JSON.stringify(vault.set(argv[2], { app: flag("--app"), username: flag("--user"), phone: flag("--phone"), email: flag("--email"), snapshot: flag("--snapshot"), password: process.env.MOBILE_SANDBOX_ACCOUNT_PASSWORD || "" }), null, 2));
    } else if (sub === "delete") console.log(JSON.stringify({ deleted: vault.delete(argv[2]) }));
    else throw new Error("usage: mobile-sandbox vault <list | set ID [--app --user --phone --email --snapshot] | delete ID>");
    return;
  }
  throw new Error(`unknown command: ${cmd}\nRun \`mobile-sandbox --help\` for usage.`);
}

const isDirectEntry = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return false;
  }
})();

if (isDirectEntry) {
  main().catch((err) => {
    console.error(`mobile-sandbox error: ${err?.message || err}`);
    process.exit(1);
  });
}
