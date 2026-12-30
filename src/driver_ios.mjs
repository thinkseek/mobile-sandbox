// iOS Sandbox Driver (macOS Simulator + optional simslim profile; honest Linux headless capability check).
// Never attempts to run Apple proprietary SDKs on non-Apple hardware.

import fs from "node:fs";
import { execFile, spawn as nodeSpawn } from "node:child_process";
import { promisify } from "node:util";
import { which } from "./driver_android.mjs";

const execFileAsync = promisify(execFile);

// Default launchd daemons kept alive during simslim optimization so real push, pasteboard,
// Keychain login storage, and WebView cookies remain functional inside test accounts.
export const SIMSLIM_KEEP_ALLOWLIST = Object.freeze([
  "com.apple.securityd",
  "com.apple.security.keychainsharingmessagingd",
  "com.apple.apsd",
  "com.apple.pasteboard.pasted",
  "com.apple.UIKit.pasteboardd",
  "com.apple.nsurlsessiond",
  "com.apple.cookied",
]);

export function buildSimslimArgs(udid, { keep = SIMSLIM_KEEP_ALLOWLIST, dryRun = false } = {}) {
  const cleanUdid = String(udid || "").trim();
  if (!/^[A-Za-z0-9-]{4,64}$/.test(cleanUdid)) throw new Error("invalid simulator UDID");
  const args = ["--udid", cleanUdid];
  for (const label of keep) {
    if (!/^[A-Za-z0-9._-]+$/.test(label)) throw new Error(`invalid daemon label: ${label}`);
    args.push("--keep", label);
  }
  if (dryRun) args.push("--dry-run");
  return args;
}

export function buildSimctlArgs(action, udid, extra = []) {
  const cleanUdid = String(udid || "").trim();
  if (action === "list") return ["simctl", "list", "devices", "-j"];
  if (!/^[A-Za-z0-9-]{4,64}$/.test(cleanUdid) && cleanUdid !== "booted") throw new Error("invalid simulator UDID");
  switch (action) {
    case "boot": return ["simctl", "boot", cleanUdid];
    case "shutdown": return ["simctl", "shutdown", cleanUdid];
    case "erase": return ["simctl", "erase", cleanUdid];
    case "screenshot": return ["simctl", "io", cleanUdid, "screenshot", String(extra[0] || "frame.png")];
    case "install": return ["simctl", "install", cleanUdid, String(extra[0] || "")];
    case "uninstall": return ["simctl", "uninstall", cleanUdid, String(extra[0] || "")];
    case "launch": return ["simctl", "launch", cleanUdid, String(extra[0] || "")];
    case "terminate": return ["simctl", "terminate", cleanUdid, String(extra[0] || "")];
    case "openurl": return ["simctl", "openurl", cleanUdid, String(extra[0] || "")];
    case "get_app_container": return ["simctl", "get_app_container", cleanUdid, String(extra[0] || ""), String(extra[1] || "app")];
    case "push": return ["simctl", "push", cleanUdid, String(extra[0] || ""), String(extra[1] || "")];
    case "privacy": {
      const op = String(extra[0] || "grant");
      if (!/^(grant|revoke|reset)$/.test(op)) throw new Error(`invalid privacy op: ${op}`);
      return ["simctl", "privacy", cleanUdid, op, String(extra[1] || ""), ...(extra[2] ? [String(extra[2])] : [])];
    }
    case "pbcopy": return ["simctl", "pbcopy", cleanUdid];
    case "pbpaste": return ["simctl", "pbpaste", cleanUdid];
    case "location": {
      const la = Number(extra[0]), lo = Number(extra[1]);
      if (!Number.isFinite(la) || la < -90 || la > 90 || !Number.isFinite(lo) || lo < -180 || lo > 180) {
        throw new Error("invalid GPS coordinates");
      }
      return ["simctl", "location", cleanUdid, "set", `${la},${lo}`];
    }
    case "appearance": {
      const mode = String(extra[0] || "light").toLowerCase();
      if (mode !== "light" && mode !== "dark") throw new Error(`invalid appearance mode: ${mode}`);
      return ["simctl", "ui", cleanUdid, "appearance", mode];
    }
    case "status_bar": {
      const sub = String(extra[0] || "clear").toLowerCase();
      if (sub === "clear") return ["simctl", "status_bar", cleanUdid, "clear"];
      if (sub === "override") {
        const opts = extra[1] && typeof extra[1] === "object" ? extra[1] : {};
        const args = ["simctl", "status_bar", cleanUdid, "override"];
        for (const [flag, key] of [["--time", "time"], ["--batteryLevel", "batteryLevel"], ["--wifiBars", "wifiBars"], ["--cellularBars", "cellularBars"], ["--dataNetwork", "dataNetwork"]]) {
          if (opts[key] !== undefined && opts[key] !== null && String(opts[key]) !== "") args.push(flag, String(opts[key]));
        }
        return args;
      }
      throw new Error(`invalid status_bar op: ${sub}`);
    }
    case "clone": return ["simctl", "clone", cleanUdid, String(extra[0] || "cloned-sim")];
    case "addmedia": return ["simctl", "addmedia", cleanUdid, String(extra[0] || "")];
    case "keychain_reset": return ["simctl", "keychain", cleanUdid, "reset"];
    default: throw new Error(`unsupported simctl action: ${action}`);
  }
}

function spawnWithInput(spawnImpl, cmd, args, { input, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const child = spawnImpl(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;
    const timer = timeoutMs > 0
      ? setTimeout(() => {
          if (settled) return;
          settled = true;
          try { child.kill("SIGKILL"); } catch {}
          reject(Object.assign(new Error(`${cmd} timed out after ${timeoutMs}ms`), { killed: true, code: "ETIMEDOUT" }));
        }, timeoutMs)
      : null;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      err ? reject(err) : resolve(val);
    };
    child.stdout?.on("data", (c) => stdoutChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    child.stderr?.on("data", (c) => stderrChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    child.stdin?.on("error", () => {});
    child.once("error", (err) => done(err));
    child.once("close", (code, signal) => {
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = Buffer.concat(stderrChunks).toString("utf8");
      if (code === 0) return done(null, { stdout, stderr });
      const err = new Error(`Command failed: ${cmd} ${args.join(" ")}\n${stderr}`.trim());
      err.code = code ?? signal ?? 1;
      err.stdout = stdout;
      err.stderr = stderr;
      done(err);
    });
    if (child.stdin) {
      child.stdin.write(input);
      child.stdin.end();
    }
  });
}

export function createIosDriver({ udid = "booted", execFileImpl = execFileAsync, spawnImpl = nodeSpawn } = {}) {
  const ensureMac = () => {
    if (process.platform !== "darwin") {
      throw Object.assign(new Error("xcrun simctl requires Apple Silicon macOS host (Linux supports headless Swift 6/C-FFI only)"), { status: 501, code: "ios_host_required" });
    }
  };
  const run = async (action, extra = [], { input, timeoutMs = 15_000 } = {}) => {
    ensureMac();
    const args = buildSimctlArgs(action, udid, extra);
    const { stdout, stderr } = input !== undefined && (spawnImpl !== nodeSpawn || execFileImpl === execFileAsync)
      ? await spawnWithInput(spawnImpl, "xcrun", args, { input, timeoutMs })
      : await execFileImpl("xcrun", args, { timeout: timeoutMs, ...(input !== undefined ? { input } : {}) });
    return { ok: true, action, udid, stdout: String(stdout || ""), stderr: String(stderr || "") };
  };
  return {
    list: () => listSimulators(),
    boot: () => run("boot"),
    shutdown: () => run("shutdown"),
    erase: () => run("erase"),
    screenshot: (outPath) => run("screenshot", [outPath]),
    install: (appPath) => run("install", [appPath], { timeoutMs: 60_000 }),
    uninstall: (bundleId) => run("uninstall", [bundleId]),
    launch: (bundleId) => run("launch", [bundleId]),
    terminate: (bundleId) => run("terminate", [bundleId]),
    openUrl: (url) => run("openurl", [url]),
    getAppContainer: (bundleId, container = "app") => run("get_app_container", [bundleId, container]),
    pushNotification: (bundleId, payloadPath) => run("push", [bundleId, payloadPath]),
    privacy: (op, service, bundleId = "") => run("privacy", [op, service, bundleId]),
    setPasteboard: (text) => run("pbcopy", [], { input: String(text ?? "") }),
    getPasteboard: () => run("pbpaste"),
    setLocation: (lat, lon) => run("location", [lat, lon]),
    setAppearance: (mode) => run("appearance", [mode]),
    overrideStatusBar: (opts) => run("status_bar", ["override", opts]),
    clearStatusBar: () => run("status_bar", ["clear"]),
    clone: (name) => run("clone", [name]),
    addMedia: (mediaPath) => run("addmedia", [mediaPath]),
    resetKeychain: () => run("keychain_reset"),
  };
}

export async function probeIosHost({
  x86simHubUrl = process.env.MOBILE_SANDBOX_IOS_HUB_URL || "http://127.0.0.1:7380",
  fetchImpl = fetch,
} = {}) {
  const isMac = process.platform === "darwin";
  const [xcrunBin, simslimBin, lumeBin, tartBin, swiftBin, x86simBin] = await Promise.all([
    isMac ? which("xcrun") : Promise.resolve(null),
    isMac ? which("simslim") : Promise.resolve(null),
    isMac ? which("lume") : Promise.resolve(null),
    isMac ? which("tart") : Promise.resolve(null),
    which("swift").then((found) => found || (process.env.MOBILE_SANDBOX_SWIFT_BIN && fs.existsSync(process.env.MOBILE_SANDBOX_SWIFT_BIN) ? process.env.MOBILE_SANDBOX_SWIFT_BIN : null)),
    !isMac ? which("x86sim") : Promise.resolve(null),
  ]);
  let x86simHubReachable = false;
  if (!isMac && x86simHubUrl) {
    try {
      const r = await fetchImpl(x86simHubUrl, { method: "GET", signal: AbortSignal.timeout(1500) });
      x86simHubReachable = r.ok || r.status === 401;
    } catch {}
  }
  const hasX86Sim = Boolean(x86simBin || x86simHubReachable);
  const mode = isMac && xcrunBin
    ? "macos-simulator"
    : hasX86Sim
      ? "linux-x86sim"
      : swiftBin
        ? "linux-headless-swift-ffi"
        : "unavailable";
  return {
    os: process.platform,
    arch: process.arch,
    mode,
    xcrun: Boolean(xcrunBin),
    simslim: Boolean(simslimBin),
    lume: Boolean(lumeBin),
    tart: Boolean(tartBin),
    swift: Boolean(swiftBin),
    x86sim: hasX86Sim,
    x86sim_hub_url: x86simHubReachable ? x86simHubUrl : null,
    note: isMac
      ? "Use xcrun simctl + simslim (with SIMSLIM_KEEP_ALLOWLIST) for real iOS Simulator sandboxes."
      : hasX86Sim
        ? "Linux x86Sim iOS Simulator pool active (experimental non-Apple host; review Apple license terms before external use)."
        : "Non-Apple hosts without x86Sim run Swift 6 / C-FFI headless logic & crash tests only; real UIKit/SwiftUI Simulator requires Apple Silicon macOS or x86Sim.",
  };
}

export async function listSimulators() {
  if (process.platform !== "darwin") return [];
  const { stdout } = await execFileAsync("xcrun", buildSimctlArgs("list"), { timeout: 8000 });
  const data = JSON.parse(stdout);
  const out = [];
  for (const [runtime, devices] of Object.entries(data?.devices || {})) {
    for (const d of devices) {
      if (d.isAvailable !== false) {
        out.push({ udid: d.udid, name: d.name, state: d.state, runtime });
      }
    }
  }
  return out;
}
