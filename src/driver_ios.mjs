// iOS Sandbox Driver (macOS Simulator + optional simslim profile; honest Linux headless capability check).
// Never attempts to run Apple proprietary SDKs on non-Apple hardware.

import fs from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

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
    case "launch": return ["simctl", "launch", cleanUdid, String(extra[0] || "")];
    case "openurl": return ["simctl", "openurl", cleanUdid, String(extra[0] || "")];
    case "keychain_reset": return ["simctl", "keychain", cleanUdid, "reset"];
    default: throw new Error(`unsupported simctl action: ${action}`);
  }
}

async function which(cmd) {
  try { return (await execFileAsync("which", [cmd], { timeout: 2000 })).stdout.trim() || null; }
  catch { return null; }
}

export async function probeIosHost() {
  const isMac = process.platform === "darwin";
  const [xcrunBin, simslimBin, lumeBin, tartBin, swiftBin] = await Promise.all([
    isMac ? which("xcrun") : Promise.resolve(null),
    isMac ? which("simslim") : Promise.resolve(null),
    isMac ? which("lume") : Promise.resolve(null),
    isMac ? which("tart") : Promise.resolve(null),
    which("swift").then((found) => found || (fs.existsSync("/data01/swift-toolchain/current/usr/bin/swift") ? "/data01/swift-toolchain/current/usr/bin/swift" : null)),
  ]);
  return {
    os: process.platform,
    arch: process.arch,
    mode: isMac && xcrunBin ? "macos-simulator" : swiftBin ? "linux-headless-swift-ffi" : "unavailable",
    xcrun: Boolean(xcrunBin),
    simslim: Boolean(simslimBin),
    lume: Boolean(lumeBin),
    tart: Boolean(tartBin),
    swift: Boolean(swiftBin),
    note: isMac
      ? "Use xcrun simctl + simslim (with SIMSLIM_KEEP_ALLOWLIST) for real iOS Simulator sandboxes."
      : "Non-Apple hosts run Swift 6 / C-FFI headless logic & crash tests only; real UIKit/SwiftUI Simulator requires Apple Silicon macOS.",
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
