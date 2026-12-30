// Zero-dependency Node 22 x86Sim Driver for iOS 27.2 Simulators and macOS 27.3.1 Retail Devices on Linux.
// Supports both local `x86sim` binaries and SSH-proxied Debian 13 KVM hosts (e.g. vm-13 iOS / vm-14 macOS).

import fs from "node:fs";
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

export function createX86SimDriver({
  sshHost = "127.0.0.1",
  sshPort = 0, // 0 => local x86sim binary; >0 => execute via SSH inside host VM
  sshUser = "tiger",
  sshKeyPath = "",
  hubUrl = "",
  x86simBin = "x86sim",
  env = {},
  execFileImpl = execFileAsync,
  fetchImpl = fetch,
} = {}) {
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

  return {
    async listDevices() {
      const { stdout } = await run(["device", "list", "--json"]);
      const parsed = JSON.parse(stdout || "{}");
      const phones = Array.isArray(parsed) ? parsed : (parsed.phones || parsed.devices || []);
      return { ok: true, phones, limits: parsed.limits || null };
    },

    async poolStatus(pool = "ios") {
      const cleanPool = validatePhoneName(pool);
      const { stdout } = await run(["pool", "status", "--pool", cleanPool, "--json"]);
      const parsed = JSON.parse(stdout || "{}");
      return { ok: true, pool: cleanPool, members: parsed.members || [], raw: parsed };
    },

    async poolTake(pool = "ios", { ttlSec = 600 } = {}) {
      const cleanPool = validatePhoneName(pool);
      const ttl = Math.max(30, Math.min(86_400, Math.trunc(Number(ttlSec) || 600)));
      const { stdout } = await run(["pool", "take", "--pool", cleanPool, "--ttl", String(ttl)]);
      return { ok: true, pool: cleanPool, phone: stdout.trim() };
    },

    async poolRelease(phone) {
      const clean = validatePhoneName(phone);
      const { stdout } = await run(["pool", "release", clean]);
      return { ok: true, phone: clean, output: stdout.trim() };
    },

    async snapshot(phone, { compact = true } = {}) {
      const clean = validatePhoneName(phone);
      const args = ["--phone", clean, "snapshot", ...(compact ? ["--compact"] : [])];
      const { stdout } = await run(args, { timeoutMs: 25_000 });
      return { ok: true, phone: clean, snapshot: stdout.trim() };
    },

    async screenshot(phone) {
      const clean = validatePhoneName(phone);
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

    async tap(phone, target) {
      const clean = validatePhoneName(phone);
      const t = String(target || "").trim();
      if (!t || t.length > 160) throw new Error("invalid tap target");
      const { stdout } = await run(["--phone", clean, "tap", t]);
      return { ok: true, phone: clean, target: t, output: stdout.trim() };
    },

    async pointer(phone, { x, y, action = "click" } = {}) {
      const clean = validatePhoneName(phone);
      if (!["click", "move", "right-click", "double-click"].includes(action)) throw new Error(`invalid pointer action: ${action}`);
      const nx = Math.round(Number(x)), ny = Math.round(Number(y));
      if (!Number.isFinite(nx) || !Number.isFinite(ny)) throw new Error("invalid pointer coordinates");
      const { stdout } = await run(["--phone", clean, "pointer", action, String(nx), String(ny)]);
      return { ok: true, phone: clean, action, x: nx, y: ny, output: stdout.trim() };
    },

    async type(phone, text) {
      const clean = validatePhoneName(phone);
      const { stdout } = await run(["--phone", clean, "type", String(text ?? "")]);
      return { ok: true, phone: clean, output: stdout.trim() };
    },

    async key(phone, key) {
      const clean = validatePhoneName(phone);
      const k = String(key || "").trim();
      if (!SAFE_TOKEN_RE.test(k)) throw new Error(`invalid key: ${key}`);
      const { stdout } = await run(["--phone", clean, "key", k]);
      return { ok: true, phone: clean, key: k, output: stdout.trim() };
    },

    async probeHub() {
      if (!hubUrl) return { configured: false, reachable: false, status: 0 };
      try {
        const res = await fetchImpl(hubUrl, { method: "GET", signal: AbortSignal.timeout(3000) });
        return { configured: true, url: hubUrl, reachable: res.ok || res.status === 401, status: res.status };
      } catch (err) {
        return { configured: true, url: hubUrl, reachable: false, status: 0, error: String(err?.message || err) };
      }
    },
  };
}
