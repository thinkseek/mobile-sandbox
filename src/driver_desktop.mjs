// Zero-dependency Node 22 Desktop KVM Driver (Windows 11 / Windows 10 / Linux x86_64 & ARM64).
// Implements pure-Node QMP over Unix sockets (status, KVM check, PPM->PNG screendump, key/mouse, ACPI power)
// and SSH execution / chunked base64 file transfer (avoids Windows OpenSSH scp/stdin truncation).

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { encodePng } from "./png_overlay.mjs";

const execFileAsync = promisify(execFile);

const QCODE_RE = /^[a-z0-9_-]{1,24}$/;

export function parsePpmP6(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) throw new Error("invalid PPM buffer");
  let i = 0;
  const tokens = [];
  while (tokens.length < 4 && i < buf.length) {
    while (i < buf.length && (buf[i] === 0x20 || buf[i] === 0x09 || buf[i] === 0x0a || buf[i] === 0x0d)) i++;
    if (buf[i] === 0x23) {
      while (i < buf.length && buf[i] !== 0x0a) i++;
      continue;
    }
    const start = i;
    while (i < buf.length && buf[i] !== 0x20 && buf[i] !== 0x09 && buf[i] !== 0x0a && buf[i] !== 0x0d) i++;
    if (i > start) tokens.push(buf.subarray(start, i).toString("ascii"));
  }
  if (tokens.length < 4 || tokens[0] !== "P6") throw new Error(`unsupported PPM header: ${tokens[0] || "empty"}`);
  const width = Number(tokens[1]);
  const height = Number(tokens[2]);
  const maxval = Number(tokens[3]);
  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1 || maxval !== 255) {
    throw new Error(`invalid PPM dimensions: ${width}x${height} maxval=${maxval}`);
  }
  const pixelStart = i + 1;
  const byteLen = width * height * 3;
  if (pixelStart + byteLen > buf.length) throw new Error("truncated PPM pixel payload");
  return { width, height, colorType: 2, stride: width * 3, pixels: buf.subarray(pixelStart, pixelStart + byteLen) };
}

export function ppmToPng(buf) {
  return encodePng(parsePpmP6(buf));
}

export function qmpCall(sockPath, commands, { timeoutMs = 10_000, connectImpl = net.createConnection } = {}) {
  if (!sockPath || typeof sockPath !== "string") return Promise.reject(new Error("missing QMP socket path"));
  if (!Array.isArray(commands) || !commands.length) return Promise.resolve([]);
  return new Promise((resolve, reject) => {
    const sock = connectImpl(sockPath);
    let settled = false;
    let buf = "";
    let stage = "greeting"; // greeting -> caps -> cmd
    let idx = 0;
    const results = [];
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(Object.assign(new Error(`QMP timeout after ${timeoutMs}ms`), { code: "ETIMEDOUT" }));
    }, timeoutMs);

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      err ? reject(err) : resolve(val);
    };

    const sendNext = () => {
      if (idx >= commands.length) return finish(null, results);
      sock.write(`${JSON.stringify(commands[idx])}\n`);
    };

    sock.on("error", (err) => finish(err));
    sock.on("close", () => {
      if (!settled) finish(new Error("QMP socket closed unexpectedly"));
    });
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch (err) {
          return finish(new Error(`invalid QMP JSON: ${err.message}`));
        }
        if (msg.event) continue;
        if (stage === "greeting") {
          stage = "caps";
          sock.write('{"execute":"qmp_capabilities"}\n');
        } else if (stage === "caps") {
          if (msg.error) return finish(new Error(`qmp_capabilities failed: ${msg.error.desc || JSON.stringify(msg.error)}`));
          stage = "cmd";
          sendNext();
        } else {
          results.push(msg);
          idx += 1;
          sendNext();
        }
      }
    });
  });
}

export async function qmpStatus(sockPath, opts) {
  const [res] = await qmpCall(sockPath, [{ execute: "query-status" }], opts);
  return res?.return || { status: "unknown", running: false };
}

export async function qmpKvm(sockPath, opts) {
  const [res] = await qmpCall(sockPath, [{ execute: "query-kvm" }], opts);
  return res?.return || { enabled: false, present: false };
}

export async function qmpScreenshotPng(sockPath, { tmpDir = os.tmpdir(), ...opts } = {}) {
  const ppmPath = path.join(tmpDir, `ms-qmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}.ppm`);
  try {
    const [res] = await qmpCall(sockPath, [{ execute: "screendump", arguments: { filename: ppmPath } }], opts);
    if (res?.error) throw new Error(res.error.desc || "screendump failed");
    const ppmBuf = await fs.promises.readFile(ppmPath);
    return ppmToPng(ppmBuf);
  } finally {
    await fs.promises.unlink(ppmPath).catch(() => {});
  }
}

export async function qmpSendKey(sockPath, qcode, opts) {
  const key = String(qcode || "").trim().toLowerCase();
  if (!QCODE_RE.test(key)) throw new Error(`invalid QMP qcode: ${qcode}`);
  const [res] = await qmpCall(sockPath, [{ execute: "send-key", arguments: { keys: [{ type: "qcode", data: key }] } }], opts);
  if (res?.error) throw new Error(res.error.desc || "send-key failed");
  return { ok: true, key };
}

export async function qmpMouse(sockPath, { x, y, width = 1920, height = 1080, click = true, button = "left" } = {}, opts) {
  const nx = Math.max(0, Math.min(32767, Math.round((Number(x) / Math.max(1, Number(width))) * 32767)));
  const ny = Math.max(0, Math.min(32767, Math.round((Number(y) / Math.max(1, Number(height))) * 32767)));
  if (!["left", "right", "middle"].includes(button)) throw new Error(`invalid mouse button: ${button}`);
  const cmds = [
    {
      execute: "input-send-event",
      arguments: {
        events: [
          { type: "abs", data: { axis: "x", value: nx } },
          { type: "abs", data: { axis: "y", value: ny } },
        ],
      },
    },
  ];
  if (click) {
    cmds.push({ execute: "input-send-event", arguments: { events: [{ type: "btn", data: { down: true, button } }] } });
    cmds.push({ execute: "input-send-event", arguments: { events: [{ type: "btn", data: { down: false, button } }] } });
  }
  await qmpCall(sockPath, cmds, opts);
  return { ok: true, x: Number(x), y: Number(y), click, button };
}

export async function qmpPowerdown(sockPath, opts) {
  await qmpCall(sockPath, [{ execute: "system_powerdown" }], opts);
  return { ok: true, action: "powerdown" };
}

export async function qmpQuit(sockPath, opts) {
  await qmpCall(sockPath, [{ execute: "quit" }], opts);
  return { ok: true, action: "quit" };
}

export function buildSshArgs({ host = "127.0.0.1", port = 22, user = "tiger", keyPath = "", connectTimeoutSec = 5 } = {}) {
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error(`invalid SSH port: ${port}`);
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(String(host))) throw new Error(`invalid SSH host: ${host}`);
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(String(user))) throw new Error(`invalid SSH user: ${user}`);
  const args = [
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", `ConnectTimeout=${Math.max(1, Math.trunc(Number(connectTimeoutSec) || 5))}`,
    "-p", String(p),
  ];
  if (keyPath) args.push("-i", String(keyPath));
  args.push(`${user}@${host}`);
  return args;
}

export async function sshExec({ host = "127.0.0.1", port = 22, user = "tiger", keyPath = "", command = "", timeoutMs = 20_000, execFileImpl = execFileAsync } = {}) {
  if (!command || typeof command !== "string") throw new Error("sshExec requires command");
  const args = [...buildSshArgs({ host, port, user, keyPath }), command];
  const { stdout, stderr } = await execFileImpl("ssh", args, { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 });
  return { ok: true, stdout: String(stdout || ""), stderr: String(stderr || "") };
}

export async function probeDesktopHost({ vmToolsDir = process.env.MOBILE_SANDBOX_VM_TOOLS_DIR || "/data01/vm-tools" } = {}) {
  const exists = (p) => { try { return fs.existsSync(p); } catch { return false; } };
  const readTrim = (p) => { try { return fs.readFileSync(p, "utf8").trim(); } catch { return null; } };
  let kvmRw = false;
  try { fs.accessSync("/dev/kvm", fs.constants.R_OK | fs.constants.W_OK); kvmRw = true; } catch {}
  const nested = readTrim("/sys/module/kvm_intel/parameters/nested") || readTrim("/sys/module/kvm_amd/parameters/nested");
  const imagesDir = path.join(vmToolsDir, "images");
  const goldens = {};
  for (const [k, f] of [
    ["win11", "win11-24h2-golden.qcow2"],
    ["linux_debian12", "linux-debian12-golden.qcow2"],
    ["linux_debian13", "debian-13-generic-amd64.qcow2"],
  ]) {
    const full = path.join(imagesDir, f);
    goldens[k] = exists(full) ? full : null;
  }
  return {
    os: process.platform,
    arch: process.arch,
    kvm_rw: kvmRw,
    nested_kvm: nested === "Y" || nested === "1",
    vm_tools_dir: vmToolsDir,
    qemu_bin: exists(path.join(vmToolsDir, "bin/qemu-system-x86_64")),
    swtpm_bin: exists(path.join(vmToolsDir, "bin/swtpm")),
    ovmf_secboot: exists(path.join(vmToolsDir, "root/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")),
    goldens,
  };
}
