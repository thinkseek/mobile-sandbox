#!/usr/bin/env node
// Syncs and cryptographically verifies the Cairn formal kernel (`spec/sandbox_kernel.ca` ->
// `src/generated/cairn_verified.ts` + `src/generated/cairn.proof.json`).
//
// Usage:
//   node scripts/cairn-sync.mjs --check   # Zero-dep SHA-256 verification (works without cairnc!)
//   node scripts/cairn-sync.mjs --build   # Re-proves via Z3 + LLVM using cairnc & updates src/generated/

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const specPath = path.join(root, "spec", "sandbox_kernel.ca");
const genDir = path.join(root, "src", "generated");
const tsPath = path.join(genDir, "cairn_verified.ts");
const rsPath = path.join(root, "rust", "src", "cairn_verified.rs");
const proofPath = path.join(genDir, "cairn.proof.json");
const tmpParent = fs.existsSync("/data01/tmp") ? "/data01/tmp" : os.tmpdir();

const sha256File = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");

function resolveCairnc() {
  if (process.env.CAIRNC_BIN) return process.env.CAIRNC_BIN;
  for (const cand of [
    "/data00/spawn-toolchain/bin/cairnc",
    "/data01/cairn-bin/cairnc",
    path.join(os.homedir(), ".local", "bin", "cairnc"),
  ]) {
    if (fs.existsSync(cand)) return cand;
  }
  return null;
}

function verifyProofHashOnly() {
  if (!fs.existsSync(specPath) || !fs.existsSync(tsPath) || !fs.existsSync(rsPath) || !fs.existsSync(proofPath)) {
    throw new Error("missing Cairn spec, generated TS/Rust, or proof file");
  }
  const proof = JSON.parse(fs.readFileSync(proofPath, "utf8"));
  const specHash = sha256File(specPath);
  const tsHash = sha256File(tsPath);
  const rsHash = sha256File(rsPath);
  const srcEntry = (proof.sources || []).find((s) => s.path === "sandbox_kernel.ca");
  if (!srcEntry || srcEntry.sha256 !== specHash) {
    throw new Error(`spec hash drift: proof=${srcEntry?.sha256 || "missing"} actual=${specHash}`);
  }
  if (proof.ts_sha256 !== tsHash) {
    throw new Error(`generated TS hash drift: proof=${proof.ts_sha256} actual=${tsHash}`);
  }
  if (!proof.rust_sha256 || proof.rust_sha256 !== rsHash) {
    throw new Error(`generated Rust hash drift: proof=${proof.rust_sha256 || "missing"} actual=${rsHash}`);
  }
  let lintStatus = "skipped";
  const cairncBin = resolveCairnc();
  if (cairncBin) {
    execFileSync(cairncBin, ["lint", specPath, "--json"], { encoding: "utf8" });
    lintStatus = "ok";
  }
  console.log(JSON.stringify({
    ok: true,
    mode: "sha256-verify",
    schema: proof.schema,
    compiler: proof.compiler,
    verified_cases: proof.verified_cases,
    spec_sha256: specHash.slice(0, 12),
    ts_sha256: tsHash.slice(0, 12),
    rust_sha256: rsHash.slice(0, 12),
    cairnc_lint: lintStatus,
  }, null, 2));
}

function buildWithCairnc() {
  const cairncBin = resolveCairnc() || "cairnc";
  const cairncEnv = { ...process.env, CAIRN_REQUIRE_SMT: process.env.CAIRN_REQUIRE_SMT || "1" };
  const tmpDir = fs.mkdtempSync(path.join(tmpParent, "ms-cairn-"));
  try {
    const buildOut = execFileSync(
      cairncBin,
      ["build", specPath, "--out", tmpDir, "--emit-ts", "--emit-rust", "--verify-emitted", "--json"],
      { encoding: "utf8", env: cairncEnv },
    );
    const verifyOut = execFileSync(
      cairncBin,
      ["proof", "verify", path.join(tmpDir, "cairn.proof.json"), "--out", tmpDir, "--source-root", path.join(root, "spec"), "--json"],
      { encoding: "utf8", env: cairncEnv },
    );
    fs.mkdirSync(genDir, { recursive: true });
    fs.copyFileSync(path.join(tmpDir, "cairn_verified.ts"), tsPath);
    fs.copyFileSync(path.join(tmpDir, "cairn_verified.rs"), rsPath);
    fs.copyFileSync(path.join(tmpDir, "cairn.proof.json"), proofPath);
    const buildJson = JSON.parse(buildOut);
    const verifyJson = JSON.parse(verifyOut);
    console.log(JSON.stringify({
      ok: Boolean(buildJson.ok && verifyJson.ok),
      mode: "cairnc-build",
      verified_cases: verifyJson.verified_cases,
      ir_sha256: String(verifyJson.ir_sha256 || "").slice(0, 12),
      ts_sha256: String(buildJson.ts_sha256 || "").slice(0, 12),
      rust_sha256: String(buildJson.rust_sha256 || "").slice(0, 12),
    }, null, 2));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

const mode = process.argv.includes("--build") ? "build" : "check";
try {
  if (mode === "build") buildWithCairnc();
  else verifyProofHashOnly();
} catch (err) {
  console.error(`cairn-sync error: ${err?.message || err}`);
  process.exit(1);
}
