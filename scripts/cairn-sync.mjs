#!/usr/bin/env node
// Syncs and cryptographically verifies the Cairn formal kernel via cairn.manifest.json
// (`spec/sandbox_kernel.ca` -> `src/generated/cairn_verified.ts`, `rust/src/cairn_verified.rs`,
// `src/generated/cairn.proof.json`).
//
// Usage:
//   node scripts/cairn-sync.mjs --check   # Zero-dep manifest SHA-256 verification (+ cairnc proof verify & lint)
//   node scripts/cairn-sync.mjs --build   # Re-proves via Z3 + LLVM using cairnc & updates generated artifacts

import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifestPath = path.join(root, "cairn.manifest.json");
const specPath = path.join(root, "spec", "sandbox_kernel.ca");
const genDir = path.join(root, "src", "generated");
const tsPath = path.join(genDir, "cairn_verified.ts");
const rsPath = path.join(root, "rust", "src", "cairn_verified.rs");
const proofPath = path.join(genDir, "cairn.proof.json");
const tmpParent = fs.existsSync("/data01/tmp") ? "/data01/tmp" : os.tmpdir();

const TARGET_HASH_KEYS = Object.freeze({
  ts: "ts_sha256",
  rust: "rust_sha256",
  py: "py_sha256",
  go: "go_sha256",
});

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

function loadManifest() {
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`missing manifest: ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  if (manifest.schema !== "cairn.manifest.v1") {
    throw new Error(`unsupported manifest schema: ${manifest.schema}`);
  }
  if (!Array.isArray(manifest.entries) || manifest.entries.length === 0) {
    throw new Error("manifest missing non-empty `entries` array");
  }
  return manifest;
}

function verifyManifestSha256(manifest) {
  const entries = [];
  const specFiles = [];
  for (const entry of manifest.entries) {
    const name = entry.name || "<unnamed>";
    if (!entry.proof) throw new Error(`manifest entry ${name} missing proof`);
    const entryProofPath = path.join(root, entry.proof);
    const sourceRoot = path.join(root, entry.source_root || ".");
    if (!fs.existsSync(entryProofPath)) {
      throw new Error(`missing proof file: ${entryProofPath}`);
    }
    const proof = JSON.parse(fs.readFileSync(entryProofPath, "utf8"));
    if (!Array.isArray(proof.sources) || proof.sources.length === 0) {
      throw new Error(`proof ${entry.proof} missing sources`);
    }
    const sources = {};
    for (const src of proof.sources) {
      const srcFile = path.join(sourceRoot, src.path);
      if (!fs.existsSync(srcFile)) {
        throw new Error(`missing spec source: ${srcFile}`);
      }
      const actualSha = sha256File(srcFile);
      if (actualSha !== src.sha256) {
        throw new Error(`spec hash drift for ${src.path}: proof=${src.sha256} actual=${actualSha}`);
      }
      sources[src.path] = actualSha.slice(0, 12);
      if (!specFiles.includes(srcFile)) specFiles.push(srcFile);
    }

    const declaredTargets = Object.keys(TARGET_HASH_KEYS).filter((k) => Boolean(entry[k]));
    if (declaredTargets.length === 0) {
      throw new Error(`manifest entry ${name} declares no targets`);
    }
    const emittedTargets = Array.isArray(proof.emitted_targets) ? [...proof.emitted_targets].sort() : [];
    const sortedDeclared = [...declaredTargets].sort();
    if (JSON.stringify(sortedDeclared) !== JSON.stringify(emittedTargets)) {
      throw new Error(`strict target mismatch for ${name}: manifest=${JSON.stringify(sortedDeclared)} proof=${JSON.stringify(emittedTargets)}`);
    }

    const targetHashes = {};
    for (const targetKey of declaredTargets) {
      const targetFile = path.join(root, entry[targetKey]);
      if (!fs.existsSync(targetFile)) {
        throw new Error(`missing target artifact: ${targetFile}`);
      }
      const actualSha = sha256File(targetFile);
      const hashField = TARGET_HASH_KEYS[targetKey];
      const expectedSha = proof[hashField];
      if (!expectedSha || actualSha !== expectedSha) {
        throw new Error(`${targetKey} hash drift: proof=${expectedSha || "missing"} actual=${actualSha}`);
      }
      targetHashes[`${targetKey}_sha256`] = actualSha.slice(0, 12);
    }

    entries.push({
      name,
      schema: proof.schema,
      compiler: proof.compiler,
      verified_cases: proof.verified_cases,
      sources,
      ...targetHashes,
    });
  }
  return { entries, specFiles };
}

function verifyManifestCheck() {
  const manifest = loadManifest();
  const { entries } = verifyManifestSha256(manifest);
  let proofVerifyStatus = "skipped";
  let lintStatus = "skipped";
  const cairncBin = resolveCairnc();
  if (cairncBin) {
    execFileSync(
      cairncBin,
      ["proof", "verify", "--manifest", manifestPath, "--strict-targets", "--json"],
      { encoding: "utf8" },
    );
    proofVerifyStatus = "ok";
    execFileSync(
      cairncBin,
      ["lint", "--manifest", manifestPath, "--require-total-rules", "--json"],
      { encoding: "utf8" },
    );
    lintStatus = "ok";
  }
  console.log(JSON.stringify({
    ok: true,
    mode: "manifest-verify",
    manifest: path.basename(manifestPath),
    entries,
    cairnc_proof_verify: proofVerifyStatus,
    cairnc_lint: lintStatus,
  }, null, 2));
}

function buildWithCairnc() {
  const cairncBin = resolveCairnc() || "cairnc";
  loadManifest();
  const cairncEnv = { ...process.env, CAIRN_REQUIRE_SMT: process.env.CAIRN_REQUIRE_SMT || "1" };
  const tmpDir = fs.mkdtempSync(path.join(tmpParent, "ms-cairn-"));
  try {
    execFileSync(
      cairncBin,
      ["lint", "--manifest", manifestPath, "--require-total-rules", "--json"],
      { encoding: "utf8", env: cairncEnv },
    );
    const buildOut = execFileSync(
      cairncBin,
      ["build", specPath, "--out", tmpDir, "--emit-ts", "--emit-rust", "--verify-emitted", "--json"],
      { encoding: "utf8", env: cairncEnv },
    );
    fs.mkdirSync(genDir, { recursive: true });
    fs.copyFileSync(path.join(tmpDir, "cairn_verified.ts"), tsPath);
    fs.copyFileSync(path.join(tmpDir, "cairn_verified.rs"), rsPath);
    fs.copyFileSync(path.join(tmpDir, "cairn.proof.json"), proofPath);
    const verifyOut = execFileSync(
      cairncBin,
      ["proof", "verify", "--manifest", manifestPath, "--strict-targets", "--json"],
      { encoding: "utf8", env: cairncEnv },
    );
    const buildJson = JSON.parse(buildOut);
    const verifyJson = JSON.parse(verifyOut);
    console.log(JSON.stringify({
      ok: Boolean(buildJson.ok && verifyJson.ok),
      mode: "cairnc-build",
      verified_cases: verifyJson.verified_cases,
      ir_sha256: String(buildJson.ir_sha256 || "").slice(0, 12),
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
  else verifyManifestCheck();
} catch (err) {
  console.error(`cairn-sync error: ${err?.message || err}`);
  process.exit(1);
}
