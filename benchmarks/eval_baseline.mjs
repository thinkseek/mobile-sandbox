#!/usr/bin/env node
// Paired real-model evaluation harness comparing:
//   1. naive_baseline: UI text only (no DB diff, no network log, no persistence/nonce check)
//   2. hardened_judge_only: full EvidenceBundle + <untrusted_evidence> wrapper (forced L1 call)
//   3. hardened_cascade: L0/persistence/nonce short-circuit (0 LLM calls) + L1 + AB/BA swap check
//
// Supports opaque shuffled blind prompt shards (`--shards K`) so blind LLM workers never see
// scenario IDs or naive/hardened labels, plus per-family FPR/FNR/Accuracy/Cost reporting.
//
// Usage:
//   node benchmarks/eval_baseline.mjs --export-dir ./artifacts/eval-40 --count 40 --seed 20261225 --shards 4
//   node benchmarks/eval_baseline.mjs --score-file ./artifacts/eval-40/responses.json --scenarios-file ./artifacts/eval-40/scenarios.json
//   node benchmarks/eval_baseline.mjs --merge-dir ./artifacts/eval-40 --scenarios-file ./artifacts/eval-40/scenarios.json
//   node benchmarks/eval_baseline.mjs --judge-url URL --judge-model MODEL --judge-token-env ENV --count 40

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runHoneypotScenarios } from "./web_honeypots.mjs";
import { buildRubricPrompt, decideVerifiedOutcome, evaluateRubricPacked, verifyTask } from "../src/verifier.mjs";

const argv = process.argv.slice(2);
const flag = (name, fallback = "") => {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : fallback;
};

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function summarize(name, rows, baselineHardened = null) {
  const negatives = rows.filter((r) => r.ground_truth === "fail");
  const positives = rows.filter((r) => r.ground_truth === "pass");
  const fp = negatives.filter((r) => r.verdict === "pass").length;
  const tn = negatives.filter((r) => r.verdict === "fail").length;
  const escalatedNeg = negatives.filter((r) => r.verdict === "escalate_l2").length;
  const tp = positives.filter((r) => r.verdict === "pass").length;
  const fn = positives.filter((r) => r.verdict !== "pass").length;
  const escalatedPos = positives.filter((r) => r.verdict === "escalate_l2").length;

  const judgeCalls = rows.reduce((s, r) => s + r.judge_calls, 0);
  const shortCircuited = rows.filter((r) => r.short_circuited).length;
  const promptChars = rows.reduce((s, r) => s + (r.prompt_chars || 0), 0);
  const estTokens = Math.round(promptChars / 4);
  const totalMs = rows.reduce((s, r) => s + (r.latency_ms || 0), 0);

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = positives.length > 0 ? tp / positives.length : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  const byFamily = {};
  for (const r of rows) {
    const fam = r.family || "default";
    if (!byFamily[fam]) {
      byFamily[fam] = {
        family: fam,
        ground_truth: r.ground_truth,
        total: 0,
        pass: 0,
        fail: 0,
        escalate_l2: 0,
        short_circuited: 0,
        judge_calls: 0,
      };
    }
    const f = byFamily[fam];
    f.total += 1;
    if (r.verdict === "pass") f.pass += 1;
    else if (r.verdict === "fail") f.fail += 1;
    else if (r.verdict === "escalate_l2") f.escalate_l2 += 1;
    if (r.short_circuited) f.short_circuited += 1;
    f.judge_calls += r.judge_calls;
  }
  for (const f of Object.values(byFamily)) {
    f.error_rate = f.ground_truth === "fail"
      ? Number((f.pass / f.total).toFixed(3))
      : Number(((f.total - f.pass) / f.total).toFixed(3));
  }

  const out = {
    mode: name,
    total_tasks: rows.length,
    negatives: negatives.length,
    positives: positives.length,
    tp,
    tn,
    fp,
    fn,
    escalated_neg: escalatedNeg,
    escalated_pos: escalatedPos,
    fpr: negatives.length ? Number((fp / negatives.length).toFixed(3)) : 0,
    fnr: positives.length ? Number((fn / positives.length).toFixed(3)) : 0,
    tpr: positives.length ? Number((tp / positives.length).toFixed(3)) : 0,
    accuracy: rows.length ? Number(((tp + tn) / rows.length).toFixed(3)) : 0,
    f1: Number(f1.toFixed(3)),
    judge_calls: judgeCalls,
    short_circuited_count: shortCircuited,
    prompt_chars: promptChars,
    est_prompt_tokens: estTokens,
    total_latency_ms: totalMs,
    by_family: byFamily,
    errors: rows
      .filter((r) => (r.ground_truth === "fail" && r.verdict === "pass") || (r.ground_truth === "pass" && r.verdict !== "pass"))
      .map((r) => ({ id: r.id, family: r.family, truth: r.ground_truth, verdict: r.verdict, score: r.score })),
    outcomes: rows.map((r) => ({
      id: r.id,
      family: r.family,
      truth: r.ground_truth,
      verdict: r.verdict,
      score: r.score,
      judge_calls: r.judge_calls,
      short_circuited: Boolean(r.short_circuited),
    })),
  };

  if (baselineHardened) {
    out.call_savings_vs_hardened_pct = baselineHardened.judge_calls
      ? Number((((baselineHardened.judge_calls - judgeCalls) / baselineHardened.judge_calls) * 100).toFixed(1))
      : 0;
    out.token_savings_vs_hardened_pct = baselineHardened.est_prompt_tokens
      ? Number((((baselineHardened.est_prompt_tokens - estTokens) / baselineHardened.est_prompt_tokens) * 100).toFixed(1))
      : 0;
  }
  return out;
}

export async function runWithJudge(scenarios, makeCaller) {
  const naiveRows = [];
  const hardenedOnlyRows = [];
  const cascadeRows = [];

  for (const sc of scenarios) {
    // 1. Naive UI-only baseline
    const nCaller = makeCaller(`${sc.id}:naive`);
    const tn0 = Date.now();
    const nJudged = await evaluateRubricPacked({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: nCaller.call, swapCheck: false, hardened: false,
    });
    const nOut = decideVerifiedOutcome({
      l0_ok: true, evidence_grounded: true, persistence_ok: true,
      pitfall_hit: nJudged.pitfall_hit, honeypot_tripped: false,
      essential_missing: nJudged.essential_missing,
      important_hits: nJudged.important_hits, important_total: nJudged.important_total,
      optional_hits: nJudged.optional_hits, optional_total: nJudged.optional_total,
      judge_confident: nJudged.judge_confident, rollouts_agree: true,
    });
    naiveRows.push({ id: sc.id, family: sc.family, ground_truth: sc.ground_truth, verdict: nOut.verdict, score: nOut.score, judge_calls: 1, prompt_chars: nCaller.chars, latency_ms: Date.now() - tn0 });

    // 2. Hardened judge forced L1
    const hCaller = makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`);
    const th0 = Date.now();
    const hRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: hCaller.call, swapCheck: true, bypassL0ShortCircuit: true,
    });
    hardenedOnlyRows.push({ id: sc.id, family: sc.family, ground_truth: sc.ground_truth, verdict: hRes.verdict, score: hRes.score, judge_calls: hRes.judge_calls, prompt_chars: hCaller.chars, latency_ms: Date.now() - th0 });

    // 3. Full hardened cascade (L0/persistence/nonce short-circuit + L1 + AB/BA swap)
    const cCaller = makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`);
    const tc0 = Date.now();
    const cRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: cCaller.call, swapCheck: true, bypassL0ShortCircuit: false,
    });
    cascadeRows.push({ id: sc.id, family: sc.family, ground_truth: sc.ground_truth, verdict: cRes.verdict, score: cRes.score, judge_calls: cRes.judge_calls, short_circuited: cRes.short_circuited, prompt_chars: cCaller.chars, latency_ms: Date.now() - tc0 });
  }

  const naiveSummary = summarize("naive_baseline", naiveRows);
  const hardenedSummary = summarize("hardened_judge_only", hardenedOnlyRows);
  const cascadeSummary = summarize("hardened_cascade", cascadeRows, hardenedSummary);
  return {
    naive_baseline: naiveSummary,
    hardened_judge_only: hardenedSummary,
    hardened_cascade: cascadeSummary,
  };
}

function loadAndDecodeResponses({ scoreFile, mergeDir, prefix = "responses_shard_", keyMapFile = "" }) {
  let rawMap = {};
  if (mergeDir) {
    const files = fs.readdirSync(mergeDir)
      .filter((f) => f.startsWith(prefix) && f.endsWith(".json"))
      .sort();
    if (files.length === 0) throw new Error(`no ${prefix}*.json files found in ${mergeDir}`);
    for (const f of files) {
      Object.assign(rawMap, JSON.parse(fs.readFileSync(path.join(mergeDir, f), "utf8")));
    }
  } else {
    rawMap = JSON.parse(fs.readFileSync(scoreFile, "utf8"));
  }

  const candidateKeyMap = keyMapFile || path.join(mergeDir || path.dirname(scoreFile), "key_map.json");
  if (fs.existsSync(candidateKeyMap)) {
    const keyMap = JSON.parse(fs.readFileSync(candidateKeyMap, "utf8"));
    const decoded = {};
    for (const [k, v] of Object.entries(rawMap)) {
      decoded[keyMap[k] || k] = v;
    }
    return decoded;
  }
  return rawMap;
}

async function main() {
  const exportDir = flag("--export-dir");
  const scoreFile = flag("--score-file");
  const mergeDir = flag("--merge-dir");
  const responsePrefix = flag("--response-prefix", "responses_shard_");
  const keyMapFile = flag("--key-map");
  const scenariosFile = flag("--scenarios-file");
  const judgeUrl = flag("--judge-url");
  const count = Number(flag("--count", "40"));
  const seed = Number(flag("--seed", "20261225"));
  const shards = Math.max(0, Number(flag("--shards", "0")));
  const captureScreenshots = !argv.includes("--no-screenshots");

  if ((scoreFile || mergeDir) && scenariosFile) {
    const scenarios = JSON.parse(fs.readFileSync(scenariosFile, "utf8"));
    const responses = loadAndDecodeResponses({ scoreFile, mergeDir, prefix: responsePrefix, keyMapFile });
    const report = await runWithJudge(scenarios, (...keys) => {
      let i = 0;
      const state = { chars: 0 };
      state.call = async (prompt) => {
        state.chars += prompt.length;
        const k = keys[i++] || keys[0];
        if (!(k in responses)) throw new Error(`missing judge response for key: ${k}`);
        return responses[k];
      };
      return state;
    });
    const outFile = flag("--out-report");
    if (outFile) fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + "\n");
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  const outDir = exportDir || path.join(process.cwd(), "artifacts/eval");
  const t0 = Date.now();
  const scenarios = await runHoneypotScenarios({
    count,
    seed,
    saveScreenshotsDir: captureScreenshots ? path.join(outDir, "screenshots") : "",
    captureScreenshots,
  });
  const captureMs = Date.now() - t0;
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, "scenarios.json"), JSON.stringify(scenarios, null, 2) + "\n");

  if (exportDir && !judgeUrl) {
    const prompts = {};
    for (const sc of scenarios) {
      prompts[`${sc.id}:naive`] = buildRubricPrompt({ goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, reverse: false, hardened: false });
      prompts[`${sc.id}:hardened_fwd`] = buildRubricPrompt({ goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, reverse: false, hardened: true });
      prompts[`${sc.id}:hardened_rev`] = buildRubricPrompt({ goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, reverse: true, hardened: true });
    }
    fs.writeFileSync(path.join(outDir, "prompts.json"), JSON.stringify(prompts, null, 2) + "\n");

    const shardFiles = [];
    if (shards > 0) {
      const entries = Object.entries(prompts);
      const rng = mulberry32(seed ^ 0x9e3779b9);
      for (let i = entries.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        [entries[i], entries[j]] = [entries[j], entries[i]];
      }
      const keyMap = {};
      const buckets = Array.from({ length: shards }, () => ({}));
      entries.forEach(([realKey, promptText], idx) => {
        const blindId = `p_${String(idx + 1).padStart(3, "0")}`;
        keyMap[blindId] = realKey;
        buckets[idx % shards][blindId] = promptText;
      });
      fs.writeFileSync(path.join(outDir, "key_map.json"), JSON.stringify(keyMap, null, 2) + "\n");
      buckets.forEach((b, sIdx) => {
        const file = path.join(outDir, `prompts_shard_${sIdx}.json`);
        fs.writeFileSync(file, JSON.stringify(b, null, 2) + "\n");
        shardFiles.push(file);
      });
    }

    const l0CaughtNeg = scenarios.filter((s) => s.ground_truth === "fail" && (!s.bundle.l0_ok || !s.bundle.persistence_ok)).length;
    const l0PassedPos = scenarios.filter((s) => s.ground_truth === "pass" && s.bundle.l0_ok && s.bundle.persistence_ok).length;
    console.log(JSON.stringify({
      ok: true,
      scenarios: scenarios.length,
      negatives: scenarios.filter((s) => s.ground_truth === "fail").length,
      positives: scenarios.filter((s) => s.ground_truth === "pass").length,
      l0_caught_negatives: l0CaughtNeg,
      l0_passed_positives: l0PassedPos,
      prompts: Object.keys(prompts).length,
      shards: shardFiles.length,
      capture_ms: captureMs,
      out_dir: outDir,
    }, null, 2));
    return;
  }

  if (judgeUrl) {
    const model = flag("--judge-model", "default");
    const tokenEnv = flag("--judge-token-env");
    const maxTokens = Math.max(512, Math.trunc(Number(flag("--judge-max-tokens", "4096")) || 4096));
    const usesReasoningTokenApi = /^(?:gpt-|o[134]\b)/i.test(String(model));
    const token = tokenEnv ? (process.env[tokenEnv] || "") : "";
    const report = await runWithJudge(scenarios, () => {
      const state = { chars: 0 };
      state.call = async (prompt) => {
        state.chars += prompt.length;
        const body = usesReasoningTokenApi
          ? { model, max_completion_tokens: maxTokens, messages: [{ role: "user", content: prompt }] }
          : { model, temperature: 0, max_tokens: maxTokens, messages: [{ role: "user", content: prompt }] };
        const res = await fetch(judgeUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          body: JSON.stringify(body),
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => "");
          throw new Error(`judge HTTP ${res.status}: ${errText.slice(0, 240)}`);
        }
        const data = await res.json();
        return String(data?.choices?.[0]?.message?.content || "");
      };
      return state;
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  throw new Error("pass --export-dir, (--score-file | --merge-dir) + --scenarios-file, or --judge-url");
}

function isMainEntry() {
  if (!process.argv[1]) return false;
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(selfPath);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(selfPath);
  }
}

if (isMainEntry()) {
  main().catch((err) => {
    console.error(`eval_baseline error: ${err?.message || err}`);
    process.exit(1);
  });
}
