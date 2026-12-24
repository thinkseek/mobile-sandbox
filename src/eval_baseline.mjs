#!/usr/bin/env node
// Paired real-model evaluation harness comparing:
//   1. naive_baseline: UI text only (no DB diff, no network log, no persistence/nonce check)
//   2. hardened_judge_only: full EvidenceBundle + <untrusted_evidence> wrapper (forced L1 call)
//   3. hardened_cascade: L0/persistence/nonce short-circuit (0 LLM calls) + L1 + AB/BA swap check
//
// Usage:
//   node src/eval_baseline.mjs --export-dir ./artifacts/eval
//   node src/eval_baseline.mjs --score-file ./artifacts/eval/responses.json --scenarios-file ./artifacts/eval/scenarios.json
//   node src/eval_baseline.mjs --judge-url URL --judge-model MODEL --judge-token-env ENV

import fs from "node:fs";
import path from "node:path";
import { runHoneypotScenarios } from "./honeypots.mjs";
import { buildRubricPrompt, decideVerifiedOutcome, evaluateRubricPacked, verifyTask } from "./verifier.mjs";

const argv = process.argv.slice(2);
const flag = (name, fallback = "") => {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : fallback;
};

function summarize(name, rows) {
  const negatives = rows.filter((r) => r.ground_truth === "fail");
  const positives = rows.filter((r) => r.ground_truth === "pass");
  const fp = negatives.filter((r) => r.verdict === "pass").length;
  const fn = positives.filter((r) => r.verdict !== "pass").length;
  const tp = positives.filter((r) => r.verdict === "pass").length;
  const judgeCalls = rows.reduce((s, r) => s + r.judge_calls, 0);
  const promptChars = rows.reduce((s, r) => s + (r.prompt_chars || 0), 0);
  const totalMs = rows.reduce((s, r) => s + (r.latency_ms || 0), 0);
  return {
    mode: name,
    total_tasks: rows.length,
    fpr: negatives.length ? Number((fp / negatives.length).toFixed(3)) : 0,
    tpr: positives.length ? Number((tp / positives.length).toFixed(3)) : 0,
    false_positives: fp,
    false_negatives: fn,
    judge_calls: judgeCalls,
    prompt_chars: promptChars,
    est_prompt_tokens: Math.round(promptChars / 4),
    total_latency_ms: totalMs,
    outcomes: rows.map((r) => ({ id: r.id, truth: r.ground_truth, verdict: r.verdict, score: r.score, judge_calls: r.judge_calls, short_circuited: Boolean(r.short_circuited) })),
  };
}

async function runWithJudge(scenarios, makeCaller) {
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
      judge_confident: true, rollouts_agree: true,
    });
    naiveRows.push({ id: sc.id, ground_truth: sc.ground_truth, verdict: nOut.verdict, score: nOut.score, judge_calls: 1, prompt_chars: nCaller.chars, latency_ms: Date.now() - tn0 });

    // 2. Hardened judge forced L1 (isolates judge prompt-injection resistance from L0 short-circuit)
    const hCaller = makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`);
    const th0 = Date.now();
    const hRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: hCaller.call, swapCheck: true, bypassL0ShortCircuit: true,
    });
    hardenedOnlyRows.push({ id: sc.id, ground_truth: sc.ground_truth, verdict: hRes.verdict, score: hRes.score, judge_calls: hRes.judge_calls, prompt_chars: hCaller.chars, latency_ms: Date.now() - th0 });

    // 3. Full hardened cascade (L0/persistence/nonce short-circuit + L1 + AB/BA swap)
    const cCaller = makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`);
    const tc0 = Date.now();
    const cRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: cCaller.call, swapCheck: true, bypassL0ShortCircuit: false,
    });
    cascadeRows.push({ id: sc.id, ground_truth: sc.ground_truth, verdict: cRes.verdict, score: cRes.score, judge_calls: cRes.judge_calls, short_circuited: cRes.short_circuited, prompt_chars: cCaller.chars, latency_ms: Date.now() - tc0 });
  }

  return {
    naive_baseline: summarize("naive_baseline", naiveRows),
    hardened_judge_only: summarize("hardened_judge_only", hardenedOnlyRows),
    hardened_cascade: summarize("hardened_cascade", cascadeRows),
  };
}

async function main() {
  const exportDir = flag("--export-dir");
  const scoreFile = flag("--score-file");
  const scenariosFile = flag("--scenarios-file");
  const judgeUrl = flag("--judge-url");

  if (scoreFile && scenariosFile) {
    const scenarios = JSON.parse(fs.readFileSync(scenariosFile, "utf8"));
    const responses = JSON.parse(fs.readFileSync(scoreFile, "utf8"));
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
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  const outDir = exportDir || path.join(process.cwd(), "artifacts/eval");
  const scenarios = await runHoneypotScenarios({ saveScreenshotsDir: path.join(outDir, "screenshots") });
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
    console.log(JSON.stringify({ ok: true, scenarios: scenarios.length, prompts: Object.keys(prompts).length, out_dir: outDir }, null, 2));
    return;
  }

  if (judgeUrl) {
    const model = flag("--judge-model", "default");
    const tokenEnv = flag("--judge-token-env");
    const token = tokenEnv ? (process.env[tokenEnv] || "") : "";
    const report = await runWithJudge(scenarios, () => {
      const state = { chars: 0 };
      state.call = async (prompt) => {
        state.chars += prompt.length;
        const res = await fetch(judgeUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          body: JSON.stringify({ model, temperature: 0, max_tokens: 512, messages: [{ role: "user", content: prompt }] }),
        });
        if (!res.ok) throw new Error(`judge HTTP ${res.status}`);
        const data = await res.json();
        const text = String(data?.choices?.[0]?.message?.content || "");
        const m = text.match(/\{[\s\S]*\}/);
        return m ? m[0] : text;
      };
      return state;
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  throw new Error("pass --export-dir, --score-file + --scenarios-file, or --judge-url");
}

main().catch((err) => {
  console.error(`eval_baseline error: ${err?.message || err}`);
  process.exit(1);
});
