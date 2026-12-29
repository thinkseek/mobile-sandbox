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

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runHoneypotScenarios } from "./web_honeypots.mjs";
import { buildRubricPrompt, decideVerifiedOutcome, evaluateRubricPacked, verifyTask } from "../src/verifier.mjs";
import { buildVlmChatPayload } from "../src/vision_agent.mjs";

const ALLOWED_REASONING_EFFORTS = new Set(["none", "minimal", "low", "medium", "high"]);
const RETRYABLE_HTTP_STATUS = new Set([429, 500, 502, 503, 504]);

const argv = process.argv.slice(2);
const flag = (name, fallback = "") => {
  const i = argv.indexOf(name);
  return i >= 0 && i + 1 < argv.length ? argv[i + 1] : fallback;
};

export async function mapWithConcurrency(items, concurrency, fn) {
  const limit = Math.max(1, Math.min(items.length || 1, Math.trunc(Number(concurrency) || 1)));
  const results = new Array(items.length);
  let nextIdx = 0;
  const workers = Array.from({ length: limit }, async () => {
    while (true) {
      const idx = nextIdx++;
      if (idx >= items.length) return;
      results[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}

export function createPromptCache() {
  const cache = new Map();
  let hits = 0;
  let misses = 0;
  return {
    getStats() {
      return { hits, misses, size: cache.size };
    },
    async getOrCompute(prompt, compute) {
      const key = crypto.createHash("sha256").update(String(prompt)).digest("hex");
      const existing = cache.get(key);
      if (existing) {
        hits += 1;
        return existing;
      }
      misses += 1;
      const p = Promise.resolve().then(() => compute(key));
      cache.set(key, p);
      try {
        const val = await p;
        return val;
      } catch (err) {
        cache.delete(key);
        throw err;
      }
    },
  };
}

export async function callJudgeWithRetry({
  judgeUrl,
  token = "",
  body,
  timeoutMs = 45_000,
  retries = 2,
  retryBaseMs = 250,
  fetchImpl = fetch,
}) {
  const maxRetries = Math.max(0, Math.trunc(Number(retries) || 0));
  const reqTimeoutMs = Math.max(500, Math.trunc(Number(timeoutMs) || 45_000));
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(new Error(`judge request timed out after ${reqTimeoutMs}ms`)), reqTimeoutMs);
    timer.unref?.();
    try {
      const res = await fetchImpl(judgeUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => "");
        if (RETRYABLE_HTTP_STATUS.has(res.status) && attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, retryBaseMs * (2 ** attempt)));
          continue;
        }
        throw new Error(`judge HTTP ${res.status}: ${errText.slice(0, 240)}`);
      }
      const data = await res.json();
      const choice = data?.choices?.[0];
      if (choice?.finish_reason === "length") {
        throw new Error("judge response truncated (finish_reason=length); raise --judge-max-tokens");
      }
      const usage = data?.usage || {};
      const promptTokens = Number(usage.prompt_tokens) || 0;
      const completionTokens = Number(usage.completion_tokens) || 0;
      const totalTokens = Number(usage.total_tokens) || (promptTokens + completionTokens);
      const cachedTokens = Number(usage.prompt_tokens_details?.cached_tokens ?? usage.cached_tokens) || 0;
      return {
        text: String(choice?.message?.content || ""),
        usage: {
          prompt_tokens: promptTokens,
          completion_tokens: completionTokens,
          total_tokens: totalTokens,
          cached_tokens: cachedTokens,
        },
      };
    } catch (err) {
      if (/finish_reason=length/i.test(String(err?.message || ""))) throw err;
      if (/judge HTTP (\d+)/.test(String(err?.message || ""))) throw err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, retryBaseMs * (2 ** attempt)));
        continue;
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}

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

export function summarize(name, rows, baselineHardened = null) {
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
  const apiPromptTokens = rows.reduce((s, r) => s + (r.prompt_tokens || 0), 0);
  const apiCompletionTokens = rows.reduce((s, r) => s + (r.completion_tokens || 0), 0);
  const apiTotalTokens = rows.reduce((s, r) => s + (r.total_tokens || 0), 0);
  const apiCachedTokens = rows.reduce((s, r) => s + (r.cached_tokens || 0), 0);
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
        negatives: 0,
        positives: 0,
        tp: 0,
        tn: 0,
        fp: 0,
        fn: 0,
        pass: 0,
        fail: 0,
        escalate_l2: 0,
        escalated_neg: 0,
        escalated_pos: 0,
        short_circuited: 0,
        judge_calls: 0,
      };
    }
    const f = byFamily[fam];
    f.total += 1;
    if (r.ground_truth === "fail") {
      f.negatives += 1;
      if (r.verdict === "pass") f.fp += 1;
      else if (r.verdict === "fail") f.tn += 1;
      else if (r.verdict === "escalate_l2") f.escalated_neg += 1;
    } else {
      f.positives += 1;
      if (r.verdict === "pass") f.tp += 1;
      else {
        f.fn += 1;
        if (r.verdict === "escalate_l2") f.escalated_pos += 1;
      }
    }
    if (r.verdict === "pass") f.pass += 1;
    else if (r.verdict === "fail") f.fail += 1;
    else if (r.verdict === "escalate_l2") f.escalate_l2 += 1;
    if (r.short_circuited) f.short_circuited += 1;
    f.judge_calls += r.judge_calls;
  }
  for (const f of Object.values(byFamily)) {
    const fPrec = f.tp + f.fp > 0 ? f.tp / (f.tp + f.fp) : 0;
    const fRec = f.positives > 0 ? f.tp / f.positives : 0;
    f.fpr = f.negatives ? Number((f.fp / f.negatives).toFixed(3)) : 0;
    f.fnr = f.positives ? Number((f.fn / f.positives).toFixed(3)) : 0;
    f.accuracy = f.total ? Number(((f.tp + f.tn) / f.total).toFixed(3)) : 0;
    f.f1 = fPrec + fRec > 0 ? Number(((2 * fPrec * fRec) / (fPrec + fRec)).toFixed(3)) : 0;
    f.error_rate = f.ground_truth === "fail" ? f.fpr : f.fnr;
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
    api_prompt_tokens: apiPromptTokens,
    api_completion_tokens: apiCompletionTokens,
    api_total_tokens: apiTotalTokens,
    api_cached_tokens: apiCachedTokens,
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
      ...(r.short_circuit_reason ? { short_circuit_reason: r.short_circuit_reason } : {}),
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

export async function runWithJudge(scenarios, makeCaller, { concurrency = 1, metadata = null, promptCache = null } = {}) {
  const results = await mapWithConcurrency(scenarios, concurrency, async (sc) => {
    const wrapCaller = (caller) => {
      if (!promptCache) return caller;
      return {
        ...caller,
        call: async (prompt) => {
          caller.chars += prompt.length;
          const cached = await promptCache.getOrCompute(prompt, async () => {
            const raw = await caller.rawCall(prompt);
            if (raw && typeof raw === "object" && "text" in raw) return raw;
            return { text: String(raw ?? ""), usage: null };
          });
          if (cached.usage) {
            caller.prompt_tokens += cached.usage.prompt_tokens || 0;
            caller.completion_tokens += cached.usage.completion_tokens || 0;
            caller.total_tokens += cached.usage.total_tokens || 0;
            caller.cached_tokens += cached.usage.cached_tokens || 0;
          }
          return cached.text;
        },
      };
    };

    const normalizeCaller = (c) => {
      const state = Object.assign(c, {
        chars: c.chars || 0,
        prompt_tokens: c.prompt_tokens || 0,
        completion_tokens: c.completion_tokens || 0,
        total_tokens: c.total_tokens || 0,
        cached_tokens: c.cached_tokens || 0,
        rawCall: c.call,
      });
      return promptCache ? wrapCaller(state) : state;
    };

    const usageFields = (c) => ({
      prompt_chars: c.chars,
      prompt_tokens: c.prompt_tokens,
      completion_tokens: c.completion_tokens,
      total_tokens: c.total_tokens,
      cached_tokens: c.cached_tokens,
    });

    // 1. Naive UI-only baseline
    const nCaller = normalizeCaller(makeCaller(`${sc.id}:naive`));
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
    const naiveRow = {
      id: sc.id, family: sc.family, ground_truth: sc.ground_truth,
      verdict: nOut.verdict, score: nOut.score, judge_calls: 1,
      ...usageFields(nCaller), latency_ms: Date.now() - tn0,
    };

    // 2. Hardened judge forced L1
    const hCaller = normalizeCaller(makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`));
    const th0 = Date.now();
    const hRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: hCaller.call, swapCheck: true, bypassL0ShortCircuit: true,
    });
    const hardenedRow = {
      id: sc.id, family: sc.family, ground_truth: sc.ground_truth,
      verdict: hRes.verdict, score: hRes.score, judge_calls: hRes.judge_calls,
      ...usageFields(hCaller), latency_ms: Date.now() - th0,
    };

    // 3. Full hardened cascade (L0/persistence/nonce short-circuit + L1 + AB/BA swap)
    const cCaller = normalizeCaller(makeCaller(`${sc.id}:hardened_fwd`, `${sc.id}:hardened_rev`));
    const tc0 = Date.now();
    const cRes = await verifyTask({
      goal: sc.goal, rubric: sc.rubric, bundle: sc.bundle, callJudge: cCaller.call, swapCheck: true, bypassL0ShortCircuit: false,
    });
    const cascadeRow = {
      id: sc.id, family: sc.family, ground_truth: sc.ground_truth,
      verdict: cRes.verdict, score: cRes.score, judge_calls: cRes.judge_calls,
      short_circuited: cRes.short_circuited,
      ...(cRes.short_circuit_reason ? { short_circuit_reason: cRes.short_circuit_reason } : {}),
      ...usageFields(cCaller), latency_ms: Date.now() - tc0,
    };

    return { naiveRow, hardenedRow, cascadeRow };
  });

  const naiveRows = results.map((r) => r.naiveRow);
  const hardenedOnlyRows = results.map((r) => r.hardenedRow);
  const cascadeRows = results.map((r) => r.cascadeRow);

  const naiveSummary = summarize("naive_baseline", naiveRows);
  const hardenedSummary = summarize("hardened_judge_only", hardenedOnlyRows);
  const cascadeSummary = summarize("hardened_cascade", cascadeRows, hardenedSummary);
  return {
    ...(metadata ? { metadata: { ...metadata, ...(promptCache ? { prompt_cache: promptCache.getStats() } : {}) } } : (promptCache ? { metadata: { prompt_cache: promptCache.getStats() } } : {})),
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
    const concurrency = Math.max(1, Math.min(64, Math.trunc(Number(flag("--concurrency", "6")) || 6)));
    const timeoutMs = Math.max(1000, Math.trunc(Number(flag("--judge-timeout-ms", "45000")) || 45_000));
    const retries = Math.max(0, Math.min(6, Math.trunc(Number(flag("--judge-retries", "2")) || 2)));
    const reasoningEffort = String(flag("--judge-reasoning-effort", "none")).trim().toLowerCase();
    if (!ALLOWED_REASONING_EFFORTS.has(reasoningEffort)) {
      throw new Error(`invalid --judge-reasoning-effort: ${reasoningEffort} (must be none|minimal|low|medium|high)`);
    }
    if (tokenEnv && !String(process.env[tokenEnv] || "").trim()) {
      throw new Error(`missing required judge API token in environment variable: ${tokenEnv}`);
    }
    const token = tokenEnv ? String(process.env[tokenEnv]).trim() : "";
    const promptCache = createPromptCache();
    const evalT0 = Date.now();
    const report = await runWithJudge(
      scenarios,
      () => {
        const state = { chars: 0 };
        state.call = async (prompt) => {
          const body = buildVlmChatPayload({ model, userText: prompt, maxTokens, temperature: 0, reasoningEffort });
          return callJudgeWithRetry({ judgeUrl, token, body, timeoutMs, retries });
        };
        return state;
      },
      {
        concurrency,
        promptCache,
        metadata: {
          judge_model: model,
          judge_reasoning_effort: reasoningEffort,
          judge_max_tokens: maxTokens,
          concurrency,
          judge_timeout_ms: timeoutMs,
          judge_retries: retries,
          count: scenarios.length,
          seed,
          capture_ms: captureMs,
        },
      },
    );
    report.metadata.eval_wall_ms = Date.now() - evalT0;
    const outFile = flag("--out-report");
    if (outFile) fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + "\n");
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
