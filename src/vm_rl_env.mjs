// Unified 5-Platform Gymnasium / VecEnv RL Environment Manager built directly on VmFleetManager,
// Cairn Z3 formal episode step operator (`mobile_sandbox_rl_episode_step`), and zero-Base64 binary transport.

import crypto from "node:crypto";
import {
  MobileSandboxRlStepOutcome,
  mobile_sandbox_rl_episode_step,
} from "./generated/cairn_verified.ts";

export const RL_OUTCOME_NAMES = Object.freeze({
  [MobileSandboxRlStepOutcome.Continue]: "continue",
  [MobileSandboxRlStepOutcome.TerminatedSuccess]: "terminated_success",
  [MobileSandboxRlStepOutcome.TerminatedFail]: "terminated_fail",
  [MobileSandboxRlStepOutcome.TerminatedCrash]: "terminated_crash",
  [MobileSandboxRlStepOutcome.TerminatedNeedHuman]: "terminated_need_human",
  [MobileSandboxRlStepOutcome.TruncatedBudget]: "truncated_budget",
  [MobileSandboxRlStepOutcome.TruncatedStale]: "truncated_stale",
});

export class MultiOsRlEnvManager {
  constructor({ fleetMgr, maxTrajectorySteps = 200 } = {}) {
    if (!fleetMgr) throw new Error("MultiOsRlEnvManager requires fleetMgr");
    this.fleetMgr = fleetMgr;
    this.maxTrajectorySteps = Math.max(10, Math.trunc(Number(maxTrajectorySteps) || 200));
    this.episodes = new Map();
    this.inFlight = new Set();
    this.stats = { resets: 0, steps: 0, batches: 0, completed: 0, succeeded: 0 };
  }

  _requireSlotFree(slot) {
    if (this.inFlight.has(slot)) {
      throw Object.assign(new Error(`RL slot busy: ${slot}`), { status: 409, code: "slot_busy", slot });
    }
  }

  async _observeSlot(slot, cfg, { binaryFrame = false } = {}) {
    const mode = String(cfg?.obs_mode || "hybrid").toLowerCase();
    const needFrame = mode === "hybrid" || mode === "vision" || mode === "rgb888";
    const needTree = mode === "hybrid" || mode === "tree";
    const frameFmt = mode === "rgb888" ? "rgb888" : (cfg?.format || "png");

    const [frameRes, snapRes, fgRes] = await Promise.all([
      needFrame
        ? this.fleetMgr.captureSlotFrame(slot, {
            format: frameFmt,
            width: Number(cfg?.width || 0),
            height: Number(cfg?.height || 0),
            fresh: true,
            settle: false,
            som: Boolean(cfg?.som),
          })
        : Promise.resolve(null),
      needTree ? this.fleetMgr.execSlotAction(slot, { action: "snapshot", max: Number(cfg?.max_elements || 80) }).catch(() => null) : Promise.resolve(null),
      this.fleetMgr.execSlotAction(slot, { action: "foreground" }).catch(() => null),
    ]);

    const obs = {
      slot,
      obs_mode: mode,
      ...(frameRes?.viewport ? { viewport: frameRes.viewport } : snapRes?.viewport ? { viewport: snapRes.viewport } : {}),
      ...(frameRes ? {
        frame_format: frameRes.format,
        frame_width: frameRes.width || 0,
        frame_height: frameRes.height || 0,
        frame_hash: frameRes.frame_hash || "",
        ...(binaryFrame ? { frameBuffer: frameRes.buffer } : { frame_base64: frameRes.buffer.toString("base64") }),
      } : {}),
      ...(snapRes?.ok ? { elements: snapRes.elements || [], element_count: (snapRes.elements || []).length } : { elements: [], element_count: 0 }),
      ...(fgRes?.ok ? { foreground: { app: fgRes.app || "", title: fgRes.title || "", bundle_id: fgRes.bundle_id || "" } } : {}),
    };
      return obs;
  }

  async reset(slot, opts = {}, { binaryFrame = false } = {}) {
    const s = String(slot || "").trim();
    const target = this.fleetMgr.resolveSlotTarget(s);
    this._requireSlotFree(s);
    this.inFlight.add(s);
    try {
      let restored = null;
      if (opts.checkpoint) {
        restored = await this.fleetMgr.execSlotAction(s, {
          action: "checkpoint",
          subaction: "restore",
          name: String(opts.checkpoint),
          wait_ready: opts.wait_ready !== false,
        });
      }
      const baseline = opts.verify_baseline !== false
        ? await this.fleetMgr.execSlotAction(s, { action: "baseline" }).catch(() => null)
        : null;
      const cfg = {
        obs_mode: String(opts.obs_mode || "hybrid").toLowerCase(),
        format: String(opts.format || "png").toLowerCase(),
        width: Number(opts.width || 0),
        height: Number(opts.height || 0),
        som: Boolean(opts.som),
        max_steps: Math.max(1, Math.min(200, Math.trunc(Number(opts.max_steps) || 30))),
        max_stale_steps: Math.max(0, Math.min(50, Math.trunc(Number(opts.max_stale_steps) || 6))),
        step_penalty: Number.isFinite(Number(opts.step_penalty)) ? Number(opts.step_penalty) : -0.01,
        terminal_reward: Number.isFinite(Number(opts.terminal_reward)) ? Number(opts.terminal_reward) : 1.0,
        verify: opts.verify || null,
      };
      const obs = await this._observeSlot(s, cfg, { binaryFrame });
      const episodeId = `ep_${s}_${crypto.randomBytes(6).toString("hex")}`;
      const ep = {
        episode_id: episodeId,
        slot: s,
        platform: target.platform,
        cfg,
        step: 0,
        done: false,
        stale_steps: 0,
        last_frame_hash: obs.frame_hash || "",
        baseline,
        trajectory: [],
        started_at_ms: Date.now(),
      };
      this.episodes.set(s, ep);
      this.stats.resets += 1;
      return {
        ok: true,
        episode_id: episodeId,
        slot: s,
        platform: target.platform,
        step: 0,
        done: false,
        restored_checkpoint: restored ? String(opts.checkpoint) : null,
        baseline_captured: Boolean(baseline?.ok),
        obs,
      };
    } finally {
      this.inFlight.delete(s);
    }
  }

  async step(slot, actionPayload = {}, { binaryFrame = false } = {}) {
    const s = String(slot || "").trim();
    const ep = this.episodes.get(s);
    if (!ep) {
      throw Object.assign(new Error(`episode not initialized for ${s}; call reset first`), { status: 409, code: "episode_not_started", slot: s });
    }
    if (ep.done) {
      throw Object.assign(new Error(`episode already done for ${s}; call reset`), { status: 409, code: "episode_done", slot: s });
    }
    this._requireSlotFree(s);
    this.inFlight.add(s);
    try {
      const flatPayload = (actionPayload?.action && typeof actionPayload.action === "object" && !Array.isArray(actionPayload.action))
        ? { ...actionPayload, ...actionPayload.action, action: actionPayload.action.action ?? actionPayload.action.type ?? "" }
        : { ...actionPayload, action: actionPayload?.action ?? actionPayload?.type ?? "" };
      const actName = String(flatPayload.action || "").trim().toLowerCase();
      if (!actName) throw Object.assign(new Error("RL step requires action"), { status: 400, code: "invalid_action" });
      const agentDone = actName === "done";
      const needHuman = actName === "need_human";
      const isWait = actName === "wait";

      let actionRes = { ok: true, action: actName };
      if (!agentDone && !needHuman && !isWait) {
        actionRes = await this.fleetMgr.execSlotAction(s, flatPayload);
      } else if (isWait && Number(flatPayload?.ms) > 0) {
        await new Promise((r) => setTimeout(r, Math.min(3000, Math.max(10, Number(flatPayload.ms)))));
      }

      ep.step += 1;
      const obs = await this._observeSlot(s, ep.cfg, { binaryFrame });
      if (obs.frame_hash && ep.last_frame_hash && obs.frame_hash === ep.last_frame_hash && !agentDone && !needHuman) {
        ep.stale_steps += 1;
      } else {
        ep.stale_steps = 0;
      }
      if (obs.frame_hash) ep.last_frame_hash = obs.frame_hash;

      // Grounded Cairn verification on terminal `done` (fail closed if no verify spec passed!)
      let verifyRes = null;
      let l0TerminalOk = false;
      let crashDetected = false;
      let anrDetected = false;
      const verifyCfg = flatPayload?.verify || ep.cfg.verify;
      if (agentDone && verifyCfg && typeof verifyCfg === "object") {
        verifyRes = await this.fleetMgr.execSlotAction(s, { action: "verify", ...verifyCfg });
        l0TerminalOk = Boolean(verifyRes?.verdict === "pass" && verifyRes?.l0_ok);
        crashDetected = Number(verifyRes?.delta_crashes || 0) > 0;
        anrDetected = Number(verifyRes?.delta_anrs ?? verifyRes?.checks?.no_crash?.delta_anrs ?? 0) > 0;
      }

      // Formal Cairn Z3 episode step transition (prevents over-budget / unverified reward hacking)
      const k = mobile_sandbox_rl_episode_step({
        step: ep.step,
        max_steps: ep.cfg.max_steps,
        crash_detected: crashDetected,
        anr_detected: anrDetected,
        stale_steps: ep.stale_steps,
        max_stale_steps: ep.cfg.max_stale_steps,
        agent_done: agentDone,
        need_human: needHuman,
        l0_terminal_ok: l0TerminalOk,
      });

      const terminalReward = k.allow_terminal_reward ? ep.cfg.terminal_reward : 0;
      const stepPenalty = ep.cfg.step_penalty;
      const reward = Math.round((terminalReward + stepPenalty) * 10_000) / 10_000;
      ep.done = Boolean(k.done);
      const outcome = RL_OUTCOME_NAMES[k.outcome] || "continue";
      this.stats.steps += 1;
      if (ep.done) {
        this.stats.completed += 1;
        if (k.allow_terminal_reward) this.stats.succeeded += 1;
      }
      if (ep.trajectory.length < this.maxTrajectorySteps) {
        ep.trajectory.push({
          step: ep.step,
          action: actName,
          reward,
          done: ep.done,
          outcome,
          frame_hash: obs.frame_hash || "",
        });
      }
      return {
        ok: true,
        episode_id: ep.episode_id,
        slot: s,
        platform: ep.platform,
        step: ep.step,
        reward,
        done: ep.done,
        truncated: Boolean(k.truncated),
        outcome,
        obs,
        info: {
          action_result: actionRes,
          stale_steps: ep.stale_steps,
          cairn_verified: true,
          reward_breakdown: { step_penalty: stepPenalty, terminal_reward: terminalReward },
          ...(verifyRes ? { verify: verifyRes } : {}),
        },
      };
    } finally {
      this.inFlight.delete(s);
    }
  }

  async observe(slot, opts = {}, { binaryFrame = false } = {}) {
    const s = String(slot || "").trim();
    const target = this.fleetMgr.resolveSlotTarget(s);
    const ep = this.episodes.get(s);
    const cfg = { ...(ep?.cfg || { obs_mode: "hybrid" }), ...opts };
    const obs = await this._observeSlot(s, cfg, { binaryFrame });
    return { ok: true, slot: s, platform: target.platform, episode_id: ep?.episode_id || "", step: ep?.step || 0, obs };
  }

  async batch(ops, { binaryFrame = false } = {}) {
    if (!Array.isArray(ops) || !ops.length || ops.length > 32) {
      throw Object.assign(new Error("RL batch ops must be an array of 1..32 items"), { status: 400, code: "invalid_batch" });
    }
    const seen = new Set();
    for (const item of ops) {
      const s = String(item?.slot || "").trim();
      if (!s) throw Object.assign(new Error("each RL batch op requires slot"), { status: 400, code: "invalid_slot" });
      if (seen.has(s)) throw Object.assign(new Error(`duplicate slot in batch: ${s}`), { status: 400, code: "duplicate_slot_in_batch", slot: s });
      seen.add(s);
    }
    this.stats.batches += 1;
    const results = await Promise.all(ops.map(async (item) => {
      const s = String(item.slot).trim();
      const op = String(item.op || "step").toLowerCase();
      try {
        if (op === "reset") return await this.reset(s, item, { binaryFrame });
        if (op === "observe") return await this.observe(s, item, { binaryFrame });
        if (op === "step") return await this.step(s, item, { binaryFrame });
        throw Object.assign(new Error(`unsupported RL batch op: ${op}`), { status: 400, code: "invalid_action" });
      } catch (err) {
        return { ok: false, slot: s, op, status: Number(err?.status) || 500, error: err?.code || "rl_error", message: String(err?.message || err) };
      }
    }));
    return { ok: results.every((r) => r.ok), count: results.length, results };
  }

  getTrajectory(slot) {
    const s = String(slot || "").trim();
    const ep = this.episodes.get(s);
    if (!ep) return { ok: true, slot: s, episode_id: "", count: 0, trajectory: [] };
    return { ok: true, slot: s, platform: ep.platform, episode_id: ep.episode_id, done: ep.done, count: ep.trajectory.length, trajectory: ep.trajectory };
  }

  getStats() {
    return {
      ok: true,
      active_episodes: this.episodes.size,
      ...this.stats,
    };
  }

  clearSlot(slot) {
    this.episodes.delete(String(slot || "").trim());
  }
}
