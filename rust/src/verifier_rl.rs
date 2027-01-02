use crate::cairn_verified::{
    mobile_sandbox_decide_verification, mobile_sandbox_rl_episode_step, MobileSandboxRlStepOutcome,
    MobileSandboxRlStepReq, MobileSandboxVerifyInput, MobileSandboxVerifyVerdict,
};
use crate::types::{b64_decode, bool_flag, ApiError};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotBaseline {
    pub slot: String,
    pub platform: String,
    pub captured_at: String,
    pub frame_hash: String,
    pub crash_count: i32,
    #[serde(default)]
    pub anr_count: i32,
    pub foreground: Value,
}

const CRASH_PATTERN: &str = r"(?i)(?:\b(?:FATAL EXCEPTION|ANR in|EXC_BAD_ACCESS|EXC_CRASH|SIGABRT|SIGSEGV|SIGBUS|Termination Reason|Fatal error|Assertion failure|Terminating app due to uncaught exception|Application Error|Faulting application|segfault|core dumped|Out of memory|Crash)\b|\.ips\b)";
const NO_CRASH_BANNER_PATTERN: &str = r"(?i)(?:^\s*==\s*no\s+crash\b|\bno\s+crash(?:es)?\s+(?:recorded|found|detected)\b)";

fn crash_log_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(CRASH_PATTERN).expect("valid crash regex"))
}

fn no_crash_banner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(NO_CRASH_BANNER_PATTERN).expect("valid no-crash banner regex"))
}

fn numeric_field(obj: &Value, key: &str) -> Option<i32> {
    let v = obj.get(key)?;
    let n = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if n.is_finite() {
        Some(n.trunc().max(0.0).min(i32::MAX as f64) as i32)
    } else {
        None
    }
}

/// Counts crashes (+ numeric ANRs) from a logs response. Numeric `crashes`/`anrs` counters take
/// precedence; otherwise log lines (`logs`, `output`, `entries`) are scanned with the crash regex.
pub fn count_log_crashes(platform: &str, logs_val: &Value) -> i32 {
    if !logs_val.is_object() || logs_val.get("ok").and_then(Value::as_bool) == Some(false) {
        return 0;
    }
    let anrs = numeric_field(logs_val, "anrs").unwrap_or(0);
    if let Some(crashes) = numeric_field(logs_val, "crashes") {
        return crashes.saturating_add(anrs);
    }
    let mut lines: Vec<String> = Vec::new();
    for key in ["logs", "output"] {
        if let Some(s) = logs_val.get(key).and_then(Value::as_str) {
            lines.extend(s.lines().map(str::to_string));
        }
    }
    if let Some(entries) = logs_val.get("entries").and_then(Value::as_array) {
        for e in entries {
            match e.as_str() {
                Some(s) => lines.push(s.to_string()),
                None => lines.push(e.to_string()),
            }
        }
    }
    let re = crash_log_re();
    let ignore = no_crash_banner_re();
    let scanned = lines
        .iter()
        .filter(|l| !ignore.is_match(l) && re.is_match(l))
        .count() as i32;
    let _ = platform;
    scanned.saturating_add(anrs)
}

#[derive(Debug, Clone, Default)]
pub struct VerifySignals {
    pub foreground: Option<Value>,
    pub snapshot: Option<Value>,
    pub clipboard: Option<Value>,
    pub frame_hash: Option<String>,
    pub logs: Option<Value>,
    pub processes: Option<Value>,
    pub file_results: Vec<Value>,
    pub sqlite_results: Vec<Value>,
}

fn non_empty_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from))
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn is_res_ok(v: &Option<Value>) -> bool {
    v.as_ref().map(|x| x.get("ok").and_then(Value::as_bool) != Some(false)).unwrap_or(false)
}

fn foreground_haystack(fg: &Value) -> String {
    if let Some(s) = fg.as_str() {
        return s.to_lowercase();
    }
    [
        "app", "title", "bundle_id", "package", "activity", "process", "wm_class", "header",
    ]
    .iter()
    .filter_map(|k| fg.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
    .collect::<Vec<_>>()
    .join(" ")
    .to_lowercase()
}

fn ui_haystack(snap: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(s) = snap.as_str() {
        parts.push(s.to_string());
    }
    if let Some(s) = snap.get("snapshot").and_then(Value::as_str) {
        parts.push(s.to_string());
    }
    if let Some(elements) = snap.get("elements").and_then(Value::as_array) {
        for el in elements {
            if let Some(s) = el.as_str() {
                parts.push(s.to_string());
            } else {
                parts.push(
                    ["name", "text", "desc", "value"]
                        .iter()
                        .filter_map(|k| el.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
        }
    }
    parts.join("\n").to_lowercase()
}

pub fn evaluate_verification(
    slot: &str,
    platform: &str,
    spec: &Value,
    baseline: Option<&SlotBaseline>,
    signals: &VerifySignals,
) -> Value {
    let mut checks = serde_json::Map::new();
    let mut failed: Vec<String> = Vec::new();
    let mut mark = |key: &str, passed: bool, mut detail: Value| {
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("ok".into(), Value::Bool(passed));
        }
        checks.insert(key.to_string(), detail);
        if !passed {
            failed.push(key.to_string());
        }
    };

    let exp_fg = non_empty_str(spec, "expected_foreground")
        .or_else(|| non_empty_str(spec, "foreground_contains"));
    if let Some(exp_fg) = exp_fg {
        let hay = signals.foreground.as_ref().map(foreground_haystack).unwrap_or_default();
        let passed = is_res_ok(&signals.foreground) && hay.contains(&exp_fg.to_lowercase());
        mark(
            "expected_foreground",
            passed,
            json!({ "expected": exp_fg, "actual": hay.chars().take(160).collect::<String>() }),
        );
    }

    let mut exp_ui = string_list(spec.get("expected_ui_text"));
    if exp_ui.is_empty() {
        exp_ui = string_list(spec.get("ui_contains"));
    }
    let forb_ui = string_list(spec.get("forbidden_ui_text"));
    if !exp_ui.is_empty() || !forb_ui.is_empty() {
        let hay = signals.snapshot.as_ref().map(ui_haystack).unwrap_or_default();
        if !exp_ui.is_empty() {
            let missing: Vec<&String> = exp_ui.iter().filter(|t| !hay.contains(&t.to_lowercase())).collect();
            mark(
                "expected_ui_text",
                is_res_ok(&signals.snapshot) && missing.is_empty(),
                json!({ "expected": exp_ui, "missing": missing }),
            );
        }
        if !forb_ui.is_empty() {
            let present: Vec<&String> = forb_ui.iter().filter(|t| hay.contains(&t.to_lowercase())).collect();
            mark(
                "forbidden_ui_text_absent",
                is_res_ok(&signals.snapshot) && present.is_empty(),
                json!({ "forbidden": forb_ui, "present": present }),
            );
        }
    }

    if let Some(exp_clip_val) = spec
        .get("expected_clipboard")
        .or_else(|| spec.get("clipboard_contains"))
        .filter(|v| !v.is_null())
    {
        let exp_clip = match exp_clip_val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let actual_clip = signals
            .clipboard
            .as_ref()
            .and_then(|c| c.get("text").and_then(Value::as_str).or_else(|| c.as_str()))
            .unwrap_or("")
            .to_string();
        mark(
            "expected_clipboard",
            is_res_ok(&signals.clipboard) && actual_clip.contains(&exp_clip),
            json!({ "expected": exp_clip, "actual": actual_clip.chars().take(160).collect::<String>() }),
        );
    }

    let mut delta_crashes = 0;
    let mut delta_anrs = 0;
    if spec.get("require_no_crash").and_then(Value::as_bool) != Some(false) {
        let cur_logs = signals.logs.clone().unwrap_or(Value::Null);
        let cur_crashes = count_log_crashes(platform, &cur_logs);
        let cur_anrs = if cur_logs.is_object() && cur_logs.get("ok").and_then(Value::as_bool) != Some(false) {
            numeric_field(&cur_logs, "anrs").unwrap_or(0)
        } else {
            0
        };
        let base_crashes = baseline.map(|b| b.crash_count.max(0)).unwrap_or(0);
        let base_anrs = baseline.map(|b| b.anr_count.max(0)).unwrap_or(0);
        delta_crashes = (cur_crashes - base_crashes).max(0);
        delta_anrs = (cur_anrs - base_anrs).max(0);
        mark(
            "no_crash",
            cur_logs.get("ok").and_then(Value::as_bool) != Some(false)
                && delta_crashes == 0
                && delta_anrs == 0,
            json!({
                "crashes": cur_crashes,
                "delta_crashes": delta_crashes,
                "anrs": cur_anrs,
                "delta_anrs": delta_anrs,
                "baseline_used": baseline.is_some(),
            }),
        );
    }

    let explicit_before = non_empty_str(spec, "before_frame_hash").map(String::from);
    let want_pixel_change = explicit_before.is_some()
        || bool_flag(spec.get("expect_frame_change"))
        || bool_flag(spec.get("require_pixel_changed"));
    let before_hash = explicit_before.or_else(|| {
        if want_pixel_change {
            baseline.map(|b| b.frame_hash.trim().to_string()).filter(|s| !s.is_empty())
        } else {
            None
        }
    });
    if let Some(before) = before_hash {
        let after = signals.frame_hash.as_deref().unwrap_or("");
        mark(
            "pixel_changed",
            !after.is_empty() && after != before,
            json!({ "before": before, "after": after }),
        );
    }

    let file_checks: &[Value] = spec.get("file_checks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    if !file_checks.is_empty() {
        let all_ok = signals.file_results.len() >= file_checks.len()
            && !signals.file_results.is_empty()
            && signals.file_results.iter().all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
        mark("file_checks", all_ok, json!({ "results": signals.file_results }));
    }

    let sqlite_checks: &[Value] = spec.get("sqlite_checks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    if !sqlite_checks.is_empty() {
        let all_ok = signals.sqlite_results.len() >= sqlite_checks.len()
            && !signals.sqlite_results.is_empty()
            && signals.sqlite_results.iter().all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
        mark("sqlite_checks", all_ok, json!({ "results": signals.sqlite_results }));
    }

    let proc_checks: &[Value] = spec.get("process_checks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    if !proc_checks.is_empty() {
        let proc_ok = signals.processes.as_ref().map(|p| p.get("ok").and_then(Value::as_bool) != Some(false)).unwrap_or(true);
        let proc_hay = signals
            .processes
            .as_ref()
            .map(|p| {
                let parts: Vec<String> = ["processes", "gui", "top", "windows"]
                    .iter()
                    .filter_map(|k| p.get(*k).filter(|v| !v.is_null()).map(Value::to_string))
                    .collect();
                if parts.is_empty() {
                    p.to_string().to_lowercase()
                } else {
                    parts.join(" ").to_lowercase()
                }
            })
            .unwrap_or_default();
        let results: Vec<Value> = proc_checks
            .iter()
            .map(|pc| {
                let name = pc.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
                let want_running = pc.get("running").and_then(Value::as_bool) != Some(false);
                let found = !name.is_empty() && proc_ok && proc_hay.contains(&name.to_lowercase());
                json!({ "name": name, "expected_running": want_running, "running": found, "ok": proc_ok && found == want_running })
            })
            .collect();
        let all_ok = results.iter().all(|r| r.get("ok").and_then(Value::as_bool) == Some(true));
        mark("process_checks", all_ok, json!({ "results": results }));
    }

    let total_checks = checks.len() as i32;
    let failed_count = failed.len() as i32;
    let l0_ok = failed_count == 0;
    let decision = mobile_sandbox_decide_verification(MobileSandboxVerifyInput {
        l0_ok,
        evidence_grounded: true,
        persistence_ok: l0_ok,
        pitfall_hit: !l0_ok && (delta_crashes > 0 || delta_anrs > 0),
        honeypot_tripped: false,
        judge_confident: true,
        rollouts_agree: true,
        essential_missing: failed_count,
        important_hits: total_checks - failed_count,
        important_total: total_checks,
        optional_hits: 0,
        optional_total: 0,
        bonus_pct: 100,
    });
    let passed = decision.verdict == MobileSandboxVerifyVerdict::Pass && l0_ok;
    let verdict = if passed { "pass" } else { "fail" };
    let score = if passed { 100 } else { 0 };
    let summary = format!("{}/{} checks passed ({})", total_checks - failed_count, total_checks, verdict);

    json!({
        "ok": true,
        "verdict": verdict,
        "score": score,
        "l0_ok": l0_ok,
        "cairn_verified": true,
        "baseline_used": baseline.is_some(),
        "delta_crashes": delta_crashes,
        "delta_anrs": delta_anrs,
        "platform": platform,
        "slot": slot,
        "checks": Value::Object(checks),
        "failed_checks": failed,
        "summary": summary,
    })
}

pub fn encode_binary_rl_payload(meta: &Value, frames: &[Vec<u8>]) -> Vec<u8> {
    let meta_buf = serde_json::to_vec(meta).unwrap_or_else(|_| b"{}".to_vec());
    let total: usize = 4 + meta_buf.len() + frames.iter().map(Vec::len).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(meta_buf.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_buf);
    for f in frames {
        out.extend_from_slice(f);
    }
    out
}

fn strip_obs_frame(obs: &mut Value, frames: &mut Vec<Vec<u8>>, offset: &mut usize) {
    let Some(obj) = obs.as_object_mut() else { return };
    let b64 = ["frame_b64", "frameBase64", "frame_base64"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str).and_then(b64_decode).filter(|b| !b.is_empty()));
    for k in ["frameBuffer", "frame_b64", "frameBase64", "frame_base64"] {
        obj.remove(k);
    }
    match b64 {
        Some(raw) => {
            let len = raw.len();
            obj.insert("frameByteOffset".into(), json!(*offset));
            obj.insert("frameByteLength".into(), json!(len));
            *offset += len;
            frames.push(raw);
        }
        None => {
            obj.insert("frameByteOffset".into(), json!(0));
            obj.insert("frameByteLength".into(), json!(0));
        }
    }
}

pub fn strip_and_encode_binary_rl(mut payload: Value) -> Vec<u8> {
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut offset: usize = 0;
    if let Some(results) = payload.get_mut("results").and_then(Value::as_array_mut) {
        for item in results.iter_mut() {
            if let Some(obs) = item.get_mut("obs") {
                strip_obs_frame(obs, &mut frames, &mut offset);
            }
        }
    } else if let Some(obs) = payload.get_mut("obs") {
        strip_obs_frame(obs, &mut frames, &mut offset);
    }
    encode_binary_rl_payload(&payload, &frames)
}

#[cfg(test)]
fn decode_obs_slices(obs: &Value, data: &[u8], frames: &mut Vec<Vec<u8>>) -> Result<(), String> {
    let off = obs.get("frameByteOffset").and_then(Value::as_u64).unwrap_or(0);
    let len = obs.get("frameByteLength").and_then(Value::as_u64).unwrap_or(0);
    let end = off.checked_add(len).ok_or_else(|| format!("invalid binary RL frame slice overflow: offset={off} length={len}"))?;
    if end > data.len() as u64 {
        return Err(format!("invalid binary RL frame slice: offset={off} length={len} available={}", data.len()));
    }
    frames.push(data[off as usize..end as usize].to_vec());
    Ok(())
}

#[cfg(test)]
pub fn decode_binary_rl_payload(buf: &[u8]) -> Result<(Value, Vec<Vec<u8>>), String> {
    if buf.len() < 4 {
        return Err("invalid binary RL payload: shorter than 4-byte header".into());
    }
    let meta_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let data_start = 4usize.checked_add(meta_len).ok_or("invalid binary RL metadata length overflow")?;
    if data_start > buf.len() {
        return Err("invalid binary RL payload: truncated metadata header".into());
    }
    let meta: Value = serde_json::from_slice(&buf[4..data_start])
        .map_err(|e| format!("invalid binary RL metadata JSON: {e}"))?;
    let data = &buf[data_start..];
    let mut frames = Vec::new();
    if let Some(results) = meta.get("results").and_then(Value::as_array) {
        for item in results {
            if let Some(obs) = item.get("obs").filter(|o| o.is_object()) {
                decode_obs_slices(obs, data, &mut frames)?;
            }
        }
    } else if let Some(obs) = meta.get("obs").filter(|o| o.is_object()) {
        decode_obs_slices(obs, data, &mut frames)?;
    }
    Ok((meta, frames))
}

const MAX_TRAJECTORY_STEPS: usize = 200;

#[derive(Debug, Clone)]
pub struct RlCfg {
    pub obs_mode: String,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub som: bool,
    pub max_steps: i32,
    pub max_stale_steps: i32,
    pub step_penalty: f64,
    pub terminal_reward: f64,
    pub verify: Option<Value>,
    pub max_elements: usize,
}

impl Default for RlCfg {
    fn default() -> Self {
        Self {
            obs_mode: "hybrid".into(),
            format: "png".into(),
            width: 0,
            height: 0,
            som: false,
            max_steps: 30,
            max_stale_steps: 6,
            step_penalty: -0.01,
            terminal_reward: 1.0,
            verify: None,
            max_elements: 80,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RlStepContext {
    pub cfg: RlCfg,
    pub stale_steps: i32,
    pub last_frame_hash: String,
}

pub struct RlSlotEpisode {
    pub episode_id: String,
    pub slot: String,
    pub platform: String,
    pub cfg: RlCfg,
    pub step_count: i32,
    pub done: bool,
    pub stale_steps: i32,
    pub last_frame_hash: String,
    pub trajectory: Vec<Value>,
}

#[derive(Default)]
pub struct RlEnvStore {
    episodes: Mutex<HashMap<String, RlSlotEpisode>>,
    resets: AtomicU64,
    steps: AtomicU64,
    batches: AtomicU64,
    completed: AtomicU64,
    succeeded: AtomicU64,
}

fn rl_outcome_name(outcome: MobileSandboxRlStepOutcome) -> &'static str {
    match outcome {
        MobileSandboxRlStepOutcome::Continue => "continue",
        MobileSandboxRlStepOutcome::TerminatedSuccess => "terminated_success",
        MobileSandboxRlStepOutcome::TerminatedCrash => "terminated_crash",
        MobileSandboxRlStepOutcome::TerminatedNeedHuman => "terminated_need_human",
        MobileSandboxRlStepOutcome::TruncatedBudget => "truncated_budget",
        MobileSandboxRlStepOutcome::TruncatedStale => "truncated_stale",
        MobileSandboxRlStepOutcome::TerminatedFail => "terminated_fail",
    }
}

impl RlEnvStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_episode(
        &self,
        slot: &str,
        platform: &str,
        mut cfg: RlCfg,
        last_frame_hash: &str,
    ) -> String {
        cfg.max_steps = cfg.max_steps.max(1);
        let episode_id = format!("ep_{}_{}", slot.trim(), Uuid::new_v4().simple());
        let ep = RlSlotEpisode {
            episode_id: episode_id.clone(),
            slot: slot.trim().to_string(),
            platform: platform.to_string(),
            cfg,
            step_count: 0,
            done: false,
            stale_steps: 0,
            last_frame_hash: last_frame_hash.to_string(),
            trajectory: Vec::new(),
        };
        self.episodes.lock().unwrap_or_else(|e| e.into_inner()).insert(ep.slot.clone(), ep);
        self.resets.fetch_add(1, Ordering::Relaxed);
        episode_id
    }

    pub fn begin_step(&self, slot: &str) -> Result<RlStepContext, ApiError> {
        let map = self.episodes.lock().unwrap_or_else(|e| e.into_inner());
        let ep = map.get(slot.trim()).ok_or_else(|| {
            ApiError::conflict("episode_not_reset", format!("episode not initialized for {}; call reset first", slot.trim()))
                .with_extra(json!({ "slot": slot.trim() }))
        })?;
        if ep.done {
            return Err(ApiError::conflict("episode_done", format!("episode already done for {}; call reset", slot.trim()))
                .with_extra(json!({ "slot": slot.trim() })));
        }
        Ok(RlStepContext {
            cfg: ep.cfg.clone(),
            stale_steps: ep.stale_steps,
            last_frame_hash: ep.last_frame_hash.clone(),
        })
    }

    pub fn episode_meta(&self, slot: &str) -> Option<(String, i32, RlCfg)> {
        let map = self.episodes.lock().unwrap_or_else(|e| e.into_inner());
        map.get(slot.trim())
            .map(|ep| (ep.episode_id.clone(), ep.step_count, ep.cfg.clone()))
    }

    pub fn record_batch(&self) {
        self.batches.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_step(
        &self,
        slot: &str,
        action: impl Serialize,
        verify_outcome: Option<&Value>,
        obs_summary: Value,
    ) -> Result<Value, ApiError> {
        let action_val: Value = serde_json::to_value(action)
            .map_err(|e| ApiError::bad_request("invalid_action", format!("serialize action failed: {e}")))?;
        let mut map = self.episodes.lock().unwrap_or_else(|e| e.into_inner());
        let ep = map.get_mut(slot.trim()).ok_or_else(|| {
            ApiError::conflict("episode_not_reset", format!("episode not initialized for {}; call reset first", slot.trim()))
                .with_extra(json!({ "slot": slot.trim() }))
        })?;
        if ep.done {
            return Err(ApiError::conflict("episode_done", format!("episode already done for {}; call reset", slot.trim()))
                .with_extra(json!({ "slot": slot.trim() })));
        }

        let act_name = action_val
            .get("action")
            .and_then(|v| {
                v.as_str().or_else(|| {
                    v.as_object()
                        .and_then(|o| o.get("action").or_else(|| o.get("type")).and_then(Value::as_str))
                })
            })
            .or_else(|| action_val.get("type").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if act_name.is_empty() {
            return Err(ApiError::bad_request("invalid_action", "RL step requires action"));
        }
        let agent_done = act_name == "done";
        let need_human = act_name == "need_human";
        // Fail closed on terminal `done`: reward is granted only when grounded Cairn verify passed.
        let l0_terminal_ok = verify_outcome
            .and_then(|v| v.get("verdict"))
            .and_then(Value::as_str)
            == Some("pass");
        let crash_detected = obs_summary.get("delta_crashes").and_then(Value::as_i64).unwrap_or(0) > 0
            || obs_summary.get("crash_detected").and_then(Value::as_bool).unwrap_or(false);
        let anr_detected = obs_summary.get("delta_anrs").and_then(Value::as_i64).unwrap_or(0) > 0
            || obs_summary.get("anr_detected").and_then(Value::as_bool).unwrap_or(false);
        let frame_hash = obs_summary
            .get("frame_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let stale_steps = obs_summary
            .get("stale_steps")
            .and_then(Value::as_i64)
            .unwrap_or(ep.stale_steps as i64)
            .clamp(0, i32::MAX as i64) as i32;
        let max_stale_steps = obs_summary
            .get("max_stale_steps")
            .and_then(Value::as_i64)
            .unwrap_or(ep.cfg.max_stale_steps as i64)
            .clamp(0, i32::MAX as i64) as i32;

        ep.step_count += 1;
        let k = mobile_sandbox_rl_episode_step(MobileSandboxRlStepReq {
            step: ep.step_count,
            max_steps: ep.cfg.max_steps,
            crash_detected,
            anr_detected,
            stale_steps,
            max_stale_steps,
            agent_done,
            need_human,
            l0_terminal_ok,
        });

        let terminal_reward = if k.allow_terminal_reward { ep.cfg.terminal_reward } else { 0.0 };
        let step_penalty = ep.cfg.step_penalty;
        let reward = ((terminal_reward + step_penalty) * 10_000.0).round() / 10_000.0;
        ep.done = k.done;
        ep.stale_steps = stale_steps;
        if !frame_hash.is_empty() {
            ep.last_frame_hash = frame_hash.clone();
        }
        let outcome = rl_outcome_name(k.outcome);
        let step = ep.step_count;
        let max_steps = ep.cfg.max_steps;
        let episode_id = ep.episode_id.clone();
        let platform = ep.platform.clone();

        if ep.trajectory.len() < MAX_TRAJECTORY_STEPS {
            ep.trajectory.push(json!({
                "step": step,
                "action": act_name,
                "reward": reward,
                "done": ep.done,
                "outcome": outcome,
                "frame_hash": frame_hash,
            }));
        }

        self.steps.fetch_add(1, Ordering::Relaxed);
        if ep.done {
            self.completed.fetch_add(1, Ordering::Relaxed);
            if k.allow_terminal_reward {
                self.succeeded.fetch_add(1, Ordering::Relaxed);
            }
        }

        Ok(json!({
            "ok": true,
            "episode_id": episode_id,
            "slot": slot.trim(),
            "platform": platform,
            "done": ep.done,
            "truncated": k.truncated,
            "outcome": outcome,
            "reward": reward,
            "reward_breakdown": { "step_penalty": step_penalty, "terminal_reward": terminal_reward },
            "step": step,
            "max_steps": max_steps,
            "stale_steps": stale_steps,
        }))
    }

    pub fn get_trajectory(&self, slot: &str) -> Value {
        let map = self.episodes.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(slot.trim()) {
            Some(ep) => json!({
                "ok": true,
                "slot": ep.slot,
                "platform": ep.platform,
                "episode_id": ep.episode_id,
                "done": ep.done,
                "count": ep.trajectory.len(),
                "trajectory": ep.trajectory,
            }),
            None => json!({
                "ok": true,
                "slot": slot.trim(),
                "episode_id": "",
                "done": false,
                "count": 0,
                "trajectory": [],
            }),
        }
    }

    pub fn get_stats(&self) -> Value {
        let map = self.episodes.lock().unwrap_or_else(|e| e.into_inner());
        let active = map.values().filter(|ep| !ep.done).count();
        json!({
            "ok": true,
            "active_episodes": active,
            "episodes": map.len(),
            "resets": self.resets.load(Ordering::Relaxed),
            "steps": self.steps.load(Ordering::Relaxed),
            "batches": self.batches.load(Ordering::Relaxed),
            "completed": self.completed.load(Ordering::Relaxed),
            "succeeded": self.succeeded.load(Ordering::Relaxed),
        })
    }

    pub fn clear_slot(&self, slot: &str) {
        self.episodes.lock().unwrap_or_else(|e| e.into_inner()).remove(slot.trim());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::json;

    fn test_rl_cfg(max_steps: i32) -> RlCfg {
        RlCfg {
            max_steps,
            step_penalty: 0.0,
            ..RlCfg::default()
        }
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn baseline(crash_count: i32, frame_hash: &str) -> SlotBaseline {
        SlotBaseline {
            slot: "ios-1".into(),
            platform: "ios".into(),
            captured_at: "2026-12-31T00:00:00Z".into(),
            frame_hash: frame_hash.into(),
            crash_count,
            anr_count: 0,
            foreground: json!({ "app": "SpringBoard" }),
        }
    }

    #[test]
    fn crash_counting_numeric_and_ios_regex() {
        assert_eq!(count_log_crashes("android", &json!({ "ok": true, "crashes": 2, "anrs": 1 })), 3);
        assert_eq!(count_log_crashes("windows", &json!({ "ok": false, "crashes": 9 })), 0);
        let ios_text = [
            "2026-12-31 App[123]: normal log line",
            "Exception Type: EXC_BAD_ACCESS (SIGSEGV)",
            "Fatal error: Unexpectedly found nil while unwrapping an Optional value",
            "Terminating app due to uncaught exception 'NSInvalidArgumentException'",
            "Assertion failure in -[Foo bar]: foo.m:42",
            "Crash report written to /tmp/App-2026-12-31.ips",
            "note: lowercase crashed and Crashed words are not standalone",
        ]
        .join("\n");
        let ios_logs = json!({ "ok": true, "logs": ios_text });
        assert_eq!(count_log_crashes("ios", &ios_logs), 5);
        let entries = json!({ "entries": ["EXC_CRASH (SIGABRT)", { "msg": "SIGSEGV in thread 1" }, "clean"] });
        assert_eq!(count_log_crashes("macos", &entries), 2);
        // Cross-OS signatures unified with Node verifier (Android/Windows/Linux, case-insensitive)
        let cross_os = json!({
            "ok": true,
            "entries": [
                "FATAL EXCEPTION: main",
                "Faulting application name: app.exe",
                "kernel: app[123]: segfault at 0 ip 0000",
                "Out of memory: Killed process 42",
                "normal info line"
            ]
        });
        assert_eq!(count_log_crashes("linux", &cross_os), 4);
        // x86Sim clean-boot status banner must not trigger a false-positive crash
        let ios_clean = json!({
            "ok": true,
            "entries": [
                "== com.apple.Preferences (device-a64-ios-1, executable Preferences)",
                "== no crash recorded for Preferences (this boot or the last)",
                "== no os_log of Preferences stored in the last hour"
            ]
        });
        assert_eq!(count_log_crashes("ios", &ios_clean), 0);
    }

    #[test]
    fn process_checks_scans_gui_and_windows_even_when_top_present() {
        let win_procs = json!({
            "ok": true,
            "gui": [{ "pid": 9001, "name": "notepad", "title": "Untitled - Notepad", "mem_mb": 14 }],
            "top": [{ "pid": 3416, "name": "svchost", "mem_mb": 120 }]
        });
        let win_res = evaluate_verification(
            "win11-21",
            "windows",
            &json!({ "require_no_crash": false, "process_checks": [{ "name": "notepad", "running": true }, { "name": "svchost", "running": true }] }),
            None,
            &VerifySignals { processes: Some(win_procs), ..VerifySignals::default() },
        );
        assert_eq!(win_res["verdict"], "pass");
        assert_eq!(win_res["checks"]["process_checks"]["ok"], true);

        let linux_procs = json!({
            "ok": true,
            "top": [{ "pid": 601, "name": "Xorg", "mem_mb": 99 }],
            "windows": [{ "pid": 4242, "title": "Mousepad", "wm_class": "mousepad" }]
        });
        let linux_res = evaluate_verification(
            "linux-11",
            "linux",
            &json!({ "require_no_crash": false, "process_checks": [{ "name": "mousepad", "running": true }] }),
            None,
            &VerifySignals { processes: Some(linux_procs), ..VerifySignals::default() },
        );
        assert_eq!(linux_res["verdict"], "pass");
        assert_eq!(linux_res["checks"]["process_checks"]["ok"], true);
    }

    #[test]
    fn verify_cairn_pass_fail_and_delta_crashes() {
        let base = baseline(4, "hash_before");
        let spec = json!({
            "expected_foreground": "Notes",
            "expected_ui_text": ["Saved", "Draft 42"],
            "forbidden_ui_text": ["Error"],
            "expected_clipboard": "hello",
            "expect_frame_change": true,
            "require_no_crash": true,
            "file_checks": [{ "path": "/tmp/a.txt" }],
            "sqlite_checks": [{ "db_path": "/tmp/a.db", "query": "select 1" }],
            "process_checks": [{ "name": "Notes", "running": true }, { "name": "crashpad", "running": false }]
        });
        let good_signals = VerifySignals {
            foreground: Some(json!({ "ok": true, "app": "Notes", "bundle_id": "com.apple.Notes" })),
            snapshot: Some(json!({ "ok": true, "elements": [{ "name": "Saved Draft 42" }] })),
            clipboard: Some(json!({ "ok": true, "text": "say hello world" })),
            frame_hash: Some("hash_after".into()),
            logs: Some(json!({ "ok": true, "logs": "EXC_BAD_ACCESS\nEXC_CRASH\nSIGABRT\nSIGSEGV" })),
            processes: Some(json!({ "ok": true, "processes": ["Notes", "SpringBoard"] })),
            file_results: vec![json!({ "ok": true, "path": "/tmp/a.txt" })],
            sqlite_results: vec![json!({ "ok": true, "row_count": 1 })],
        };
        let pass = evaluate_verification("ios-1", "ios", &spec, Some(&base), &good_signals);
        assert_eq!(pass["verdict"], "pass");
        assert_eq!(pass["score"], 100);
        assert_eq!(pass["ok"], true);
        assert_eq!(pass["cairn_verified"], true);
        assert_eq!(pass["baseline_used"], true);
        assert_eq!(pass["delta_crashes"], 0);

        // 6 current - 4 baseline = 2 incremental crashes -> no_crash fails
        let mut crashy = VerifySignals { logs: Some(json!({ "ok": true, "logs": (0..6).map(|_| "EXC_BAD_ACCESS").collect::<Vec<_>>().join("\n") })), ..good_signals };
        let fail_crash = evaluate_verification("ios-1", "ios", &json!({ "require_no_crash": true }), Some(&base), &crashy);
        assert_eq!(fail_crash["verdict"], "fail");
        assert_eq!(fail_crash["score"], 0);
        assert_eq!(fail_crash["delta_crashes"], 2);
        assert_eq!(fail_crash["checks"]["no_crash"]["ok"], false);

        // 3 current - 4 baseline -> clamped delta 0 -> pass
        crashy.logs = Some(json!({ "ok": true, "logs": "EXC_BAD_ACCESS\nEXC_BAD_ACCESS\nEXC_BAD_ACCESS" }));
        let no_new_crash = evaluate_verification("ios-1", "ios", &json!({ "require_no_crash": true }), Some(&base), &crashy);
        assert_eq!(no_new_crash["delta_crashes"], 0);
        assert_eq!(no_new_crash["verdict"], "pass");

        // File / process failures fail closed
        let mut bad_proc = VerifySignals {
            processes: Some(json!({ "ok": true, "processes": ["Notes", "crashpad"] })),
            ..VerifySignals::default()
        };
        let p_fail = evaluate_verification("ios-1", "ios", &spec, Some(&base), &bad_proc);
        assert_eq!(p_fail["verdict"], "fail");
        assert_eq!(p_fail["checks"]["process_checks"]["ok"], false);
        assert_eq!(p_fail["checks"]["file_checks"]["ok"], false);
        assert_eq!(p_fail["checks"]["sqlite_checks"]["ok"], false);

        bad_proc.processes = Some(json!({ "ok": true, "processes": ["Notes"] }));
        bad_proc.file_results = vec![json!({ "ok": true })];
        bad_proc.sqlite_results = vec![json!({ "ok": true })];
        bad_proc.foreground = Some(json!({ "ok": true, "app": "Notes" }));
        bad_proc.snapshot = Some(json!({ "ok": true, "snapshot": "Saved Draft 42" }));
        bad_proc.clipboard = Some(json!({ "ok": true, "text": "hello" }));
        bad_proc.frame_hash = Some("different".into());
        bad_proc.logs = Some(json!({ "ok": true, "logs": "" }));
        let all_green = evaluate_verification("ios-1", "ios", &spec, Some(&base), &bad_proc);
        assert_eq!(all_green["verdict"], "pass", "unexpected failed checks: {}", all_green["summary"]);
    }

    #[test]
    fn binary_rl_roundtrip_single_and_batch() {
        let f1 = vec![1u8, 2, 3, 4, 5];
        let f2 = vec![9u8; 257];
        let f3 = vec![7u8, 8, 9];
        let single = json!({
            "ok": true, "slot": "ios-1",
            "obs": { "obs_mode": "vision", "frame_b64": b64(&f1), "frame_hash": "h1" }
        });
        let encoded = strip_and_encode_binary_rl(single);
        let meta_len = u32::from_be_bytes(encoded[0..4].try_into().unwrap()) as usize;
        assert_eq!(encoded.len(), 4 + meta_len + f1.len());
        let (meta, frames) = decode_binary_rl_payload(&encoded).unwrap();
        assert_eq!(meta["obs"]["frameByteOffset"], 0);
        assert_eq!(meta["obs"]["frameByteLength"], f1.len());
        assert!(meta["obs"].get("frame_b64").is_none());
        assert_eq!(frames, vec![f1.clone()]);

        let batch = json!({
            "ok": true,
            "results": [
                { "slot": "android-a1", "obs": { "frameBase64": b64(&f2), "frame_hash": "a" } },
                { "slot": "macos-1", "obs": { "frame_b64": b64(&f3), "frame_hash": "b" } },
                { "slot": "linux-11", "obs": { "frame_hash": "no-frame" } }
            ]
        });
        let encoded_batch = strip_and_encode_binary_rl(batch);
        let (bmeta, bframes) = decode_binary_rl_payload(&encoded_batch).unwrap();
        assert_eq!(bmeta["results"][0]["obs"]["frameByteOffset"], 0);
        assert_eq!(bmeta["results"][0]["obs"]["frameByteLength"], f2.len());
        assert_eq!(bmeta["results"][1]["obs"]["frameByteOffset"], f2.len());
        assert_eq!(bmeta["results"][1]["obs"]["frameByteLength"], f3.len());
        assert_eq!(bmeta["results"][2]["obs"]["frameByteLength"], 0);
        assert_eq!(bframes, vec![f2.clone(), f3.clone(), Vec::<u8>::new()]);

        // Direct encode_binary_rl_payload compatibility
        let direct_meta = json!({ "obs": { "frameByteOffset": 0, "frameByteLength": f1.len() } });
        let direct = encode_binary_rl_payload(&direct_meta, &[f1.clone()]);
        let (dmeta, dframes) = decode_binary_rl_payload(&direct).unwrap();
        assert_eq!(dmeta, direct_meta);
        assert_eq!(dframes, vec![f1]);

        assert!(decode_binary_rl_payload(&[0, 0]).is_err());
        assert!(decode_binary_rl_payload(&[0, 0, 0, 20, b'{'] ).is_err());
    }

    #[test]
    fn rl_env_anti_reward_hacking_and_isolation() {
        let store = RlEnvStore::new();
        let err = store.begin_step("android-a1").unwrap_err();
        assert_eq!(err.status, 409);
        assert_eq!(err.code, "episode_not_reset");

        let ep1 = store.reset_episode("android-a1", "android", test_rl_cfg(10), "");
        assert!(ep1.starts_with("ep_android-a1_"));
        assert_eq!(store.begin_step("android-a1").unwrap().cfg.max_steps, 10);

        let r1 = store.record_step("android-a1", json!({ "action": "tap", "x": 100, "y": 200 }), None, json!({})).unwrap();
        assert_eq!(r1["done"], false);
        assert_eq!(r1["step"], 1);
        assert_eq!(r1["reward"], 0.0);

        // `done` without passing verification must fail closed with zero terminal reward
        let r2 = store.record_step("android-a1", json!({ "action": "done" }), Some(&json!({ "ok": true, "verdict": "fail" })), json!({})).unwrap();
        assert_eq!(r2["done"], true);
        assert_eq!(r2["outcome"], "terminated_fail");
        assert_eq!(r2["reward"], 0.0);
        assert_eq!(r2["reward_breakdown"]["terminal_reward"], 0.0);

        let post_done = store.record_step("android-a1", json!({ "action": "done" }), None, json!({})).unwrap_err();
        assert_eq!(post_done.status, 409);
        assert_eq!(post_done.code, "episode_done");
        assert_eq!(store.begin_step("android-a1").unwrap_err().code, "episode_done");
        assert_eq!(store.get_trajectory("android-a1")["count"], 2);

        // Verified done -> reward 1.0
        let ep2 = store.reset_episode("android-a1", "android", test_rl_cfg(5), "");
        assert_ne!(ep1, ep2);
        let verify_ok = json!({ "ok": true, "verdict": "pass", "score": 100 });
        let r3 = store.record_step("android-a1", json!({ "action": "done" }), Some(&verify_ok), json!({})).unwrap();
        assert_eq!(r3["done"], true);
        assert_eq!(r3["outcome"], "terminated_success");
        assert_eq!(r3["reward"], 1.0);
        assert_eq!(r3["reward_breakdown"]["terminal_reward"], 1.0);

        // Tenant release clears slot episode and trajectory
        store.clear_slot("android-a1");
        assert_eq!(store.get_trajectory("android-a1")["count"], 0);
        assert_eq!(store.get_trajectory("android-a1")["trajectory"], json!([]));
        assert_eq!(store.begin_step("android-a1").unwrap_err().code, "episode_not_reset");
        let stats = store.get_stats();
        assert_eq!(stats["resets"], 2);
        assert_eq!(stats["succeeded"], 1);
    }

    #[test]
    fn rl_env_stale_truncation_need_human_and_crash_wired_through_cairn() {
        let store = RlEnvStore::new();
        store.reset_episode("linux-11", "linux", test_rl_cfg(10), "");

        // Stale step below threshold continues
        let s1 = store
            .record_step(
                "linux-11",
                json!({ "action": "wait" }),
                None,
                json!({ "stale_steps": 2, "max_stale_steps": 3 }),
            )
            .unwrap();
        assert_eq!(s1["done"], false);
        assert_eq!(s1["truncated"], false);
        assert_eq!(s1["outcome"], "continue");

        // Reaching max_stale_steps truncates via Cairn kernel (not a desynced fleet override)
        let s2 = store
            .record_step(
                "linux-11",
                json!({ "action": "wait" }),
                None,
                json!({ "stale_steps": 3, "max_stale_steps": 3 }),
            )
            .unwrap();
        assert_eq!(s2["done"], true);
        assert_eq!(s2["truncated"], true);
        assert_eq!(s2["outcome"], "truncated_stale");
        assert_eq!(s2["reward"], 0.0);
        // Subsequent step is rejected as episode_done because rl_store itself transitioned to done
        assert_eq!(store.begin_step("linux-11").unwrap_err().code, "episode_done");

        // need_human terminates cleanly without reward
        store.reset_episode("linux-11", "linux", test_rl_cfg(10), "");
        let h = store
            .record_step("linux-11", json!({ "action": "need_human" }), None, json!({}))
            .unwrap();
        assert_eq!(h["done"], true);
        assert_eq!(h["truncated"], false);
        assert_eq!(h["outcome"], "terminated_need_human");
        assert_eq!(h["reward"], 0.0);

        // Crash on terminal done blocks reward and reports terminated_crash
        store.reset_episode("linux-11", "linux", test_rl_cfg(10), "");
        let c = store
            .record_step(
                "linux-11",
                json!({ "action": "done" }),
                Some(&json!({ "ok": true, "verdict": "pass" })),
                json!({ "crash_detected": true }),
            )
            .unwrap();
        assert_eq!(c["done"], true);
        assert_eq!(c["outcome"], "terminated_crash");
        assert_eq!(c["reward"], 0.0);

        // ANR on terminal done also blocks reward via Cairn anr_detected, and nested action objects work
        store.reset_episode("android-a1", "android", test_rl_cfg(10), "");
        let nested = store
            .record_step(
                "android-a1",
                json!({ "action": { "action": "wait", "ms": 10 } }),
                None,
                json!({}),
            )
            .unwrap();
        assert_eq!(nested["done"], false);
        assert_eq!(nested["outcome"], "continue");
        let anr = store
            .record_step(
                "android-a1",
                json!({ "action": { "type": "done" } }),
                Some(&json!({ "ok": true, "verdict": "pass" })),
                json!({ "anr_detected": true }),
            )
            .unwrap();
        assert_eq!(anr["done"], true);
        assert_eq!(anr["outcome"], "terminated_crash");
        assert_eq!(anr["reward"], 0.0);
    }
}
